
"""Per-agent model profiles through Smolagents/LiteLLM.
Credentials never enter job records.
"""

import ipaddress
import json
import logging
import re
import threading
import time
from urllib.parse import urlsplit

from app.config import get_settings
from app.database.models import now

lock = threading.Lock()
last = {}


class ProviderError(RuntimeError):
    """Sanitized model-provider or response validation failure."""

    pass


def _safe_url(value, require_https=False):
    try:
        url = urlsplit(value)

        return bool(
            url.hostname
            and url.username is None
            and url.password is None
            and not url.query
            and not url.fragment
            and (
                url.scheme == "https"
                if require_https
                else url.scheme in ("http", "https")
            )
            and url.port != 0
        )

    except ValueError:
        return False


def config_problem(p):
    s = get_settings()

    if p.provider in ("demo", "offline"):
        return None

    if not p.model:
        return f"Set {p.agent.upper()}_MODEL"

    if p.provider == "openrouter":

        if not p.api_key:
            return (
                f"Set {p.agent.upper()}_API_KEY "
                "or OPENROUTER_API_KEY"
            )

        if not re.fullmatch(
            r"openrouter/[\w.-]+/[\w.:-]+",
            p.model,
        ):
            return "Use openrouter/owner/model for this role"

        return None

    if p.provider == "ollama":

        if not _safe_url(s.ollama_base_url):
            return (
                "Set OLLAMA_BASE_URL to a trusted "
                "private Ollama endpoint"
            )

        try:
            host = urlsplit(s.ollama_base_url).hostname
            ip = ipaddress.ip_address(host)

            trusted = any(
                ip in ipaddress.ip_network(network)
                for network in (
                    "10.0.0.0/8",
                    "172.16.0.0/12",
                    "192.168.0.0/16",
                    "100.64.0.0/10",
                    "fc00::/7",
                )
            )

            if not trusted:
                return (
                    "Ollama endpoint must use a private "
                    "or trusted overlay-network IP"
                )

        except ValueError:
            return (
                "Ollama endpoint must use a literal "
                "private IP address"
            )

        if p.model.startswith(("ollama/", "ollama_chat/")):
            return "Use a bare Ollama model name"

        return None

    if p.provider == "external":

        if (
            not _safe_url(
                s.model_api_base,
                require_https=True,
            )
            or not p.api_key
        ):
            return (
                "Use HTTPS MODEL_API_BASE and a "
                "per-agent or shared model API key"
            )

        if not p.model.startswith("openai/"):
            return (
                "Use an openai/model identifier "
                "for the OpenAI-compatible endpoint"
            )

        return None

    return "Unsupported provider"


def _exception_iter(exc, max_depth=8):
    """Walk nested exceptions safely."""

    current = exc
    seen = set()

    for _ in range(max_depth):

        if current is None or id(current) in seen:
            break

        seen.add(id(current))

        yield current

        current = current.__cause__ or current.__context__


def _exception_status(exc):
    """Find an HTTP status code in the exception chain."""

    for current in _exception_iter(exc):

        code = getattr(current, "status_code", None)

        if isinstance(code, int):
            return code

        response = getattr(current, "response", None)
        response_code = getattr(response, "status_code", None)

        if isinstance(response_code, int):
            return response_code

    return None


def classify(exc):
    """Classify provider failures without exposing raw responses."""

    code = _exception_status(exc)

    chain_names = [
        type(item).__name__.lower()
        for item in _exception_iter(exc)
    ]

    if (
        isinstance(exc, TimeoutError)
        or any("timeout" in name for name in chain_names)
    ):
        return "Model timeout", True

    if code in (408, 429, 500, 502, 503, 504):

        if code == 429:
            return "Rate limit reached", True

        return "Provider temporarily unavailable", True

    if code in (401, 403):
        return "Check provider key and model permissions", False

    if code == 402:
        return "Insufficient provider credits", False

    if code in (400, 404, 422):
        return "Model unavailable or unsupported tool calling", False

    return "Provider connection or response failed", False


def _get_field(obj, name, default=None):
    """Read a field from either an object or dictionary."""

    if isinstance(obj, dict):
        return obj.get(name, default)

    return getattr(obj, name, default)


def _validate_final_answer(response):
    """Require exactly one bounded final_answer function call."""

    calls = _get_field(response, "tool_calls", None) or []

    if not isinstance(calls, (list, tuple)):
        raise ProviderError(
            "Model returned an invalid tool_calls structure"
        )

    if len(calls) != 1:
        raise ProviderError(
            "Expected exactly one final_answer tool call; "
            f"received {len(calls)}"
        )

    call = calls[0]

    function = _get_field(call, "function")

    if function is None:
        raise ProviderError(
            "Tool call is missing its function definition"
        )

    function_name = _get_field(function, "name")

    if function_name != "final_answer":
        safe_name = (
            str(function_name)[:80]
            if function_name is not None
            else "missing"
        )

        raise ProviderError(
            "Expected final_answer tool call; "
            f"received {safe_name}"
        )

    arguments = _get_field(function, "arguments")

    if arguments is None:
        raise ProviderError(
            "final_answer tool call has no arguments"
        )

    if len(str(arguments)) > 8000:
        raise ProviderError(
            "final_answer arguments exceed the 8000-character limit"
        )

    return response


def create_guarded_model(p):

    if problem := config_problem(p):
        raise ProviderError(problem)

    try:
        from smolagents import Model
        from smolagents import LiteLLMModel

    except ImportError:
        raise ProviderError(
            "Smolagents/LiteLLM are not installed; "
            "run scripts/install.sh"
        ) from None

    s = get_settings()

    import os

    os.environ["LITELLM_LOCAL_MODEL_COST_MAP"] = "True"

    import litellm

    litellm.suppress_debug_info = True
    litellm.turn_off_message_logging = True

    for group in (
        "LiteLLM",
        "LiteLLM Router",
        "LiteLLM Proxy",
        "httpx",
        "httpcore",
        "openai",
    ):
        logging.getLogger(group).setLevel(logging.CRITICAL)

    opts = {
        "_skip_mcp_handler": True,
        "temperature": p.temperature,
        "max_tokens": p.max_tokens,
        "timeout": p.timeout,
        "retry": False,
        "num_retries": 0,
    }

    if p.provider == "openrouter":

        opts.update(
            api_key=p.api_key,
            api_base="https://openrouter.ai/api/v1",
        )

        model_id = p.model

    elif p.provider == "ollama":

        opts.update(
            api_base=s.ollama_base_url,
            num_ctx=8192,
        )

        model_id = "ollama_chat/" + p.model

    else:

        opts.update(
            api_base=s.model_api_base,
            api_key=p.api_key,
        )

        model_id = p.model

    try:
        inner = LiteLLMModel(
            model_id=model_id,
            **opts,
        )

    except Exception as exc:
        reason, _ = classify(exc)

        raise ProviderError(
            f"Model initialization failed: {reason}"
        ) from exc

    class GuardedModel(Model):

        def __init__(self):
            super().__init__(model_id=p.model)
            self.used = False

        def generate(self, messages, **kwargs):

            if self.used:
                raise ProviderError(
                    "Agent attempted more than one model action"
                )

            self.used = True

            if (
                len(
                    json.dumps(
                        messages,
                        default=str,
                    ).encode("utf-8")
                )
                > p.context_bytes
            ):
                raise ProviderError(
                    "Agent context limit exceeded"
                )

            attempts = get_settings().retries + 1
            response = None

            for attempt in range(attempts):

                try:

                    response = inner.generate(
                        messages,
                        **kwargs,
                    )

                    break

                except Exception as exc:

                    reason, retry = classify(exc)

                    if not retry or attempt + 1 >= attempts:

                        raise ProviderError(
                            f"Model generation failed: {reason}"
                        ) from exc

                    # Exponential backoff.
                    time.sleep(2 ** attempt)

            if response is None:
                raise ProviderError(
                    "Model returned no response"
                )

            # Validate the structured tool call.
            return _validate_final_answer(response)

    return GuardedModel()


def status(name="report"):

    p = get_settings().profiles[name]

    problem = config_problem(p)
    local = p.provider in ("offline", "demo")

    ok, detail, at = last.get(
        p,
        (
            True if local else None,
            (
                "Local deterministic mode"
                if local
                else "Untested"
            ),
            None,
        ),
    )

    return {
        "agent": p.agent,
        "provider": p.provider,
        "model": p.model,
        "healthy": False if problem else ok,
        "detail": problem or detail,
        "checked_at": at,
        "credential_configured": bool(p.api_key),
    }


def remember(p, ok, detail):
    """Store sanitized model health information."""

    last[p] = (
        ok,
        str(detail)[:250],
        now(),
    )
