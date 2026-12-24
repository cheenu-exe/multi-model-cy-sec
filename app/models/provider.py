"""Per-agent LiteLLM provider adapter.

The PARS agents request bounded JSON text and validate it with Pydantic.
They do not depend on provider-specific function/tool-call behavior.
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
last_models = {}


class ProviderError(RuntimeError):
    """Sanitized model-provider or response validation failure."""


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
        if not re.fullmatch(r"openrouter/[\w.-]+/[\w.:-]+", p.model):
            return "Use openrouter/owner/model for this role"
        for model in s.openrouter_fallback_models:
            normalized = model.removeprefix("openrouter/")
            if model != "openrouter/free" and not normalized.endswith(":free"):
                return "OpenRouter fallback models must be openrouter/free or use the :free variant"
            if not re.fullmatch(r"[\w.-]+/[\w.:-]+", normalized) and normalized != "free":
                return "Invalid OPENROUTER_FALLBACK_MODELS entry"
        return None

    if p.provider == "ollama":
        if not _safe_url(s.ollama_base_url):
            return "Set OLLAMA_BASE_URL to a trusted private Ollama endpoint"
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
                return "Ollama endpoint must use a private or trusted overlay-network IP"
        except ValueError:
            return "Ollama endpoint must use a literal private IP address"
        if p.model.startswith(("ollama/", "ollama_chat/")):
            return "Use a bare Ollama model name"
        return None

    if p.provider == "external":
        if not _safe_url(s.model_api_base, require_https=True) or not p.api_key:
            return "Use HTTPS MODEL_API_BASE and a per-agent or shared model API key"
        if not p.model.startswith("openai/"):
            return "Use an openai/model identifier for the OpenAI-compatible endpoint"
        return None

    return "Unsupported provider"


def _exception_iter(exc, max_depth=8):
    current = exc
    seen = set()
    for _ in range(max_depth):
        if current is None or id(current) in seen:
            break
        seen.add(id(current))
        yield current
        current = current.__cause__ or current.__context__


def _exception_status(exc):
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
    names = [type(item).__name__.lower() for item in _exception_iter(exc)]

    if isinstance(exc, TimeoutError) or any("timeout" in name for name in names):
        return "Model timeout", True
    if code in (408, 429, 500, 502, 503, 504):
        return ("Rate limit reached" if code == 429 else "Provider temporarily unavailable"), True
    if code in (401, 403):
        return "Check provider key and model permissions", False
    if code == 402:
        return "Insufficient provider credits", False
    if code in (400, 404, 422):
        return "Model unavailable or request parameters unsupported", False
    return "Provider connection or response failed", False


def _get_field(obj, name, default=None):
    if isinstance(obj, dict):
        return obj.get(name, default)
    return getattr(obj, name, default)


def _response_text(response):
    """Extract only assistant text; never interpret tool calls as agent output."""
    choices = _get_field(response, "choices", None)
    if not isinstance(choices, (list, tuple)) or not choices:
        raise ProviderError("Model returned no choices")

    message = _get_field(choices[0], "message", None)
    if message is None:
        raise ProviderError("Model returned an invalid message")

    content = _get_field(message, "content", None)
    if isinstance(content, str):
        text = content
    elif isinstance(content, (list, tuple)):
        parts = []
        for item in content:
            part = _get_field(item, "text", None)
            if isinstance(part, str):
                parts.append(part)
        text = "".join(parts)
    else:
        text = ""

    text = text.strip()
    if not text:
        finish_reason = _get_field(choices[0], "finish_reason", None)
        if finish_reason == "length":
            raise ProviderError("Model exhausted its output-token budget before producing assistant text")
        raise ProviderError("Model returned an empty text response")
    if len(text) > 8000:
        raise ProviderError("Model response exceeds the 8000-character limit")
    return text


def generate_text(p, system_prompt, task):
    """Generate bounded assistant text through LiteLLM, with provider-neutral parsing."""
    if problem := config_problem(p):
        raise ProviderError(problem)

    messages = [
        {"role": "system", "content": system_prompt},
        {"role": "user", "content": task},
    ]
    if len(json.dumps(messages, ensure_ascii=False).encode("utf-8")) > p.context_bytes + 8192:
        raise ProviderError("Agent context limit exceeded")

    try:
        import os
        import litellm
    except ImportError:
        raise ProviderError("LiteLLM is not installed; rebuild the Docker image") from None

    os.environ["LITELLM_LOCAL_MODEL_COST_MAP"] = "True"
    litellm.suppress_debug_info = True
    litellm.turn_off_message_logging = True
    for group in ("LiteLLM", "LiteLLM Router", "LiteLLM Proxy", "httpx", "httpcore", "openai"):
        logging.getLogger(group).setLevel(logging.CRITICAL)

    s = get_settings()
    kwargs = {
        "temperature": p.temperature,
        "max_tokens": p.max_tokens,
        "timeout": p.timeout,
        "num_retries": 0,
        "messages": messages,
    }

    if p.provider == "openrouter":
        # Nemotron 3.5 Lightning reasons by default. With small output budgets,
        # reasoning can consume every completion token before final JSON appears.
        # OpenRouter supports this switch for reasoning-capable models.
        kwargs.update(
            model=p.model,
            api_key=p.api_key,
            api_base="https://openrouter.ai/api/v1",
            reasoning={"enabled": False},
        )
    elif p.provider == "ollama":
        kwargs.update(model="ollama_chat/" + p.model, api_base=s.ollama_base_url)
    else:
        kwargs.update(model=p.model, api_key=p.api_key, api_base=s.model_api_base)

    # OpenRouter performs provider and model failover inside one request.
    # Retrying the same exhausted fallback chain only burns more free quota.
    attempts = 1 if p.provider == "openrouter" else get_settings().retries + 1
    for attempt in range(attempts):
        try:
            if p.provider == "openrouter" and s.openrouter_fallback_models:
                # OpenRouter's model-level fallback is a Chat Completions
                # extension. LiteLLM forwards OpenRouter fields via extra_body.
                def model_id(model):
                    # "openrouter/free" is a real OpenRouter router ID;
                    # other "openrouter/" prefixes are LiteLLM provider prefixes.
                    return model if model == "openrouter/free" else model.removeprefix("openrouter/")

                primary_id = model_id(p.model)
                fallback_models = [
                    model_id(model)
                    for model in s.openrouter_fallback_models
                    if model_id(model) != primary_id
                ]
                if fallback_models:
                    kwargs["extra_body"] = {"models": fallback_models}

            response = litellm.completion(**kwargs)
            served_model = _get_field(response, "model", None)
            if isinstance(served_model, str) and served_model.strip():
                last_models[p] = served_model.strip()
            else:
                last_models[p] = p.model
            return _response_text(response)
        except ProviderError:
            raise
        except Exception as exc:
            reason, retry = classify(exc)
            if not retry or attempt + 1 >= attempts:
                raise ProviderError(f"Model generation failed: {reason}") from exc
            time.sleep(2 ** attempt)

    raise ProviderError("Model returned no response")


def status(name="report"):
    p = get_settings().profiles[name]
    problem = config_problem(p)
    local = p.provider in ("offline", "demo")
    ok, detail, at = last.get(
        p,
        (
            True if local else None,
            "Local deterministic mode" if local else "Untested",
            None,
        ),
    )
    return {
        "agent": p.agent,
        "provider": p.provider,
        "model": p.model,
        "last_used_model": last_models.get(p),
        "fallback_models": list(get_settings().openrouter_fallback_models) if p.provider == "openrouter" else [],
        "healthy": False if problem else ok,
        "detail": problem or detail,
        "checked_at": at,
        "credential_configured": bool(p.api_key),
    }


def remember(p, ok, detail):
    """Store sanitized model health information."""
    last[p] = (ok, str(detail)[:250], now())

    
def last_used_model(p):
    """Return the provider-reported model that served the latest successful request."""
    return last_models.get(p)
