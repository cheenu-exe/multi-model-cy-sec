"""Conservative secret redaction for logs, assessment evidence and model context."""

import json
import re

from app.config import get_settings

SENSITIVE_KEY_PARTS = (
    "authorization", "cookie", "password", "passwd", "secret", "api_key", "apikey",
    "access_token", "refresh_token", "private_key", "client_secret", "session_token",
)


def redact_text(text: str) -> str:
    settings = get_settings()
    secrets = [settings.api_key, settings.model_api_key, settings.openrouter_key]
    secrets.extend(profile.api_key for profile in settings.profiles.values())
    for secret in secrets:
        if secret and len(secret) >= 6:
            text = text.replace(secret, "[REDACTED]")
    patterns = [
        (r"(?i)(authorization\s*[:=]\s*(?:bearer|basic)\s+)[^\s,;]+", r"\1[REDACTED]"),
        (r"(?i)(set-cookie\s*[:=]\s*[^=;\s]+)=([^;,\s]+)", r"\1=[REDACTED]"),
        (r"(?i)((?:password|passwd|secret|api[_-]?key|access[_-]?token|refresh[_-]?token)\s*[:=]\s*)[\"']?[^,\s;\"']+", r"\1[REDACTED]"),
    ]
    for pattern, replacement in patterns:
        text = re.sub(pattern, replacement, text)
    return text


def _safe_cookie_attributes(value: str) -> str:
    """Discard cookie name/value but retain security directives for defensive analysis."""
    parts = str(value).split(";")
    retained = []
    for part in parts[1:]:
        name, _, setting = part.strip().partition("=")
        if name.lower() in ("httponly", "secure"):
            retained.append(name)
        elif name.lower() == "samesite" and setting.lower() in ("strict", "lax", "none"):
            retained.append("SameSite=" + setting)
    return "[REDACTED]" + ("; " + "; ".join(retained) if retained else "")


def _clean(value):
    if isinstance(value, dict):
        result = {}
        for key, item in value.items():
            k = str(key)
            normalized = k.lower().replace("-", "_")
            if normalized == "set_cookie" and isinstance(item, str):
                result[k] = _safe_cookie_attributes(item)
            elif any(part in normalized for part in SENSITIVE_KEY_PARTS):
                result[k] = "[REDACTED]"
            else:
                result[k] = _clean(item)
        return result
    if isinstance(value, list):
        return [_clean(item) for item in value[:500]]
    if isinstance(value, str):
        return redact_text(value[:100_000])
    return value


def sanitize_evidence_data(value: str) -> str:
    """Redact structured secrets and known credentials while preserving JSON when possible."""
    text = redact_text(str(value)[:100_000])
    try:
        parsed = json.loads(text)
    except (json.JSONDecodeError, TypeError):
        return text[:12000]
    return json.dumps(_clean(parsed), ensure_ascii=False, sort_keys=True, separators=(",", ":"))[:12000]


def contains_secret(value: str) -> bool:
    return sanitize_evidence_data(value) != value
