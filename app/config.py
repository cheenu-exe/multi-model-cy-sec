"""Configuration snapshot. Secrets stay in memory and are never serialized to jobs."""

import hashlib
import os
from functools import lru_cache
from pathlib import Path
from typing import Literal

from dotenv import dotenv_values
from pydantic import BaseModel, ConfigDict, Field

ROOT = Path(__file__).resolve().parent.parent
ROLES = ("recon", "vapt", "pentest", "report")


class Profile(BaseModel):
    model_config = ConfigDict(frozen=True, hide_input_in_errors=True)
    agent: str
    provider: Literal["demo", "offline", "openrouter", "ollama", "external"]
    model: str = Field(max_length=160, pattern=r"^[a-zA-Z0-9._:/-]*$")
    temperature: float = Field(ge=0, le=1)
    max_tokens: int = Field(ge=64, le=4096)
    timeout: int = Field(ge=1, le=180)
    context_bytes: int = Field(ge=4096, le=32000)
    api_key: str = Field(default="", repr=False, exclude=True)

    @property
    def credential_fingerprint(self) -> str:
        return hashlib.sha256(self.api_key.encode()).hexdigest()[:16] if self.api_key else "none"


class Settings:
    def __init__(self):
        env = {
            **dotenv_values(os.getenv("PARS_ENV_FILE", ROOT / ".env"), interpolate=False),
            **os.environ,
        }

        def s(k, d=""):
            return str(env.get(k) or d).strip()

        self.api_key = s("API_KEY")
        self.api_host = s("API_HOST", "127.0.0.1")
        self.api_port = int(s("API_PORT", 8000))
        self.cors_origins = [o.strip() for o in s("CORS_ORIGINS").split(",") if o.strip()]
        if "*" in self.cors_origins:
            raise ValueError("Use explicit CORS origins")
        self.rate_limit = max(1, min(int(s("RATE_LIMIT_PER_MINUTE", 120)), 1000))
        self.docs_enabled = s("DOCS_ENABLED", "true").lower() == "true"
        self.data_dir = Path(s("DATA_DIR") or ROOT / "data")
        self.log_dir = Path(s("LOG_DIR") or ROOT / "logs")
        self.db_path = self.data_dir / "pars.db"
        self.tunnel_url_file = self.data_dir / "tunnel_url.txt"
        self.model_provider = s("MODEL_PROVIDER", "demo").lower()
        self.model_api_key = s("MODEL_API_KEY")
        self.openrouter_key = s("OPENROUTER_API_KEY")
        self.openrouter_fallback_models = [
            item.strip() for item in s("OPENROUTER_FALLBACK_MODELS", "openrouter/free").split(",")
            if item.strip()
        ]
        self.model_api_base = s("MODEL_API_BASE")
        self.ollama_base_url = s("OLLAMA_BASE_URL").rstrip("/")
        self.ollama_model = s("OLLAMA_MODEL")
        self.retries = min(2, max(0, int(s("MODEL_MAX_RETRIES", 1))))
        self.active_scanning_enabled = s("ACTIVE_SCANNING_ENABLED", "false").lower() == "true"
        self.max_scan_seconds = min(900, max(30, int(s("MAX_SCAN_SECONDS", 300))))
        self.max_scan_output_bytes = min(2_000_000, max(64_000, int(s("MAX_SCAN_OUTPUT_BYTES", 500_000))))
        self.scan_rate = min(10, max(1, int(s("SCAN_RATE", 5))))
        self.profiles = {}
        if self.model_provider not in ("demo", "offline", "openrouter", "ollama", "external"):
            raise ValueError("MODEL_PROVIDER must be demo, offline, openrouter, ollama or external")
        legacy_names = {"recon": "INVENTORY", "vapt": "PRIORITY", "pentest": "REVIEW"}
        for name in ROLES:
            k = name.upper()
            legacy = legacy_names.get(name, "")
            provider = s(k + "_PROVIDER", s(legacy + "_PROVIDER", self.model_provider) if legacy else self.model_provider).lower()
            if provider not in ("demo", "offline", "openrouter", "external", "ollama"):
                raise ValueError("Choose demo, offline, openrouter, external or ollama for " + k)
            model = s(k + "_MODEL", s(legacy + "_MODEL", self.ollama_model if provider == "ollama" else "") if legacy else (self.ollama_model if provider == "ollama" else ""))
            if provider in ("demo", "offline"):
                model = provider + "/" + name
            key = s(k + "_API_KEY", s(legacy + "_API_KEY") if legacy else "")
            if not key:
                key = self.openrouter_key if provider == "openrouter" else self.model_api_key
            if any(secret and secret in model for secret in (self.api_key, self.openrouter_key, self.model_api_key, key)):
                raise ValueError("Secret in model ID")
            self.profiles[name] = Profile(
                agent=name,
                provider=provider,
                model=model,
                temperature=float(s(k + "_TEMPERATURE", s(legacy + "_TEMPERATURE", 0.2 if name == "report" else 0.1) if legacy else (0.2 if name == "report" else 0.1))),
                max_tokens=int(s(k + "_MAX_TOKENS", s(legacy + "_MAX_TOKENS", 512) if legacy else 512)),
                timeout=int(s(k + "_TIMEOUT", s(legacy + "_TIMEOUT", s("MODEL_TIMEOUT", 60)) if legacy else s("MODEL_TIMEOUT", 60))),
                context_bytes=int(s(k + "_CONTEXT_BYTES", s(legacy + "_CONTEXT_BYTES", 12000) if legacy else 12000)),
                api_key=key,
            )

    @property
    def demo(self):
        return self.model_provider == "demo"

    @property
    def offline(self):
        return self.model_provider in ("demo", "offline")


def profile_snapshot():
    """Non-secret, change-detection snapshot stored with a queued job."""
    s = get_settings()
    return {
        name: {
            "provider": p.provider,
            "model": p.model,
            "credential_fingerprint": p.credential_fingerprint,
            "temperature": p.temperature,
            "max_tokens": p.max_tokens,
            "timeout": p.timeout,
            "context_bytes": p.context_bytes,
        }
        for name, p in s.profiles.items()
    }


@lru_cache
def get_settings():
    return Settings()
