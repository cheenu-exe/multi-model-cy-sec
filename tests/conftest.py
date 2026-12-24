import secrets

import pytest
from fastapi.testclient import TestClient

from app.config import get_settings

KEY = secrets.token_urlsafe(32)
AUTH = {"X-API-Key": KEY}


@pytest.fixture
def configure(tmp_path, monkeypatch):
    """Isolated settings per test; never reads the real .env."""

    def apply(**env):
        base = {
            "PARS_ENV_FILE": str(tmp_path / "none"),
            "API_KEY": KEY,
            "DATA_DIR": str(tmp_path / "data"),
            "LOG_DIR": str(tmp_path / "logs"),
            "MODEL_PROVIDER": "demo",
            "ACTIVE_SCANNING_ENABLED": "false",
            "SUBDOMAIN_ENUM_ENABLED": "false",
            "CVE_LOOKUP_ENABLED": "false",
            "RATE_LIMIT_PER_MINUTE": "1000",
            "OLLAMA_BASE_URL": "",
            "OLLAMA_MODEL": "",
            "MODEL_NAME": "",
            "MODEL_API_KEY": "",
        }
        from app.config import ROLES

        for n in ROLES:
            for tag in ("PROVIDER", "MODEL", "TIMEOUT", "TEMPERATURE", "MAX_TOKENS", "CONTEXT_BYTES"):
                base[n.upper() + "_" + tag] = ""
        base["OPENROUTER_API_KEY"] = ""
        for key, value in {**base, **env}.items():
            monkeypatch.setenv(key, value)
        get_settings.cache_clear()
        from app.models import provider
        from app.workers.job_worker import worker

        worker._stop.clear()
        provider.last.clear()

    apply()
    yield apply
    get_settings.cache_clear()


@pytest.fixture
def client(configure):
    from app.main import create_app

    with TestClient(create_app(start_worker=False)) as c:
        c.headers.update(AUTH)
        yield c
