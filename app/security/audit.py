"""Audit trail: every security-relevant action goes to the log file and SQLite."""

import logging
from logging.handlers import RotatingFileHandler

from app.config import get_settings
from app.database import models
from app.security.redaction import redact_text

logger = logging.getLogger("pars")


def setup_logging():
    log_dir = get_settings().log_dir
    log_dir.mkdir(parents=True, exist_ok=True, mode=0o750)
    fmt = logging.Formatter("%(asctime)s %(levelname)s %(name)s %(message)s")
    if not logger.handlers:
        for handler in (
            logging.StreamHandler(),
            RotatingFileHandler(log_dir / "server.log", maxBytes=2_000_000, backupCount=3),
        ):
            handler.setFormatter(fmt)
            logger.addHandler(handler)
        logger.setLevel(logging.INFO)


def redact(text: str) -> str:
    return redact_text(text)


def audit(event: str, detail: str = "", job_id: str | None = None, actor: str = "system"):
    detail = redact(str(detail))
    logger.info("audit actor=%s event=%s job=%s %r", actor, event, job_id or "-", detail[:500])
    models.add_log(job_id, actor, event, detail)
