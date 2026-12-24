"""Append-only evidence register backed by canonical SQLite records and SHA-256 hashes."""

from app.database import models
from app.models.schemas import Evidence


def append(item: Evidence | dict) -> Evidence:
    """Redact and register evidence, returning the exact persisted record and digest."""
    return Evidence.model_validate(models.add_evidence(item))


def get(evidence_id: str) -> Evidence | None:
    item = models.get_evidence(evidence_id)
    return Evidence.model_validate(item) if item else None


def list_for_job(job_id: str, *, limit: int = 200, offset: int = 0) -> list[Evidence]:
    return [Evidence.model_validate(item) for item in models.list_evidence(job_id, limit, offset)]


def verify(evidence_id: str) -> dict:
    return models.verify_evidence(evidence_id)
