"""Evidence registration and integrity verification facade."""

from app.evidence.register import append, get, list_for_job, verify

__all__ = ["append", "get", "list_for_job", "verify"]
