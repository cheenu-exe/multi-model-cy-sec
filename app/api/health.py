"""Unauthenticated liveness probe. Reveals nothing about the configuration."""

from secrets import token_hex

from fastapi import APIRouter

from app import __version__

INSTANCE = token_hex(16)
router = APIRouter(tags=["system"])


@router.get("/health")
def health():
    return {"instance": INSTANCE, "status": "ok", "service": "redteam-ai-server", "version": __version__}
