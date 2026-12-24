"""API-key authentication (X-API-Key header or Bearer token)."""

import hmac

from fastapi import HTTPException, Security
from fastapi.security import APIKeyHeader, HTTPAuthorizationCredentials, HTTPBearer

from app.config import get_settings

api_key_header = APIKeyHeader(name="X-API-Key", auto_error=False)
bearer = HTTPBearer(auto_error=False)


def require_api_key(
    header: str | None = Security(api_key_header),
    token: HTTPAuthorizationCredentials | None = Security(bearer),
) -> None:
    expected = get_settings().api_key
    if len(expected) < 24:  # fail closed: the server may be reachable from the internet
        raise HTTPException(
            503, "API_KEY is missing or shorter than 24 characters; run scripts/install.sh"
        )
    supplied = header or (token.credentials if token else "")
    if not hmac.compare_digest(supplied.encode(), expected.encode()):
        raise HTTPException(401, "Missing or invalid API key")
