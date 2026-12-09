"""Signed session tokens (JWT, HS256) carried in an HttpOnly cookie."""

import secrets
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from uuid import UUID

import jwt

from app.config import get_settings

SESSION_COOKIE = "sg_session"
CSRF_COOKIE = "sg_csrf"
_ALGORITHM = "HS256"
_ISSUER = "shipgate"


@dataclass(frozen=True)
class SessionClaims:
    user_id: UUID
    token_version: int


def create_session_token(user_id: UUID, token_version: int) -> str:
    settings = get_settings()
    now = datetime.now(UTC)
    payload = {
        "sub": str(user_id),
        "tv": token_version,
        "iat": now,
        "exp": now + timedelta(hours=settings.session_hours),
        "iss": _ISSUER,
        "jti": secrets.token_urlsafe(16),
    }
    return jwt.encode(payload, settings.secret_key, algorithm=_ALGORITHM)


def read_session_token(token: str) -> SessionClaims | None:
    try:
        payload = jwt.decode(
            token,
            get_settings().secret_key,
            algorithms=[_ALGORITHM],  # never accept "none" or a different algorithm
            issuer=_ISSUER,
            options={"require": ["sub", "exp", "iat", "iss", "tv"]},
        )
        return SessionClaims(user_id=UUID(payload["sub"]), token_version=int(payload["tv"]))
    except (jwt.PyJWTError, ValueError, TypeError):
        return None


def new_csrf_token() -> str:
    return secrets.token_urlsafe(32)
