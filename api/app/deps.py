"""Shared FastAPI dependencies: the signed-in user and a database session acting as them."""

from collections.abc import Iterator
from uuid import UUID

from fastapi import Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db import session_for
from app.models import User
from app.security.tokens import SESSION_COOKIE, read_session_token

_UNAUTHENTICATED = HTTPException(status.HTTP_401_UNAUTHORIZED, detail="Not signed in")


def current_user_id(request: Request) -> UUID:
    token = request.cookies.get(SESSION_COOKIE)
    claims = read_session_token(token) if token else None
    if claims is None:
        raise _UNAUTHENTICATED
    request.state.claims = claims
    return claims.user_id


def user_db(request: Request, user_id: UUID = Depends(current_user_id)) -> Iterator[Session]:
    """A transaction acting as the signed-in user. RLS limits it to their teams."""
    with session_for(user_id) as db:
        user = db.scalar(select(User).where(User.id == user_id))
        # A missing user or a stale token version (after logout everywhere) ends the session.
        if user is None or user.token_version != request.state.claims.token_version:
            raise _UNAUTHENTICATED
        request.state.user = user
        yield db


def anonymous_db() -> Iterator[Session]:
    with session_for(None) as db:
        yield db
