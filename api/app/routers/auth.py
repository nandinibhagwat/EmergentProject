"""Sign-up, login, logout and the current user."""

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from sqlalchemy import insert, text, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.config import get_settings
from app.db import session_for
from app.deps import anonymous_db, user_db
from app.models import AuditEvent, User
from app.schemas import Credentials, UserOut
from app.security.passwords import hash_password, needs_rehash, verify_password
from app.security.tokens import (
    CSRF_COOKIE,
    SESSION_COOKIE,
    create_session_token,
    new_csrf_token,
)

router = APIRouter(prefix="/api/auth", tags=["auth"])

_BAD_LOGIN = HTTPException(status.HTTP_401_UNAUTHORIZED, detail="Email or password is wrong")


def _rate_limit(request: Request) -> None:
    client = request.client.host if request.client else "unknown"
    if not request.app.state.auth_limiter.allow(client):
        raise HTTPException(
            status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many attempts. Try again in a minute.",
            headers={"Retry-After": "60"},
        )


def _start_session(response: Response, user_id, token_version: int) -> None:
    settings = get_settings()
    max_age = settings.session_hours * 3600
    secure = settings.is_production
    response.set_cookie(
        SESSION_COOKIE,
        create_session_token(user_id, token_version),
        max_age=max_age,
        httponly=True,
        secure=secure,
        samesite="lax",
        path="/",
    )
    # Readable by the page's own script so it can echo it in X-CSRF-Token.
    response.set_cookie(
        CSRF_COOKIE,
        new_csrf_token(),
        max_age=max_age,
        httponly=False,
        secure=secure,
        samesite="strict",
        path="/",
    )


@router.post(
    "/signup",
    status_code=status.HTTP_201_CREATED,
    response_model=UserOut,
    dependencies=[Depends(_rate_limit)],
)
def signup(body: Credentials, response: Response, db: Session = Depends(anonymous_db)) -> UserOut:
    try:
        user_id = db.scalar(
            text("SELECT sg.register_user(:email, :hash)"),
            {"email": str(body.email), "hash": hash_password(body.password)},
        )
    except IntegrityError:
        raise HTTPException(
            status.HTTP_409_CONFLICT, detail="That email is already registered"
        ) from None
    _start_session(response, user_id, 0)
    return UserOut(id=user_id, email=str(body.email))


@router.post("/login", response_model=UserOut, dependencies=[Depends(_rate_limit)])
def login(body: Credentials, response: Response, db: Session = Depends(anonymous_db)) -> UserOut:
    row = db.execute(
        text("SELECT * FROM sg.find_login(:email)"), {"email": str(body.email)}
    ).first()
    if not verify_password(body.password, row.password_hash if row else None) or row is None:
        raise _BAD_LOGIN
    with session_for(row.id) as udb:
        if needs_rehash(row.password_hash):
            udb.execute(
                update(User)
                .where(User.id == row.id)
                .values(password_hash=hash_password(body.password))
            )
        udb.execute(insert(AuditEvent).values(user_id=row.id, action="user.login"))
    _start_session(response, row.id, row.token_version)
    return UserOut(id=row.id, email=str(body.email))


@router.post("/logout", status_code=status.HTTP_204_NO_CONTENT)
def logout(response: Response) -> None:
    response.delete_cookie(SESSION_COOKIE, path="/")
    response.delete_cookie(CSRF_COOKIE, path="/")


@router.post("/logout-all", status_code=status.HTTP_204_NO_CONTENT)
def logout_everywhere(request: Request, response: Response, db: Session = Depends(user_db)) -> None:
    """Invalidate every session of this user by bumping the token version."""
    user: User = request.state.user
    db.execute(update(User).where(User.id == user.id).values(token_version=User.token_version + 1))
    response.delete_cookie(SESSION_COOKIE, path="/")
    response.delete_cookie(CSRF_COOKIE, path="/")


@router.get("/me", response_model=UserOut)
def me(request: Request, _db: Session = Depends(user_db)) -> UserOut:
    user: User = request.state.user
    return UserOut(id=user.id, email=user.email)
