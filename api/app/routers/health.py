"""Liveness and readiness checks for the hosting platform."""

from fastapi import APIRouter, HTTPException
from sqlalchemy import text

from app.db import session_for

router = APIRouter(prefix="/api", tags=["health"])


@router.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}


@router.get("/ready")
def ready() -> dict[str, str]:
    try:
        with session_for(None) as db:
            db.execute(text("SELECT 1"))
    except Exception:
        raise HTTPException(503, detail="database unavailable") from None
    return {"status": "ready"}
