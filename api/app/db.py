"""Database engine and sessions.

Tenant isolation is enforced by Postgres row-level security (see the first
migration). Every pooled connection switches to the restricted application role,
and every transaction records who is acting in the transaction-local setting
`app.user_id`. Policies read that setting, so a query that forgets a
`WHERE team_id = ...` still cannot return another team's rows.
"""

from collections.abc import Iterator
from contextlib import contextmanager
from functools import lru_cache
from uuid import UUID

from sqlalchemy import Engine, create_engine, event, text
from sqlalchemy.orm import Session, sessionmaker

from app.config import get_settings


@lru_cache
def get_engine() -> Engine:
    settings = get_settings()
    engine = create_engine(settings.database_url, pool_pre_ping=True, pool_size=5, max_overflow=5)
    role = settings.app_db_role  # validated as a plain identifier in Settings

    @event.listens_for(engine, "connect")
    def _drop_privileges(dbapi_conn, _record):  # pragma: no cover - exercised by every test
        with dbapi_conn.cursor() as cur:
            cur.execute(f'SET ROLE "{role}"')
        dbapi_conn.commit()

    return engine


@lru_cache
def _session_factory() -> sessionmaker[Session]:
    return sessionmaker(bind=get_engine(), autoflush=False, expire_on_commit=False)


def _set_actor(session: Session, user_id: UUID | None) -> None:
    # Also drop privileges per transaction: behind a transaction-mode pooler
    # (PgBouncer, Neon's "-pooler" host) a connection-level SET ROLE could be lost.
    session.execute(text(f'SET LOCAL ROLE "{get_settings().app_db_role}"'))
    session.execute(
        text("SELECT set_config('app.user_id', :uid, true)"),
        {"uid": str(user_id) if user_id else ""},
    )


@contextmanager
def session_for(user_id: UUID | None) -> Iterator[Session]:
    """A session whose single transaction acts as `user_id` (or anonymous)."""
    session = _session_factory()()
    try:
        with session.begin():
            _set_actor(session, user_id)
            yield session
    finally:
        session.close()
