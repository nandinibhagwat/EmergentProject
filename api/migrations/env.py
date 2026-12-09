"""Alembic environment: migrations run as the database owner, not the app role."""

from alembic import context
from sqlalchemy import create_engine

from app.config import get_settings

settings = get_settings()


def run_migrations_online() -> None:
    engine = create_engine(settings.database_url)
    with engine.connect() as connection:
        context.configure(connection=connection, target_metadata=None)
        with context.begin_transaction():
            context.run_migrations()
    engine.dispose()


if context.is_offline_mode():
    raise SystemExit("Offline migrations are not supported; run against a database.")
run_migrations_online()
