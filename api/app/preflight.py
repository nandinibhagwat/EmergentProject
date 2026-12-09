"""Startup checks with plain-language errors, run before migrations.

Hosting dashboards show only the last log lines of a failed start, so this
prints one clear line per problem (never the password) and exits non-zero.
"""

import sys

from pydantic import ValidationError
from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url


def main() -> int:
    from app.config import Settings

    try:
        settings = Settings()  # type: ignore[call-arg]
    except ValidationError as exc:
        for err in exc.errors():
            field = ".".join(str(p) for p in err["loc"]).upper()
            print(f"PREFLIGHT FAILED: environment variable {field}: {err['msg']}")
        return 1
    try:
        url = make_url(settings.database_url)
    except Exception:  # noqa: BLE001
        print("PREFLIGHT FAILED: DATABASE_URL is not a valid postgresql:// connection string")
        return 1
    where = f"{url.host}/{url.database} as {url.username}"
    if url.host and "-pooler" in url.host:
        print("PREFLIGHT NOTE: DATABASE_URL uses a pooled host; the direct host is recommended")
    try:
        engine = create_engine(settings.database_url, connect_args={"connect_timeout": 20})
        with engine.connect() as conn:
            version = conn.scalar(text("SHOW server_version"))
            can_create_roles = conn.scalar(
                text("SELECT rolcreaterole OR rolsuper FROM pg_roles WHERE rolname = current_user")
            )
        engine.dispose()
    except Exception as exc:  # noqa: BLE001
        reason = str(getattr(exc, "orig", exc)).splitlines()[0]
        print(f"PREFLIGHT FAILED: cannot connect to {where}: {reason}")
        return 1
    if not can_create_roles:
        print(f"PREFLIGHT FAILED: {url.username} cannot create roles (CREATEROLE is needed once)")
        return 1
    print(f"PREFLIGHT OK: Postgres {version} at {where}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
