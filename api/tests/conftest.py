"""Test setup: a real Postgres database, migrated from scratch, so RLS is exercised.

Set DATABASE_URL to an empty database owned by a NON-superuser role with
CREATEROLE (superusers bypass row-level security). CI does this; see
.github/workflows/ci.yml.
"""

import os
import uuid

import pytest

os.environ.setdefault("ENV", "test")
# Tests never call the OSV vulnerability database: results change over time.
os.environ.setdefault("OSV_ENABLED", "false")
os.environ.setdefault(
    "SECRET_KEY",
    "test-secret-key-that-is-long-enough-1234567890",  # gitleaks:allow (test-only dummy)
)
os.environ.setdefault(
    "DATABASE_URL", "postgresql+psycopg://shipgate_owner:shipgate@localhost:5432/shipgate_test"
)

from alembic import command  # noqa: E402
from alembic.config import Config  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402
from sqlalchemy import create_engine, text  # noqa: E402

from app.config import get_settings  # noqa: E402
from app.security.tokens import CSRF_COOKIE  # noqa: E402

API_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


@pytest.fixture(scope="session", autouse=True)
def migrated_db():
    engine = create_engine(get_settings().database_url)
    with engine.begin() as conn:
        is_super = conn.scalar(text("SELECT rolsuper FROM pg_roles WHERE rolname = current_user"))
        assert not is_super, "Run tests as a non-superuser owner, or RLS will not be tested"
        conn.execute(text("DROP SCHEMA IF EXISTS sg CASCADE"))
        conn.execute(text("DROP SCHEMA IF EXISTS public CASCADE"))
        conn.execute(text("CREATE SCHEMA public"))
    engine.dispose()
    cfg = Config(os.path.join(API_DIR, "alembic.ini"))
    cfg.set_main_option("script_location", os.path.join(API_DIR, "migrations"))
    command.upgrade(cfg, "head")
    yield


@pytest.fixture
def app():
    from app.main import app as fastapi_app

    fastapi_app.state.auth_limiter.reset()
    return fastapi_app


class ApiClient(TestClient):
    """TestClient that echoes the CSRF cookie, as the web app does."""

    def request(self, method, url, **kwargs):
        token = self.cookies.get(CSRF_COOKIE)
        if token and method.upper() in {"POST", "PUT", "PATCH", "DELETE"}:
            kwargs.setdefault("headers", {})
            kwargs["headers"] = {"X-CSRF-Token": token, **(kwargs["headers"] or {})}
        return super().request(method, url, **kwargs)


@pytest.fixture
def make_client(app):
    def _make() -> ApiClient:
        return ApiClient(app)

    return _make


@pytest.fixture
def client(make_client):
    return make_client()


PASSWORD = "correct horse battery staple"


def unique_email() -> str:
    return f"user-{uuid.uuid4().hex[:12]}@example.com"


@pytest.fixture
def signed_up(make_client):
    """Return a factory: a client signed in as a brand-new user, plus their email."""

    def _make():
        c = make_client()
        email = unique_email()
        r = c.post("/api/auth/signup", json={"email": email, "password": PASSWORD})
        assert r.status_code == 201, r.text
        return c, email

    return _make


@pytest.fixture(autouse=True)
def no_triage_coverage_pass(request, monkeypatch):
    """Scripted agents play back a fixed list of answers per stage; the triage coverage
    pass would use up answers meant for later stages. Its own tests turn it back on."""
    if "coverage" not in request.node.name:
        monkeypatch.setattr("app.agent.triage.MAX_COVERAGE_FILES", 0)
    if "second_look" not in request.node.name:
        monkeypatch.setattr("app.agent.triage.SECOND_LOOK_ENABLED", False)
