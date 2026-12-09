from tests.conftest import PASSWORD, unique_email


def test_state_change_without_csrf_header_is_rejected(signed_up):
    c, _ = signed_up()
    r = c.post("/api/teams", json={"name": "x"}, headers={"X-CSRF-Token": "wrong"})
    assert r.status_code == 403


def test_login_requires_json_body(client):
    r = client.post("/api/auth/login", data={"email": unique_email(), "password": PASSWORD})
    assert r.status_code == 415


def test_security_headers(client):
    r = client.get("/api/health")
    assert r.status_code == 200
    assert "frame-ancestors 'none'" in r.headers["content-security-policy"]
    assert r.headers["x-content-type-options"] == "nosniff"
    assert r.headers["x-frame-options"] == "DENY"
    assert r.headers["cache-control"] == "no-store"


def test_unknown_host_rejected(app):
    from fastapi.testclient import TestClient

    r = TestClient(app, base_url="http://evil.example").get("/api/health")
    assert r.status_code == 400


def test_ready_checks_database(client):
    assert client.get("/api/ready").json() == {"status": "ready"}


def test_render_hostnames_are_trusted_automatically(monkeypatch):
    from app.config import Settings

    monkeypatch.setenv("RENDER_EXTERNAL_HOSTNAME", "shipgate-x1.onrender.com")
    monkeypatch.setenv("RENDER_EXTERNAL_URL", "https://shipgate-x1.onrender.com")
    s = Settings(allowed_hosts="example.com")
    assert s.allowed_host_list == [
        "example.com",
        "localhost",
        "127.0.0.1",
        "shipgate-x1.onrender.com",
    ]
    assert s.base_url == "https://shipgate-x1.onrender.com"
    assert (
        Settings(public_base_url="https://ship.example.com").base_url == "https://ship.example.com"
    )


def test_pasted_database_urls_are_cleaned():
    from app.config import Settings

    for raw in (
        "  postgresql://u:p@h/db?sslmode=require \n",
        "psql 'postgresql://u:p@h/db?sslmode=require'",
        '"postgres://u:p@h/db?sslmode=require"',
    ):
        assert (
            Settings(database_url=raw).database_url
            == "postgresql+psycopg://u:p@h/db?sslmode=require"
        )
