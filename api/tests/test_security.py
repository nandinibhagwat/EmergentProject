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
