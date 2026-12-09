from app.security.tokens import CSRF_COOKIE, SESSION_COOKIE
from tests.conftest import PASSWORD, unique_email


def test_signup_sets_secure_session_and_creates_personal_team(signed_up):
    c, email = signed_up()
    assert c.get("/api/auth/me").json()["email"] == email
    teams = c.get("/api/teams").json()
    assert [(t["name"], t["role"]) for t in teams] == [("Personal", "owner")]


def test_session_cookie_flags(client):
    r = client.post("/api/auth/signup", json={"email": unique_email(), "password": PASSWORD})
    cookies = r.headers.get_list("set-cookie")
    session = next(c for c in cookies if c.startswith(SESSION_COOKIE + "="))
    assert "HttpOnly" in session
    assert "SameSite=lax" in session
    csrf = next(c for c in cookies if c.startswith(CSRF_COOKIE + "="))
    assert "HttpOnly" not in csrf


def test_duplicate_email_is_rejected_case_insensitively(client):
    email = unique_email()
    assert (
        client.post("/api/auth/signup", json={"email": email, "password": PASSWORD}).status_code
        == 201
    )
    r = client.post("/api/auth/signup", json={"email": email.upper(), "password": PASSWORD})
    assert r.status_code == 409


def test_weak_password_rejected_without_echoing_it(client):
    r = client.post("/api/auth/signup", json={"email": unique_email(), "password": "short"})
    assert r.status_code == 422
    assert "short" not in r.text


def test_login_logout_flow(signed_up, make_client):
    _, email = signed_up()
    c = make_client()
    assert c.get("/api/auth/me").status_code == 401
    assert (
        c.post("/api/auth/login", json={"email": email, "password": "wrong password!!"}).status_code
        == 401
    )
    assert c.post("/api/auth/login", json={"email": email, "password": PASSWORD}).status_code == 200
    assert c.get("/api/auth/me").status_code == 200
    assert c.post("/api/auth/logout").status_code == 204
    assert c.get("/api/auth/me").status_code == 401


def test_unknown_email_gets_same_error_as_wrong_password(client):
    r = client.post("/api/auth/login", json={"email": unique_email(), "password": PASSWORD})
    assert r.status_code == 401
    assert r.json()["detail"] == "Email or password is wrong"


def test_logout_everywhere_revokes_other_sessions(signed_up, make_client):
    c1, email = signed_up()
    c2 = make_client()
    c2.post("/api/auth/login", json={"email": email, "password": PASSWORD})
    assert c2.get("/api/auth/me").status_code == 200
    assert c1.post("/api/auth/logout-all").status_code == 204
    assert c2.get("/api/auth/me").status_code == 401


def test_tampered_token_rejected(signed_up):
    c, _ = signed_up()
    stored = next(k for k in c.cookies.jar if k.name == SESSION_COOKIE)
    token = stored.value
    c.cookies.delete(SESSION_COOKIE)  # replace the cookie, not add a second one
    c.cookies.set(
        SESSION_COOKIE,
        token[:-2] + ("aa" if not token.endswith("aa") else "bb"),
        domain=stored.domain,
        path=stored.path,
    )
    assert c.get("/api/auth/me").status_code == 401


def test_login_is_rate_limited(client):
    body = {"email": unique_email(), "password": PASSWORD}
    codes = [client.post("/api/auth/login", json=body).status_code for _ in range(11)]
    assert codes[-1] == 429
    assert set(codes[:10]) == {401}
