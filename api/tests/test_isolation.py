"""Tenant isolation: one team must never see or change another team's data."""

import uuid

from sqlalchemy import select, text

from app.db import session_for
from app.models import Project, User

REPO = "https://github.com/acme/shop"


def _personal_team(c):
    return c.get("/api/teams").json()[0]["id"]


def test_projects_are_invisible_to_other_teams(signed_up):
    alice, _ = signed_up()
    bob, _ = signed_up()
    team = _personal_team(alice)
    p = alice.post(f"/api/teams/{team}/projects", json={"name": "Shop", "repo_url": REPO})
    assert p.status_code == 201, p.text
    pid = p.json()["id"]

    assert bob.get(f"/api/projects/{pid}").status_code == 404
    assert bob.get(f"/api/teams/{team}/projects").status_code == 404
    assert bob.delete(f"/api/projects/{pid}").status_code == 404
    assert (
        bob.post(f"/api/teams/{team}/projects", json={"name": "X", "repo_url": REPO}).status_code
        == 404
    )
    assert bob.get(f"/api/teams/{team}/members").status_code == 404


def test_rls_blocks_unfiltered_queries_at_the_database(signed_up):
    """Even a query with no team filter returns only the caller's rows."""
    alice, _ = signed_up()
    bob, _ = signed_up()
    team = _personal_team(alice)
    alice.post(f"/api/teams/{team}/projects", json={"name": "Secret", "repo_url": REPO})
    bob_id = uuid.UUID(bob.get("/api/auth/me").json()["id"])

    with session_for(bob_id) as db:
        assert db.scalars(select(Project).where(Project.team_id == uuid.UUID(team))).all() == []
        assert [u.id for u in db.scalars(select(User))] == [bob_id]
    with session_for(None) as db:
        assert db.scalars(select(Project)).all() == []
        assert db.scalars(select(User)).all() == []


def test_rls_rejects_insert_into_foreign_team(signed_up):
    alice, _ = signed_up()
    bob, _ = signed_up()
    team = uuid.UUID(_personal_team(alice))
    bob_id = uuid.UUID(bob.get("/api/auth/me").json()["id"])
    try:
        with session_for(bob_id) as db:
            db.add(Project(team_id=team, name="Injected", repo_url=REPO, created_by=bob_id))
            db.flush()
        raise AssertionError("insert should have been refused")
    except Exception as exc:  # psycopg raises InsufficientPrivilege via SQLAlchemy
        assert "row-level security" in str(exc)


def test_app_role_cannot_bypass_or_create_users_directly():
    with session_for(None) as db:
        assert db.scalar(text("SELECT current_user")) == "shipgate_app"
        assert (
            db.scalar(text("SELECT rolbypassrls FROM pg_roles WHERE rolname = current_user"))
            is False
        )


def test_member_roles(signed_up):
    owner, _ = signed_up()
    member, member_email = signed_up()
    team = owner.post("/api/teams", json={"name": "Agency"}).json()["id"]
    r = owner.post(f"/api/teams/{team}/members", json={"email": member_email, "role": "member"})
    assert r.status_code == 201, r.text

    assert any(t["id"] == team and t["role"] == "member" for t in member.get("/api/teams").json())
    pid = member.post(
        f"/api/teams/{team}/projects", json={"name": "Site", "repo_url": REPO}
    ).json()["id"]
    emails = [m["email"] for m in owner.get(f"/api/teams/{team}/members").json()]
    assert member_email in emails

    # Members can add projects but not delete them or add people.
    assert member.delete(f"/api/projects/{pid}").status_code == 403
    assert (
        member.post(f"/api/teams/{team}/members", json={"email": member_email}).status_code == 403
    )
    assert owner.delete(f"/api/projects/{pid}").status_code == 204


def test_project_validation(signed_up):
    c, _ = signed_up()
    team = _personal_team(c)
    bad = [
        {"name": "a", "repo_url": "https://gitlab.com/a/b"},
        {"name": "a", "repo_url": "javascript:alert(1)"},
        {"name": "a", "repo_url": REPO, "preview_url": "http://insecure.example"},
        {"name": "a", "repo_url": REPO, "preview_url": "https://user:pw@example.com"},
        {"name": "   ", "repo_url": REPO},
        {"name": "a", "repo_url": REPO, "extra": 1},
    ]
    for body in bad:
        assert c.post(f"/api/teams/{team}/projects", json=body).status_code == 422, body
    ok = c.post(f"/api/teams/{team}/projects", json={"name": "a", "repo_url": REPO + "/"})
    assert ok.status_code == 201
    assert ok.json()["repo_url"] == REPO
    dup = c.post(f"/api/teams/{team}/projects", json={"name": "a", "repo_url": REPO})
    assert dup.status_code == 409


def test_every_transaction_runs_as_the_restricted_role():
    from app.config import get_settings

    with session_for(None) as db:
        assert db.scalar(text("SELECT current_user")) == get_settings().app_db_role
        # Even if the connection's role were reset (as a transaction pooler can do),
        # the transaction itself sets the role again.
        db.execute(text("RESET ROLE"))
    with session_for(None) as db:
        assert db.scalar(text("SELECT current_user")) == get_settings().app_db_role
