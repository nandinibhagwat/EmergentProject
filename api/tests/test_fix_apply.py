"""Tradeoffs on every fix, and Fix it: a pull request only after explicit approval."""

import base64
import json

import httpx
import pytest
from sqlalchemy import create_engine, text

from app.agent import tradeoffs
from app.agent.fixes import apply_edits, unified_diff
from app.analysis.repo import Repo
from app.analysis.report import build_report
from app.config import get_settings
from app.scans.fix_pr import ApplyError, open_fix_pr
from tests.samples import clean_app
from tests.test_agent import DONE, FILES, NO_FEATURES, agent, first_payload, response, tool_use
from tests.test_scans import _project, drain

AUTH = (
    "const jwt = require('jsonwebtoken');\n"
    "const secret = 'dev-secret';\n"
    "module.exports = (t) => jwt.verify(t, secret);\n"
)
FIXED = AUTH.replace(
    "const secret = 'dev-secret';",
    "const secret = process.env.JWT_SECRET;\n"
    "if (!secret) throw new Error('JWT_SECRET is not set');",
)
EDITS = [
    {
        "file": "auth.js",
        "find": "const secret = 'dev-secret';",
        "replace": "const secret = process.env.JWT_SECRET;\n"
        "if (!secret) throw new Error('JWT_SECRET is not set');",
    }
]


def test_checks_find_new_env_vars_and_raise_the_risk():
    t = tradeoffs.build(
        {"auth.js": AUTH},
        {"auth.js": FIXED},
        {
            "risk": "low",
            "effort": "Set the variable and redeploy",
            "might_break": ["Tokens signed with the old secret stop working; users sign in again."],
            "behaviour_changes": [],
            "config_needed": ["none"],
            "migration_steps": [],
            "performance": "",
        },
    )
    kinds = [(i["kind"], i["by"]) for i in t["items"]]
    assert ("config", "check") in kinds and ("breaks", "agent") in kinds
    assert any("JWT_SECRET" in i["text"] for i in t["items"])
    assert not any(i["text"] == "none" for i in t["items"])  # padding dropped
    assert t["risk"] == "medium" and t["risk_by"] == "check"  # never below what checks imply
    assert t["size"] == "1 file, +2 / -1 lines"


def test_risk_from_the_agent_is_kept_when_higher_and_defaults_without_it():
    t = tradeoffs.build({"a.py": "x = 1\n"}, {"a.py": "x = 2\n"}, {"risk": "high"})
    assert t["risk"] == "high" and t["risk_by"] == "agent"
    t = tradeoffs.build({"a.py": "x = 1\n"}, {"a.py": "x = 2\n"}, None)
    assert t["risk"] == "low" and t["from_agent"] is False and t["effort"]


def test_secret_rotation_and_dependency_changes_are_listed():
    t = tradeoffs.build(
        {"package.json": "{}"}, {"package.json": '{"a":1}'}, {}, follow_up="Rotate the key."
    )
    texts = {i["kind"]: i["text"] for i in t["items"]}
    assert "package.json" in texts["compat"] and texts["migration"] == "Rotate the key."


def test_every_fix_carries_tradeoffs_edits_and_an_approval_key():
    state = {}

    def turn1(req):
        issue = next(i for i in first_payload(req) if "SQL" in i["title"])
        state["iid"] = issue["issue_id"]
        args = {
            "issue_id": issue["issue_id"],
            "summary": "Pass the id as a query parameter.",
            "edits": [
                {
                    "file": "server.js",
                    "find": "pool.query(`SELECT * FROM items WHERE id = ${req.query.id}`)",
                    "replace": "pool.query('SELECT * FROM items WHERE id = $1', [req.query.id])",
                }
            ],
            "tradeoffs": {
                "risk": "low",
                "effort": "Merge and redeploy",
                "might_break": [],
                "behaviour_changes": ["Ids that are not numbers now return no rows."],
                "config_needed": [],
                "migration_steps": [],
                "performance": "",
            },
        }
        return response([tool_use("propose_fix", args, 1)])

    a = agent([DONE, *NO_FEATURES, turn1])
    report = build_report(Repo.from_dict(FILES), agent=a)
    schema = next(t for t in a.client.requests[-1]["tools"] if t["name"] == "propose_fix")
    assert "tradeoffs" in schema["input_schema"]["required"]
    fix = next(x for x in report["fixes"] if "SQL" in x["title"])
    assert fix["verified"] is True
    assert fix["tradeoffs"]["risk"] == "low"
    assert fix["tradeoffs"]["items"][0]["kind"] == "behaviour"
    assert fix["edits"][0]["file"] == "server.js"
    assert fix["approval_key"] == tradeoffs.approval_key(fix)
    assert "Hunter2Secret" not in json.dumps(report)


# --- opening the pull request against a stand-in for GitHub ---------------------------


def fake_github(files: dict[str, str], push: bool = True):
    calls = []

    def handler(request: httpx.Request) -> httpx.Response:
        path, method = request.url.path, request.method
        body = json.loads(request.content) if request.content else None
        calls.append((method, path, body))
        assert request.headers["authorization"] == "Bearer ghp_test_token_1234567890"
        base = "/repos/acme/shop"
        if method == "GET" and path == base:
            return httpx.Response(
                200, json={"default_branch": "main", "permissions": {"push": push}}
            )
        if method == "GET" and path.startswith(base + "/contents/"):
            name = path[len(base + "/contents/") :]
            assert request.url.params["ref"] == "abc123"
            content = base64.b64encode(files[name].encode()).decode()
            return httpx.Response(200, json={"encoding": "base64", "content": content})
        if method == "GET" and path.startswith(base + "/branches/"):
            return httpx.Response(404, json={})
        if method == "GET" and path == base + "/git/commits/abc123":
            return httpx.Response(200, json={"tree": {"sha": "tree0"}})
        if method == "POST" and path == base + "/git/trees":
            return httpx.Response(201, json={"sha": "tree1"})
        if method == "POST" and path == base + "/git/commits":
            return httpx.Response(201, json={"sha": "commit1"})
        if method == "POST" and path == base + "/git/refs":
            return httpx.Response(201, json={})
        if method == "POST" and path == base + "/pulls":
            return httpx.Response(
                201, json={"html_url": "https://github.com/acme/shop/pull/7", "number": 7}
            )
        return httpx.Response(500)

    return httpx.MockTransport(handler), calls


def make_fix(files=None) -> dict:
    repo = Repo(files=files or {"auth.js": AUTH})
    changed, err = apply_edits(repo, EDITS)
    assert err is None
    fix = {
        "fingerprint": "f1a2b3c4d5e6",
        "title": "Hard-coded JWT secret",
        "severity": "high",
        "summary": "Read the JWT secret from the environment.",
        "diff": unified_diff(repo, changed),
        "files": sorted(changed),
        "verified": True,
        "check": "Re-scan passed.",
        "edits": EDITS,
        "tradeoffs": tradeoffs.build(repo.files, changed, {"risk": "medium"}),
    }
    fix["approval_key"] = tradeoffs.approval_key(fix)
    return fix


def test_pull_request_is_opened_from_the_scanned_commit():
    transport, calls = fake_github({"auth.js": AUTH})
    pr = open_fix_pr(
        repo_url="https://github.com/acme/shop",
        commit_sha="abc123",
        git_ref=None,
        fix=make_fix(),
        token="ghp_test_token_1234567890",
        scan_url="https://shipgate.example/scans/1",
        transport=transport,
    )
    assert pr["url"].endswith("/pull/7") and pr["base"] == "main"
    assert pr["branch"].startswith("shipgate/fix-f1a2b3c4-")
    tree = next(b for m, p, b in calls if p.endswith("/git/trees"))
    assert tree["base_tree"] == "tree0"
    assert (
        tree["tree"][0]["path"] == "auth.js"
        and "process.env.JWT_SECRET" in (tree["tree"][0]["content"])
    )
    commit = next(b for m, p, b in calls if p.endswith("/git/commits") and m == "POST")
    assert commit["parents"] == ["abc123"]
    body = next(b for m, p, b in calls if p.endswith("/pulls"))["body"]
    assert "Tradeoffs" in body and "JWT_SECRET" in body and "Risk:** medium" in body
    # Nothing is ever written to an existing branch.
    refs = [b for m, p, b in calls if p.endswith("/git/refs")]
    assert refs == [{"ref": f"refs/heads/{pr['branch']}", "sha": "commit1"}]
    assert not any(m in ("PUT", "PATCH") for m, _, _ in calls)


def test_nothing_is_written_when_the_code_differs_from_what_was_reviewed():
    transport, calls = fake_github({"auth.js": AUTH.replace("jwt.verify", "jwt.decode")})
    with pytest.raises(ApplyError) as exc:
        open_fix_pr(
            repo_url="https://github.com/acme/shop",
            commit_sha="abc123",
            git_ref=None,
            fix=make_fix(),
            token="ghp_test_token_1234567890",
            scan_url="x",
            transport=transport,
        )
    assert exc.value.status == 409
    assert not any(m == "POST" for m, _, _ in calls)


def test_a_token_without_write_access_is_refused_before_anything_is_written():
    transport, calls = fake_github({"auth.js": AUTH}, push=False)
    with pytest.raises(ApplyError, match="write access"):
        open_fix_pr(
            repo_url="https://github.com/acme/shop",
            commit_sha="abc123",
            git_ref=None,
            fix=make_fix(),
            token="ghp_test_token_1234567890",
            scan_url="x",
            transport=transport,
        )
    assert calls == [("GET", "/repos/acme/shop", None)]


# --- the API: approval is required ----------------------------------------------------


def _scan_with_fix(c, fix) -> str:
    p = _project(c)
    scan_id = c.post(f"/api/projects/{p['id']}/scans", json={}).json()["id"]
    drain(clean_app)
    engine = create_engine(get_settings().database_url)
    with engine.begin() as conn:  # as the owner: put a fix in the stored report
        conn.execute(
            text(
                "UPDATE scans SET report = jsonb_set(report, '{fixes}', CAST(:f AS jsonb)) "
                "WHERE id = :id"
            ),
            {"f": json.dumps([fix]), "id": scan_id},
        )
    engine.dispose()
    return scan_id


def test_fix_it_needs_explicit_approval_and_applies_once(signed_up, monkeypatch):
    import app.routers.fixes as fixes_router

    seen = {}

    def fake_open(**kw):
        seen.update(kw)
        return {
            "url": "https://github.com/acme/shop/pull/7",
            "number": 7,
            "branch": "b",
            "base": "main",
        }

    monkeypatch.setattr(fixes_router, "open_fix_pr", fake_open)
    c, _ = signed_up()
    fix = make_fix()
    scan_id = _scan_with_fix(c, fix)
    url = f"/api/scans/{scan_id}/fixes/{fix['fingerprint']}/apply"
    token = "ghp_test_token_1234567890"

    r = c.post(
        url, json={"approved": False, "approval_key": fix["approval_key"], "github_token": token}
    )
    assert r.status_code == 422 and token not in r.text
    r = c.post(url, json={"approved": True, "approval_key": "0" * 32, "github_token": token})
    assert r.status_code == 409 and "changed since you reviewed" in r.json()["detail"]
    assert not seen

    r = c.post(
        url, json={"approved": True, "approval_key": fix["approval_key"], "github_token": token}
    )
    assert r.status_code == 200, r.text
    assert r.json()["url"].endswith("/pull/7") and r.json()["risk"] == "medium"
    assert seen["commit_sha"] == "abc123" and seen["token"] == token
    stored = c.get(f"/api/scans/{scan_id}").json()["report"]["fixes"][0]
    assert stored["applied"]["number"] == 7
    assert token not in json.dumps(stored)

    again = c.post(
        url, json={"approved": True, "approval_key": fix["approval_key"], "github_token": token}
    )
    assert again.status_code == 409 and "Already applied" in again.json()["detail"]


def test_fix_it_is_not_offered_for_unproven_fixes_or_other_teams(signed_up, monkeypatch):
    import app.routers.fixes as fixes_router

    monkeypatch.setattr(fixes_router, "open_fix_pr", lambda **kw: pytest.fail("must not apply"))
    c, _ = signed_up()
    fix = {**make_fix(), "verified": None}
    scan_id = _scan_with_fix(c, fix)
    body = {
        "approved": True,
        "approval_key": fix["approval_key"],
        "github_token": "ghp_" + "x" * 30,
    }
    url = f"/api/scans/{scan_id}/fixes/{fix['fingerprint']}/apply"
    r = c.post(url, json=body)
    assert r.status_code == 409 and "re-scan proved" in r.json()["detail"]
    other, _ = signed_up()
    assert other.post(url, json=body).status_code == 404
