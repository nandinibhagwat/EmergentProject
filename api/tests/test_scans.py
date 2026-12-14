"""Scans end to end: queue, worker, report, diff, gate, CI tokens, labels, live checks."""

import json

import httpx
from sqlalchemy import text

from app.analysis.live import VERIFY_PATH, run_live_checks, verify_ownership
from app.analysis.model import Route
from app.analysis.repo import Repo
from app.db import session_for
from app.scans.service import run_scan
from tests.samples import FAKE_STRIPE, clean_app, leaky_app

REPO = "https://github.com/acme/shop"
ALLOW = lambda url: url  # noqa: E731 - tests use fake hosts, skip the DNS-based SSRF guard


def _team(c):
    return c.get("/api/teams").json()[0]["id"]


def _project(c, name="Shop", **extra):
    r = c.post(f"/api/teams/{_team(c)}/projects", json={"name": name, "repo_url": REPO, **extra})
    assert r.status_code == 201, r.text
    return r.json()


def drain(files_for):
    """Run every queued scan, as the worker would, with a fake GitHub download."""
    ran = []
    while True:
        with session_for(None) as db:
            row = db.execute(text("SELECT * FROM sg.claim_next_scan()")).first()
        if row is None or row.scan_id is None:
            return ran
        run_scan(
            row.scan_id,
            row.actor,
            fetch=lambda url, ref, tok: (Repo.from_dict(files_for()), "abc123"),
        )
        ran.append(str(row.scan_id))


def test_scan_lifecycle_and_diff(signed_up):
    c, _ = signed_up()
    p = _project(c)
    r = c.post(f"/api/projects/{p['id']}/scans", json={})
    assert r.status_code == 202, r.text
    scan_id = r.json()["id"]
    assert r.json()["status"] == "queued"
    assert c.post(f"/api/projects/{p['id']}/scans", json={}).status_code == 409

    current = {"files": clean_app}
    drain(lambda: current["files"]())
    s = c.get(f"/api/scans/{scan_id}").json()
    assert s["status"] == "done", s
    assert s["commit_sha"] == "abc123"
    assert s["verdict"] == "pass", s["report"]["verdict"]
    assert s["diff"] == {"baseline": True}

    # The next commit introduces leaks: the gate blocks and the diff names them.
    current["files"] = leaky_app
    scan2 = c.post(f"/api/projects/{p['id']}/scans", json={}).json()["id"]
    drain(lambda: current["files"]())
    s2 = c.get(f"/api/scans/{scan2}").json()
    assert s2["grade"] == "F"
    assert s2["verdict"] == "block"
    assert s2["diff"]["new_counts"]["critical"] >= 1
    assert s2["report"]["features"]

    history = c.get(f"/api/projects/{p['id']}/scans").json()
    assert [h["id"] for h in history][:2] == [scan2, scan_id]
    assert "report" not in history[0]

    spec = c.get(f"/api/scans/{scan2}/tests.spec.ts")
    assert spec.status_code == 200 and "@playwright/test" in spec.text

    md = c.get(f"/api/scans/{scan2}/report.md")
    assert md.status_code == 200 and md.headers["content-type"].startswith("text/markdown")
    assert "## Can I ship this?" in md.text and "**Not yet.**" in md.text
    assert "Why it matters" in md.text and "```" in md.text
    assert FAKE_STRIPE not in md.text
    assert "Decided by:" in md.text


def test_scans_are_isolated_between_teams(signed_up):
    alice, _ = signed_up()
    bob, _ = signed_up()
    p = _project(alice)
    scan_id = alice.post(f"/api/projects/{p['id']}/scans", json={}).json()["id"]
    assert bob.get(f"/api/scans/{scan_id}").status_code == 404
    assert bob.post(f"/api/projects/{p['id']}/scans", json={}).status_code == 404
    assert bob.get(f"/api/projects/{p['id']}/scans").status_code in (200, 404)
    assert bob.get(f"/api/projects/{p['id']}/scans").json() in ([], {"detail": "Project not found"})
    drain(leaky_app)


def test_failed_download_marks_scan_failed(signed_up):
    from app.scans.github import FetchError

    c, _ = signed_up()
    p = _project(c)
    scan_id = c.post(f"/api/projects/{p['id']}/scans", json={}).json()["id"]

    def broken(url, ref, tok):
        raise FetchError("Repository not found or private")

    while True:
        with session_for(None) as db:
            row = db.execute(text("SELECT * FROM sg.claim_next_scan()")).first()
        if row is None or row.scan_id is None:
            break
        run_scan(row.scan_id, row.actor, fetch=broken)
    s = c.get(f"/api/scans/{scan_id}").json()
    assert s["status"] == "failed"
    assert "not found" in s["error"]


def test_ci_token_flow(signed_up, make_client):
    c, _ = signed_up()
    p = _project(c)
    created = c.post(f"/api/projects/{p['id']}/tokens", json={"name": "GitHub Actions"})
    assert created.status_code == 201, created.text
    token = created.json()["token"]
    assert token.startswith("sg_")
    listed = c.get(f"/api/projects/{p['id']}/tokens").json()
    assert "token" not in listed[0] and listed[0]["prefix"] == token[:10]

    ci = make_client()  # no cookies, no CSRF: bearer only
    assert ci.post("/api/ci/scans", json={}).status_code == 401
    assert (
        ci.post("/api/ci/scans", json={}, headers={"Authorization": "Bearer sg_wrong"}).status_code
        == 401
    )
    auth = {"Authorization": f"Bearer {token}"}
    r = ci.post("/api/ci/scans", json={"git_ref": "main"}, headers=auth)
    assert r.status_code == 202, r.text
    scan_id = r.json()["id"]
    drain(leaky_app)
    done = ci.get(f"/api/ci/scans/{scan_id}", headers=auth).json()
    assert done["status"] == "done" and done["verdict"] == "block" and done["reasons"]

    # Tokens are scoped to their project.
    other = _project(c, name="Other")
    other_scan = c.post(f"/api/projects/{other['id']}/scans", json={}).json()["id"]
    assert ci.get(f"/api/ci/scans/{other_scan}", headers=auth).status_code == 404
    drain(leaky_app)

    token_id = listed[0]["id"]
    assert c.delete(f"/api/projects/{p['id']}/tokens/{token_id}").status_code == 204
    assert ci.post("/api/ci/scans", json={}, headers=auth).status_code == 401


def test_gate_policy_and_members_cannot_manage_tokens(signed_up):
    owner, _ = signed_up()
    member, member_email = signed_up()
    team = owner.post("/api/teams", json={"name": "Agency"}).json()["id"]
    owner.post(f"/api/teams/{team}/members", json={"email": member_email, "role": "member"})
    p = owner.post(f"/api/teams/{team}/projects", json={"name": "Shop", "repo_url": REPO}).json()

    policy = {
        "block_on_critical": False,
        "block_on_secret": False,
        "min_security": 0,
        "block_on_new_high": False,
        "block_on_regression": False,
    }
    assert member.put(f"/api/projects/{p['id']}/gate-policy", json=policy).status_code == 403
    assert member.post(f"/api/projects/{p['id']}/tokens", json={"name": "x"}).status_code == 403
    r = owner.put(f"/api/projects/{p['id']}/gate-policy", json=policy)
    assert r.status_code == 200 and r.json()["gate_policy"]["min_security"] == 0

    scan_id = member.post(f"/api/projects/{p['id']}/scans", json={}).json()["id"]
    drain(leaky_app)
    assert member.get(f"/api/scans/{scan_id}").json()["verdict"] == "pass"


def test_importance_labels(signed_up):
    c, _ = signed_up()
    p = _project(c)
    scan_id = c.post(f"/api/projects/{p['id']}/scans", json={}).json()["id"]
    drain(leaky_app)
    pair = c.get(f"/api/scans/{scan_id}/label-pair").json()
    assert pair["done"] is False and pair["answered"] == 0
    total = pair["total"]
    n = len(c.get(f"/api/scans/{scan_id}").json()["report"]["features"])
    assert total == min(n, 8) * (min(n, 8) - 1) // 2

    a, b = pair["a"]["key"], pair["b"]["key"]
    bad = c.post(
        f"/api/scans/{scan_id}/labels", json={"feature_a": a, "feature_b": b, "winner": "nope"}
    )
    assert bad.status_code == 422
    ok = c.post(f"/api/scans/{scan_id}/labels", json={"feature_a": a, "feature_b": b, "winner": a})
    assert ok.status_code == 201 and ok.json()["labels"] == 1
    # Answering the same pair again (either order) replaces the answer instead of adding one.
    again = c.post(
        f"/api/scans/{scan_id}/labels", json={"feature_a": b, "feature_b": a, "winner": b}
    )
    assert again.json()["labels"] == 1
    exported = c.get(f"/api/teams/{_team(c)}/labels").json()
    assert (
        len(exported) == 1 and exported[0]["winner"] == b and set(exported[0]["signals"]) == {a, b}
    )

    # A skipped pair is not offered again in the same round.
    nxt = c.get(f"/api/scans/{scan_id}/label-pair").json()
    skip = f"{nxt['a']['key']}|{nxt['b']['key']}"
    after_skip = c.get(f"/api/scans/{scan_id}/label-pair", params={"skip": skip}).json()
    if not after_skip["done"]:
        assert {after_skip["a"]["key"], after_skip["b"]["key"]} != {
            nxt["a"]["key"],
            nxt["b"]["key"],
        }

    # Every pair is asked exactly once, then the round is done.
    seen = {frozenset((a, b))}
    while True:
        q = c.get(f"/api/scans/{scan_id}/label-pair").json()
        if q["done"]:
            break
        key = frozenset((q["a"]["key"], q["b"]["key"]))
        assert key not in seen, "a pair was asked twice"
        seen.add(key)
        c.post(
            f"/api/scans/{scan_id}/labels",
            json={"feature_a": q["a"]["key"], "feature_b": q["b"]["key"], "winner": q["a"]["key"]},
        )
    assert len(seen) == total and q["answered"] == total


def test_preview_verification(signed_up, monkeypatch):
    c, _ = signed_up()
    p = _project(c, preview_url="https://preview.example.com")
    assert p["preview_verified_at"] is None and len(p["verify_token"]) == 32

    monkeypatch.setattr("app.routers.scans.verify_ownership", lambda url, tok: False)
    r = c.post(f"/api/projects/{p['id']}/verify-preview")
    assert r.status_code == 400 and VERIFY_PATH in r.json()["detail"]

    monkeypatch.setattr(
        "app.routers.scans.verify_ownership", lambda url, tok: tok == p["verify_token"]
    )
    r = c.post(f"/api/projects/{p['id']}/verify-preview")
    assert r.status_code == 200 and r.json()["preview_verified_at"]

    # Changing the URL drops the verification.
    r = c.patch(f"/api/projects/{p['id']}", json={"preview_url": "https://other.example.com"})
    assert r.json()["preview_verified_at"] is None


def test_verify_ownership_reads_well_known_file():
    def handler(request):
        if request.url.path == VERIFY_PATH:
            return httpx.Response(200, text="tok123\n")
        return httpx.Response(404)

    t = httpx.MockTransport(handler)
    assert verify_ownership("https://a.example.com", "tok123", transport=t, url_check=ALLOW)
    assert not verify_ownership("https://a.example.com", "other", transport=t, url_check=ALLOW)


def test_live_checks_confirm_open_api_and_bundle_secret():
    fake_key = "sk_" + "live_" + "51Hzz9988776655443322aaBBcc"
    home = '<html><head><script src="/assets/app.js"></script></head><body><a href="/orders">o</a></body></html>'

    def handler(request):
        path = request.url.path
        if path == "/":
            return httpx.Response(200, html=home)
        if path == "/assets/app.js":
            return httpx.Response(
                200,
                text=f'const k="{fake_key}";',
                headers={"content-type": "application/javascript"},
            )
        if path == "/api/orders":
            return httpx.Response(200, json=[{"id": 1, "total": 10}])
        if path == "/orders":
            return httpx.Response(500, text="boom")
        return httpx.Response(404)

    routes = [
        Route(
            method="GET",
            path="/api/orders",
            file="server.js",
            line=3,
            framework="express",
            has_auth=False,
            kind="api",
        )
    ]
    result = run_live_checks(
        "https://shop.example.com",
        routes,
        Repo.from_dict({}),
        [],
        transport=httpx.MockTransport(handler),
        async_transport=httpx.MockTransport(handler),
        url_check=ALLOW,
    )
    ids = {f.rule_id for f in result.findings}
    assert "live-open-api" in ids
    assert any(
        f.rule_id.startswith("secret-") and f.severity == "critical" for f in result.findings
    )
    assert fake_key not in str([f.evidence for f in result.findings])
    assert result.smoke["order"]["failed"] >= 1
    assert result.pass_rate is not None and result.pass_rate < 1


def test_project_list_shows_latest_scan(signed_up):
    c, _ = signed_up()
    p = _project(c)
    assert c.get(f"/api/teams/{_team(c)}/projects").json()[0]["latest_scan"] is None
    c.post(f"/api/projects/{p['id']}/scans", json={})
    drain(leaky_app)
    latest = c.get(f"/api/teams/{_team(c)}/projects").json()[0]["latest_scan"]
    assert latest["status"] == "done" and latest["grade"] == "F" and latest["verdict"] == "block"


def test_agent_decisions_are_stored_and_judged(signed_up, monkeypatch):
    import app.agent.decisions as decisions

    rows = [
        {
            "stage": "triage",
            "item": "fp-1",
            "input": {"title": "SQL built from strings", "file": "app/db.py", "line": 3},
            "output": {"verdict": "dismiss", "reason": "Fixed column list."},
            "model": "gemini-3.5-flash-lite",
            "prompt_hash": "abc",
        },
        {
            "stage": "fix",
            "item": "fp-2",
            "input": {"title": "Secret in code", "file": "app/a.py", "line": 1},
            "output": {"summary": "Read it from the env.", "verified": True},
            "model": "gemini-3.5-flash-lite",
            "prompt_hash": "def",
        },
    ]
    monkeypatch.setattr(decisions, "collect", lambda report, repo: rows)
    c, _ = signed_up()
    p = _project(c)
    scan_id = c.post(f"/api/projects/{p['id']}/scans", json={}).json()["id"]
    drain(leaky_app)
    assert c.get(f"/api/scans/{scan_id}").json()["report"]["agent"]["decisions_logged"] == 2

    got = c.get(f"/api/scans/{scan_id}/decisions").json()
    assert [d["stage"] for d in got] == ["triage", "fix"]
    assert got[0]["title"] == "SQL built from strings (app/db.py:3)"
    assert got[0]["summary"].startswith("Dismissed: Fixed column list.")
    assert got[1]["summary"] == "Read it from the env. (proven)"

    r = c.put(
        f"/api/scans/{scan_id}/decisions/{got[0]['id']}",
        json={"verdict": "reject", "note": "The columns come from the request."},
    )
    assert r.status_code == 200 and r.json()["user_verdict"] == "reject"
    assert (
        c.put(
            f"/api/scans/{scan_id}/decisions/{got[1]['id']}", json={"verdict": "maybe"}
        ).status_code
        == 422
    )

    export = c.get(f"/api/teams/{_team(c)}/decisions.jsonl")
    assert export.status_code == 200
    lines = [json.loads(x) for x in export.text.splitlines()]
    assert len(lines) == 1 and lines[0]["user_verdict"] == "reject"
    assert lines[0]["input"]["file"] == "app/db.py" and lines[0]["output"]["verdict"] == "dismiss"
    assert (
        len(c.get(f"/api/teams/{_team(c)}/decisions.jsonl?judged_only=false").text.splitlines())
        == 2
    )

    # Another team cannot see or judge them.
    other, _ = signed_up()
    assert other.get(f"/api/scans/{scan_id}/decisions").status_code == 404
    r = other.put(f"/api/scans/{scan_id}/decisions/{got[1]['id']}", json={"verdict": "accept"})
    assert r.status_code == 404


def test_earlier_scan_of_the_same_commit_is_found(signed_up):
    from app.scans.service import _earlier_same_commit

    c, user = signed_up()
    p = _project(c)
    first = c.post(f"/api/projects/{p['id']}/scans", json={}).json()["id"]
    drain(clean_app)
    actor = c.get("/api/auth/me").json()["id"]
    assert _earlier_same_commit(actor, p["id"], None, "abc123") is None  # the agent never ran
    with session_for(actor) as db:
        db.execute(
            text(
                "UPDATE scans SET report = jsonb_set(report, '{agent}', '{\"ran\": true}') "
                "WHERE id = :id"
            ),
            {"id": first},
        )
    found = _earlier_same_commit(actor, p["id"], None, "abc123")
    assert found and found["report"]["agent"]["ran"] and found["when"].endswith("UTC")
    assert _earlier_same_commit(actor, p["id"], None, "other-sha") is None


def _claim():
    with session_for(None) as db:
        return db.execute(text("SELECT * FROM sg.claim_next_scan()")).first()


def test_stop_scan_while_queued_running_or_finishing(signed_up, monkeypatch):
    import app.scans.service as service

    alice, _ = signed_up()
    bob, _ = signed_up()
    p = _project(alice)

    # Waiting in the queue: stopped at once, only the owner's team can stop it.
    first = alice.post(f"/api/projects/{p['id']}/scans", json={}).json()["id"]
    assert bob.post(f"/api/scans/{first}/cancel").status_code == 404
    r = alice.post(f"/api/scans/{first}/cancel")
    assert r.status_code == 200 and r.json()["status"] == "cancelled"
    assert alice.post(f"/api/scans/{first}/cancel").status_code == 409
    assert drain(clean_app) == []  # the worker never picks it up

    # Running: stopped at the worker's next step, and it never gets a grade.
    second = alice.post(f"/api/projects/{p['id']}/scans", json={}).json()["id"]
    row = _claim()

    def fetch_then_stop(url, ref, tok):
        assert alice.post(f"/api/scans/{second}/cancel").status_code == 200
        return Repo.from_dict(clean_app()), "abc123"

    run_scan(row.scan_id, row.actor, fetch=fetch_then_stop)
    s = alice.get(f"/api/scans/{second}").json()
    assert s["status"] == "cancelled" and s["grade"] is None and s["report"] is None

    # Stopped just as it finished: the stop wins over the finished report.
    third = alice.post(f"/api/projects/{p['id']}/scans", json={}).json()["id"]
    row = _claim()
    real_compare = service.compare

    def compare_then_stop(previous, report):
        assert alice.post(f"/api/scans/{third}/cancel").status_code == 200
        return real_compare(previous, report)

    monkeypatch.setattr(service, "compare", compare_then_stop)
    run_scan(row.scan_id, row.actor, fetch=lambda u, r, t: (Repo.from_dict(clean_app()), "abc"))
    s = alice.get(f"/api/scans/{third}").json()
    assert s["status"] == "cancelled" and s["grade"] is None

    # A stopped scan never shows as the project's latest grade, and a new scan can start.
    monkeypatch.setattr(service, "compare", real_compare)
    done = alice.post(f"/api/projects/{p['id']}/scans", json={}).json()["id"]
    drain(clean_app)
    stopped = alice.post(f"/api/projects/{p['id']}/scans", json={}).json()["id"]
    alice.post(f"/api/scans/{stopped}/cancel")
    projects = alice.get(f"/api/teams/{_team(alice)}/projects").json()
    assert projects[0]["latest_scan"]["id"] == done
