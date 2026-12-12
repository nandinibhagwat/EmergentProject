"""Fix jobs: fixes are written after the scan, on request, from the cache and in groups."""

import json

import pytest
from sqlalchemy import create_engine, text

from app.agent.runner import ShipgateAgent
from app.analysis.repo import Repo
from app.autofix import jobs
from app.db import session_for
from app.scans.service import run_scan
from tests.test_agent import DONE, NO_FEATURES, ScriptedClient, first_payload, response, tool_use

REPO = "https://github.com/acme/shop"
SQL_LINE = "  const q = await pool.query(`SELECT * FROM items WHERE id = ${req.query.id}`);\n"
SQL_FIXED = "pool.query('SELECT * FROM items WHERE id = $1', [req.query.id])"
NAME_LINE = "  const r = await pool.query(`SELECT * FROM items WHERE name = ${req.query.name}`);\n"
NAME_FIXED = "pool.query('SELECT * FROM items WHERE name = $1', [req.query.name])"


def server(two: bool = False) -> str:
    return (
        "const express = require('express');\nconst app = express();\n"
        "app.get('/api/items', async (req, res) => {\n"
        + SQL_LINE
        + "  res.json(q.rows);\n});\n"
        + (
            "app.get('/api/by-name', async (req, res) => {\n"
            + NAME_LINE
            + "  res.json(r.rows);\n});\n"
            if two
            else ""
        )
    )


def files(two: bool = False) -> dict:
    return {"server.js": server(two), "package.json": '{"name":"x"}'}


def scan_agent(*_a, **_k) -> ShipgateAgent:
    """Triage and feature mapping say nothing; the fix step must not run in the scan."""
    return ShipgateAgent(client=ScriptedClient([DONE, *NO_FEATURES]), fallbacks=False)


def fixer(calls: list):
    """An agent that fixes every SQL issue it is given, and nothing else."""

    def turn(req):
        calls.append(first_payload(req))
        blocks = []
        for n, issue in enumerate(first_payload(req)):
            if "SQL" not in issue["title"]:
                continue
            find, repl = (
                ("pool.query(`SELECT * FROM items WHERE name = ${req.query.name}`)", NAME_FIXED)
                if int(issue["where"].rsplit(":", 1)[1]) > 5
                else ("pool.query(`SELECT * FROM items WHERE id = ${req.query.id}`)", SQL_FIXED)
            )
            blocks.append(
                tool_use(
                    "propose_fix",
                    {
                        "issue_id": issue["issue_id"],
                        "summary": "Pass the value as a query parameter.",
                        "edits": [{"file": "server.js", "find": find, "replace": repl}],
                        "tradeoffs": {
                            "risk": "low",
                            "effort": "Merge, 5 minutes",
                            "might_break": [],
                            "behaviour_changes": [],
                            "config_needed": [],
                            "migration_steps": [],
                            "performance": "",
                        },
                    },
                    n,
                )
            )
        return response(blocks) if blocks else DONE

    def make(*_a, **_k):
        return ShipgateAgent(client=ScriptedClient([turn]), fallbacks=False)

    return make


def _project(c):
    team = c.get("/api/teams").json()[0]["id"]
    r = c.post(f"/api/teams/{team}/projects", json={"name": "Shop", "repo_url": REPO})
    assert r.status_code == 201, r.text
    return r.json()


def _scan(c, p, monkeypatch, repo_files, sha="abc123"):
    monkeypatch.setattr("app.scans.service.make_runner", scan_agent)
    scan_id = c.post(f"/api/projects/{p['id']}/scans", json={}).json()["id"]
    while True:
        with session_for(None) as db:
            row = db.execute(text("SELECT * FROM sg.claim_next_scan()")).first()
        if row is None or row.scan_id is None:
            break
        run_scan(row.scan_id, row.actor, fetch=lambda u, r, t: (Repo.from_dict(repo_files), sha))
    return scan_id


def _drain_fixes(runner, repo_files):
    ran = []
    while True:
        with session_for(None) as db:
            row = db.execute(text("SELECT * FROM sg.claim_next_fix_job()")).first()
        if row is None or row.job_id is None:
            return ran
        jobs.run_job(
            row.job_id,
            row.scan_id,
            row.fingerprint,
            row.kind,
            row.actor,
            fetch=lambda u, r, t: (Repo.from_dict(repo_files), r),
            runner=runner,
        )
        ran.append(row.fingerprint)


@pytest.fixture(autouse=True)
def _fresh_repo_cache():
    jobs._repo_cache.clear()


def test_scan_queues_fixes_and_the_job_writes_them_into_the_report(signed_up, monkeypatch):
    c, _ = signed_up()
    p = _project(c)
    scan_id = _scan(c, p, monkeypatch, files())
    s = c.get(f"/api/scans/{scan_id}").json()
    assert s["report"]["fixes"] == []  # nothing written inside the scan any more
    assert s["report"]["fix_queue"]["queued"] >= 1
    queued = c.get(f"/api/scans/{scan_id}/fix-jobs").json()
    assert queued and all(j["kind"] == "auto" and j["status"] == "queued" for j in queued)

    calls = []
    _drain_fixes(fixer(calls), files())
    s = c.get(f"/api/scans/{scan_id}").json()
    fix = next(x for x in s["report"]["fixes"] if "SQL" in x["title"])
    assert fix["verified"] is True and fix["source"] == "agent" and fix["job"] == "auto"
    assert SQL_FIXED in fix["diff"] and fix["approval_key"] and fix["tradeoffs"]["risk"] == "low"
    assert s["report"]["agent"]["fixes_written"] >= 1
    sql_fp = fix["fingerprint"]
    done = {j["fingerprint"]: j for j in c.get(f"/api/scans/{scan_id}/fix-jobs").json()}
    assert done[sql_fp]["status"] == "done"
    # The fix decision is kept for the fine-tuning set, like in-scan ones.
    rows = c.get(f"/api/scans/{scan_id}/decisions").json()
    assert any(d["stage"] == "fix" and d["item"] == sql_fp for d in rows), rows

    # Asking again for a fixed finding is refused; the Fix it gate accepts the fix as is.
    monkeypatch.setattr("app.routers.fix_jobs.provider", lambda s: "gemini")
    r = c.post(f"/api/scans/{scan_id}/findings/{sql_fp}/fix")
    assert r.status_code == 409
    from app.routers.fixes import applicable

    assert applicable(fix) is None


def test_same_commit_reuses_the_fix_without_calling_the_model(signed_up, monkeypatch):
    c, _ = signed_up()
    p = _project(c)
    _scan(c, p, monkeypatch, files(), sha="feed01")
    _drain_fixes(fixer([]), files())
    second = _scan(c, p, monkeypatch, files(), sha="feed01")

    def no_model(*_a, **_k):
        raise AssertionError("the model must not be called for a cached fix")

    # Only the SQL job can be served from the cache; the others would need the model.
    monkeypatch.setattr(jobs, "plan_auto", lambda *a, **k: ([], 0))
    with session_for(None) as db:
        db.execute(
            text("UPDATE fix_jobs SET status = 'skipped' WHERE scan_id = :s AND status = 'queued'"),
            {"s": second},
        )
    report = c.get(f"/api/scans/{second}").json()["report"]
    sql_fp = next(f["fingerprint"] for f in report["findings"] if "SQL" in f["title"])
    monkeypatch.setattr("app.routers.fix_jobs.provider", lambda s: "gemini")
    r = c.post(f"/api/scans/{second}/findings/{sql_fp}/fix")
    assert r.status_code == 202 and r.json()["kind"] == "on_demand", r.text
    _drain_fixes(no_model, files())
    s = c.get(f"/api/scans/{second}").json()
    fix = next(x for x in s["report"]["fixes"] if x["fingerprint"] == sql_fp)
    assert fix["cached_from"] and fix["verified"] is True and SQL_FIXED in fix["diff"]
    job = next(
        j for j in c.get(f"/api/scans/{second}/fix-jobs").json() if j["fingerprint"] == sql_fp
    )
    assert job["status"] == "done" and "Reused" in job["note"]


def test_generate_fix_puts_a_request_ahead_and_needs_the_agent(signed_up, monkeypatch):
    c, _ = signed_up()
    p = _project(c)
    scan_id = _scan(c, p, monkeypatch, files())
    report = c.get(f"/api/scans/{scan_id}").json()["report"]
    target = next(f for f in report["findings"] if "SQL" in f["title"])
    r = c.post(f"/api/scans/{scan_id}/findings/{target['fingerprint']}/fix")
    assert r.status_code == 409 and "AI agent is off" in r.json()["detail"]
    monkeypatch.setattr("app.routers.fix_jobs.provider", lambda s: "gemini")
    assert c.post(f"/api/scans/{scan_id}/findings/nope/fix").status_code == 404
    r = c.post(f"/api/scans/{scan_id}/findings/{target['fingerprint']}/fix")
    assert r.status_code == 202 and r.json()["kind"] == "on_demand"
    with session_for(None) as db:
        row = db.execute(text("SELECT * FROM sg.claim_next_fix_job()")).first()
        db.execute(text("UPDATE fix_jobs SET status = 'queued' WHERE id = :i"), {"i": row.job_id})
    assert row.fingerprint == target["fingerprint"] and row.kind == "on_demand"
    # Another team cannot see or ask for this scan's fixes.
    other, _ = signed_up()
    assert other.get(f"/api/scans/{scan_id}/fix-jobs").status_code == 404
    assert (
        other.post(f"/api/scans/{scan_id}/findings/{target['fingerprint']}/fix").status_code == 404
    )


def test_generate_fix_has_a_daily_limit_per_person(signed_up, monkeypatch):
    c, _ = signed_up()
    scan_id = _scan(c, _project(c), monkeypatch, files())
    monkeypatch.setattr("app.routers.fix_jobs.provider", lambda s: "gemini")
    monkeypatch.setattr(jobs.get_settings(), "fix_requests_per_user_per_day", 2)
    report = c.get(f"/api/scans/{scan_id}").json()["report"]
    target = next(f["fingerprint"] for f in report["findings"] if "SQL" in f["title"])

    def ask(client=c, scan=scan_id, fingerprint=target):
        return client.post(f"/api/scans/{scan}/findings/{fingerprint}/fix")

    def fail():
        # As the table owner: row-level security hides the jobs from an anonymous session.
        engine = create_engine(jobs.get_settings().database_url)
        with engine.begin() as db:
            changed = db.execute(
                text("UPDATE fix_jobs SET status = 'failed' WHERE scan_id = :s"), {"s": scan_id}
            )
        engine.dispose()
        assert changed.rowcount

    # Pressing the button again while the fix is queued starts nothing and costs nothing.
    assert [ask().status_code for _ in range(4)] == [202] * 4
    fail()
    assert ask().status_code == 202  # asking again after a failure is a second run
    fail()
    refused = ask()
    assert refused.status_code == 429 and "limit" in refused.json()["detail"]
    statuses = [
        j["status"]
        for j in c.get(f"/api/scans/{scan_id}/fix-jobs").json()
        if j["fingerprint"] == target
    ]
    assert statuses == ["failed"]

    # Someone else's requests are not affected.
    other, _ = signed_up()
    theirs = _scan(other, _project(other), monkeypatch, files())
    assert ask(other, theirs).status_code == 202


def test_alike_issues_are_fixed_in_one_run_and_one_patch(signed_up, monkeypatch):
    c, _ = signed_up()
    p = _project(c)
    scan_id = _scan(c, p, monkeypatch, files(two=True))
    report = c.get(f"/api/scans/{scan_id}").json()["report"]
    sql = [f for f in report["findings"] if f["rule_id"] == "sql-injection-concat"]
    assert len(sql) == 2
    calls = []
    _drain_fixes(fixer(calls), files(two=True))
    assert any(len([i for i in call if "SQL" in i["title"]]) == 2 for call in calls)
    s = c.get(f"/api/scans/{scan_id}").json()
    fixes = [x for x in s["report"]["fixes"] if "SQL" in x["title"]]
    assert len(fixes) == 1, json.dumps(fixes)[:500]
    fix = fixes[0]
    assert sorted(fix["covers"]) == sorted(f["fingerprint"] for f in sql)
    assert SQL_FIXED in fix["diff"] and NAME_FIXED in fix["diff"] and fix["verified"] is True
    assert "(2 places)" in fix["title"]


def test_plan_respects_the_budget_and_skips_fixed_and_fileless_findings():
    findings = [
        {"fingerprint": f"f{i}", "rule_id": f"r{i}", "file": "a.js", "severity": "high"}
        for i in range(6)
    ]
    findings[1]["file"] = None
    findings[2]["severity"] = "info"
    report = {
        "findings": findings,
        "priorities": [{"finding": i, "bucket": "fix_now", "priority": 10 - i} for i in range(6)],
        "fixes": [{"fingerprint": "f3"}],
    }
    planned, left = jobs.plan_auto(report, budget=1, group_max=5)
    assert planned == [("f0", 10.0)] and left == 2  # f4, f5 beyond the budget


def test_the_repos_own_ci_result_on_the_fix_pr_is_shown_and_kept(signed_up, monkeypatch):
    from app.routers import fixes as fixes_router

    c, _ = signed_up()
    p = _project(c)
    scan_id = _scan(c, p, monkeypatch, files())
    _drain_fixes(fixer([]), files())
    fix = next(x for x in c.get(f"/api/scans/{scan_id}").json()["report"]["fixes"])
    fp = fix["fingerprint"]
    assert c.get(f"/api/scans/{scan_id}/fixes/{fp}/tests").status_code == 409  # no PR yet
    monkeypatch.setattr(
        fixes_router,
        "open_fix_pr",
        lambda **kw: {
            "url": "https://github.com/acme/shop/pull/7",
            "number": 7,
            "branch": "b",
            "base": "main",
        },
    )
    r = c.post(
        f"/api/scans/{scan_id}/fixes/{fp}/apply",
        json={"approved": True, "approval_key": fix["approval_key"], "github_token": "x" * 40},
    )
    assert r.status_code == 200, r.text

    answers = [{"state": "pending", "checks": [], "sha": "s1"}]
    answers.append(
        {
            "state": "passed",
            "checks": [{"name": "test", "state": "passed", "url": None}],
            "sha": "s1",
        }
    )
    monkeypatch.setattr("app.routers.fix_jobs.pr_tests", lambda url, n, tok: answers.pop(0))
    assert c.get(f"/api/scans/{scan_id}/fixes/{fp}/tests").json()["state"] == "pending"
    assert c.get(f"/api/scans/{scan_id}/fixes/{fp}/tests").json()["state"] == "passed"
    kept = next(x for x in c.get(f"/api/scans/{scan_id}").json()["report"]["fixes"])
    assert kept["applied"]["tests"]["state"] == "passed"  # final results are kept

    from app.scans.pr_checks import ChecksError

    def down(*_a):
        raise ChecksError("GitHub is down")

    monkeypatch.setattr("app.routers.fix_jobs.pr_tests", down)
    r = c.get(f"/api/scans/{scan_id}/fixes/{fp}/tests").json()
    assert r["state"] == "passed" and r["stale"]


def test_pr_checks_combine_check_runs_and_statuses():
    import httpx

    from app.scans.pr_checks import pr_tests, summarise

    def handler(req: httpx.Request) -> httpx.Response:
        path = req.url.path
        if path.endswith("/pulls/7"):
            return httpx.Response(200, json={"head": {"sha": "abc"}})
        if path.endswith("/check-runs"):
            return httpx.Response(
                200,
                json={
                    "check_runs": [
                        {"name": "tests", "status": "completed", "conclusion": "success"},
                        {"name": "lint", "status": "completed", "conclusion": "failure"},
                    ]
                },
            )
        if path.endswith("/statuses"):
            return httpx.Response(200, json=[{"context": "ci/old", "state": "success"}])
        return httpx.Response(404)

    r = pr_tests("https://github.com/acme/shop", 7, transport=httpx.MockTransport(handler))
    assert r["state"] == "failed" and r["sha"] == "abc" and len(r["checks"]) == 3
    assert summarise([], [])["state"] == "none"
    running = [{"name": "t", "status": "in_progress", "conclusion": None}]
    assert summarise(running, [])["state"] == "pending"
    newest_first = [{"context": "ci", "state": "success"}, {"context": "ci", "state": "failure"}]
    assert summarise([], newest_first)["state"] == "passed"
