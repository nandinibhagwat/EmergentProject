"""Fixes from the review of a real scan report: the gate, wording, the fix agent's
retries and env template, and the generated Playwright tests."""

from app.agent.fixes import env_template_problems, run_fixes
from app.agent.patchcheck import _js_error
from app.analysis.markdown import report_markdown
from app.analysis.model import Finding
from app.analysis.repo import Repo
from app.analysis.report import build_report, compare, gate_verdict
from app.analysis.testgen import playwright_suite
from app.analysis.text import plural
from tests.test_agent import ScriptedClient, response, tool_use

JWT = {
    "app/auth/jwt_handler.py": 'import os\nSECRET_KEY = "kq83jfa9xz2mvnq"\n',
    ".env.example": "DATABASE_URL=postgres://localhost/app\n",
    "app/main.py": "from fastapi import FastAPI\napp = FastAPI()\n",
}


def test_a_serious_hard_coded_secret_blocks_the_gate_on_its_own():
    report = build_report(Repo.from_dict(JWT))
    assert report["scores"]["counts"]["critical"] == 0 and report["scores"]["security"] >= 60
    verdict = gate_verdict(report, compare(None, report), {})
    assert verdict["verdict"] == "block"
    assert "1 hard-coded secret" in verdict["reasons"][0]
    assert (
        gate_verdict(report, compare(None, report), {"block_on_secret": False})["verdict"] == "pass"
    )


def test_plurals_and_the_security_sentence():
    assert plural(1, "high-severity issue") == "1 high-severity issue"
    assert plural(2, "high-severity issue") == "2 high-severity issues"
    assert plural(3, "known vulnerability") == "3 known vulnerabilities"
    assert plural(2, "fix") == "2 fixes"
    md = report_markdown(build_report(Repo.from_dict(JWT)), "x", {})
    assert "1 high-severity issue." in md and "issues." not in md.split("## Scores")[0]
    assert "raises the security score" in md


def test_info_findings_do_not_use_attacker_wording():
    files = {".env.example": "DATABASE_URL=postgresql://app:Sh1pTest99@localhost:5432/app\n"}
    report = build_report(Repo.from_dict(files))
    local = next(f for f in report["findings"] if f["rule_id"] == "secret-db-url-local")
    assert local["severity"] == "info" and local["attack"] is None
    assert "does not put users or data at risk" in local["why"]


def test_secret_fix_must_list_its_variable_and_carries_a_rotation_note():
    repo = Repo.from_dict(JWT)
    patched = {"app/auth/jwt_handler.py": 'import os\nSECRET_KEY = os.environ["JWT_SECRET"]\n'}
    problems = env_template_problems(repo, patched)
    assert problems and "JWT_SECRET" in problems[0] and ".env.example" in problems[0]
    both = {**patched, ".env.example": "DATABASE_URL=postgres://localhost/app\nJWT_SECRET=\n"}
    assert env_template_problems(repo, both) == []

    target = Finding(
        "hardcoded-jwt-secret",
        "security",
        "high",
        "Token signing secret hard-coded",
        "d",
        "f",
        file="app/auth/jwt_handler.py",
        line=2,
    )

    def only_code(req):
        edit = {
            "file": "app/auth/jwt_handler.py",
            "find": 'SECRET_KEY = "[masked]"',
            "replace": 'SECRET_KEY = os.environ["JWT_SECRET"]',
        }
        return response(
            [tool_use("propose_fix", {"issue_id": 0, "summary": "a", "edits": [edit]}, 1)]
        )

    def with_template(req):
        note = req["messages"][-1]["content"][0]
        assert note["is_error"] and "JWT_SECRET" in note["content"]
        edits = [
            {
                "file": "app/auth/jwt_handler.py",
                "find": 'SECRET_KEY = "[masked]"',
                "replace": 'SECRET_KEY = os.environ["JWT_SECRET"]',
            },
            {
                "file": ".env.example",
                "find": "DATABASE_URL=[masked]",
                "replace": "DATABASE_URL=[masked]\nJWT_SECRET=",
            },
        ]
        return response(
            [tool_use("propose_fix", {"issue_id": 0, "summary": "b", "edits": edits}, 2)]
        )

    result = run_fixes(
        ScriptedClient([only_code, with_template]), repo, [target], [0], fallbacks=False
    )
    fix = result.fixes[0]
    assert fix["verified"] is True and "revoke the old one" in fix["follow_up"]
    assert "+JWT_SECRET=" in fix["diff"]


def test_agent_that_stops_after_a_rejection_is_asked_to_retry():
    engine = (
        "class Engine:\n"
        "    async def worker(self, a, b, c, d, e):\n"
        + "".join(f"        if {x}:\n            print('{x}')\n" for x in "abcde")
        * 4
    )
    repo = Repo.from_dict({"crawler/engine.py": engine})
    target = Finding(
        "complex-function",
        "quality",
        "medium",
        "Complex function `worker` (complexity 21)",
        "d",
        "f",
        file="crawler/engine.py",
        line=2,
    )
    broken = engine.replace(
        "    async def worker(self, a, b, c, d, e):\n",
        "    def _links(self):\n        return get(current_url)\n\n"
        "    async def worker(self, a, b, c, d, e):\n",
    )

    def bad(req):
        edit = {"file": "crawler/engine.py", "find": engine, "replace": broken}
        return response(
            [tool_use("propose_fix", {"issue_id": 0, "summary": "a", "edits": [edit]}, 1)]
        )

    def gives_up(req):
        return response([], "end_turn")

    def retry(req):
        nudge = req["messages"][-1]["content"]
        assert isinstance(nudge, str) and "Not finished" in nudge and "current_url" in nudge
        good = "class Engine:\n    async def worker(self, a, b, c, d, e):\n        print(a)\n"
        edit = {"file": "crawler/engine.py", "find": engine, "replace": good}
        return response(
            [tool_use("propose_fix", {"issue_id": 0, "summary": "b", "edits": [edit]}, 2)]
        )

    result = run_fixes(ScriptedClient([bad, gives_up, retry]), repo, [target], [0], fallbacks=False)
    fix = result.fixes[0]
    assert fix["verified"] is True
    assert "line 3: undefined name 'current_url'" in fix["history"][0]
    assert "Complexity: `worker` 21 -> 21" in fix["history"][0]
    assert "`worker` complexity 21 -> 1" in fix["history"][1]


def test_thrown_away_fix_shows_its_attempts():
    report = build_report(Repo.from_dict(JWT))
    report["agent"] = {
        "enabled": True,
        "ran": True,
        "fixes_rejected": [
            {
                "title": "Complex function `worker`",
                "why": "undefined name",
                "history": [
                    "Code check failed: x. Complexity: `worker` 33 -> 12 (limit 15).",
                    "Code check failed: y.",
                ],
            }
        ],
    }
    md = report_markdown(report, "x", {})
    assert "### Complex function `worker` (fix thrown away)" in md
    assert "- Attempt 1: Code check failed: x. Complexity: `worker` 33 -> 12 (limit 15)." in md


def test_generated_playwright_tests_cover_writes_and_sign_in():
    report = {
        "routes": [],
        "features": [
            {
                "name": "Auth",
                "importance": 50,
                "routes": ["POST /api/v1/auth/login", "POST /api/v1/auth/register", "GET /login"],
            },
            {
                "name": "Crawl",
                "importance": 90,
                "routes": [
                    "POST /api/v1/crawls",
                    "GET /api/v1/crawls",
                    "GET /api/v1/crawls/:id",
                    "POST /api/webhooks/stripe",
                ],
            },
        ],
    }
    spec = playwright_suite(report, "https://preview.example.com")
    assert 'const LOGIN_PATH = "/api/v1/auth/login";' in spec
    assert "POST /api/v1/crawls refuses a caller who is not signed in" in spec
    assert "expect([401, 403]).toContain(res.status());" in spec
    assert "POST /api/v1/crawls lets a signed-in user through" in spec
    assert "POST /api/v1/auth/login refuses a wrong password" in spec
    assert "rejects an empty sign-up" in spec
    assert "webhooks/stripe handles bad input" in spec
    assert "test.skip(!haveCredentials" in spec and "TODO" not in spec
    assert "Needs real ids, so not generated: GET /api/v1/crawls/:id" in spec
    assert _js_error("shipgate.spec.ts", spec) is None
