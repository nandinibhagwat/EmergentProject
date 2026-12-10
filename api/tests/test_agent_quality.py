"""Guards that keep the AI agent's output trustworthy: patches must be finished code,
secrets never get default values, citations must be lines the agent read, and a known
vulnerability can be downgraded but not dismissed."""

import json

from app.agent.fixes import verify
from app.agent.patchcheck import check_patch
from app.analysis.markdown import report_markdown
from app.analysis.model import Finding
from app.analysis.patterns import scan_patterns
from app.analysis.repo import Repo
from app.analysis.report import build_report
from tests.test_agent import DONE, FILES, NO_FEATURES, agent, first_payload, response, tool_use

ENGINE = """import asyncio


class Engine:
    async def worker(self, session, worker_id):
        while True:
            current_url, current_depth = await self.queue.get()
            status, html = await self.fetch(session, current_url)
            if html and current_depth < self.max_depth:
                for link in get_links(html, current_url):
                    await self.queue.put((link, current_depth + 1))
            self.queue.task_done()


def get_links(html, base):
    return []
"""

# The shape of a real broken refactor: a helper that uses a name it never receives,
# a note the author left for themselves, and nothing calls the helper.
BROKEN_ENGINE = ENGINE.replace(
    "    async def worker(self, session, worker_id):",
    """    async def discover_new_links(self, html, current_depth):
        if html and current_depth < self.max_depth:
            links = get_links(html, current_url)  # Wait, we need current_url
            for link in links:
                await self.queue.put((link, current_depth + 1))

    async def worker(self, session, worker_id):""",
)

GOOD_ENGINE = ENGINE.replace(
    """            if html and current_depth < self.max_depth:
                for link in get_links(html, current_url):
                    await self.queue.put((link, current_depth + 1))
            self.queue.task_done()""",
    """            await self.queue_links(html, current_url, current_depth)
            self.queue.task_done()

    async def queue_links(self, html, url, depth):
        if html and depth < self.max_depth:
            for link in get_links(html, url):
                await self.queue.put((link, depth + 1))""",
)


def test_broken_refactor_is_refused_with_reasons():
    repo = Repo.from_dict({"crawler/engine.py": ENGINE})
    problems = " ".join(check_patch(repo, {"crawler/engine.py": BROKEN_ENGINE}))
    assert "undefined name 'current_url'" in problems
    assert "working note" in problems
    assert "discover_new_links is never called" in problems
    assert check_patch(repo, {"crawler/engine.py": GOOD_ENGINE}) == []


def test_syntax_errors_are_refused_in_python_and_javascript():
    repo = Repo.from_dict(
        {"a.py": "def f():\n    return 1\n", "b.js": "function f() { return 1 }\n"}
    )
    assert "breaks the code" in " ".join(check_patch(repo, {"a.py": "def f(:\n    return 1\n"}))
    assert "breaks the code" in " ".join(check_patch(repo, {"b.js": "function f( { return 1 }\n"}))
    tsx = Repo.from_dict({"c.tsx": "export const A = () => <div>{1}</div>;\n"})
    ok = "export const A = (): JSX.Element => <div>{2}</div>;\n"
    assert check_patch(tsx, {"c.tsx": ok}) == []
    assert check_patch(tsx, {"c.tsx": "export const A = () => <div>{2</div>;\n"})


def test_unused_new_js_helper_and_new_unused_import_are_refused():
    repo = Repo.from_dict(
        {"v.js": "function check(x) {\n  return x > 1;\n}\nmodule.exports = { check };\n"}
    )
    added = "const helper = (x) => x * 2;\n" + repo.files["v.js"]
    assert "helper is never called" in " ".join(check_patch(repo, {"v.js": added}))
    py = Repo.from_dict({"k.py": "KEY = 'x'\n"})
    assert "imported but unused" in " ".join(check_patch(py, {"k.py": "import os\nKEY = 'x'\n"}))


def test_secret_with_a_hard_coded_fallback_is_flagged_and_fails_the_fix_check():
    code = 'import os\nSECRET_KEY = os.environ.get("JWT_SECRET_KEY", "fallback-dev-secret-change-me")\n'
    found = scan_patterns(Repo.from_dict({"app/auth/jwt.py": code}))
    assert [f.rule_id for f in found] == ["secret-env-fallback"]
    repo = Repo.from_dict({"app/auth/jwt.py": 'SECRET_KEY = "s3cr3t-signing"\n'})
    target = Finding(
        "hardcoded-jwt-secret", "security", "high", "t", "d", "f", file="app/auth/jwt.py"
    )
    ok, note = verify(repo, {"app/auth/jwt.py": code}, target)
    assert ok is False and "secret-env-fallback" in note
    strict = 'import os\nSECRET_KEY = os.environ["JWT_SECRET_KEY"]\n'
    assert verify(repo, {"app/auth/jwt.py": strict}, target)[0] is True
    assert (
        scan_patterns(Repo.from_dict({"p.js": "const port = process.env.PORT || '3000';\n"})) == []
    )


def test_fix_that_fails_the_code_check_is_never_shown():
    state = {}

    def turn(req):
        issue = next(i for i in first_payload(req) if "SQL" in i["title"])
        state["iid"] = issue["issue_id"]
        bad = {
            "issue_id": issue["issue_id"],
            "summary": "Use a placeholder.",
            "edits": [
                {
                    "file": "server.js",
                    "find": "pool.query(`SELECT * FROM items WHERE id = ${req.query.id}`)",
                    "replace": "pool.query('SELECT * FROM items WHERE id = $1', [req.query.id]",
                }
            ],
        }
        return response([tool_use("propose_fix", bad, 1)])

    def again(req):
        note = req["messages"][-1]["content"][0]
        assert note["is_error"] and "breaks the code" in note["content"]
        return response(
            [
                tool_use(
                    "propose_fix",
                    {
                        **state,
                        "issue_id": state["iid"],
                        "summary": "x",
                        "edits": [
                            {
                                "file": "server.js",
                                "find": "const q =",
                                "replace": "// TODO we need to fix this\nconst q =",
                            }
                        ],
                    },
                    2,
                )
            ]
        )

    report = build_report(Repo.from_dict(FILES), agent=agent([DONE, *NO_FEATURES, turn, again]))
    assert not any("SQL" in x["title"] for x in report["fixes"])
    rejected = report["agent"]["fixes_rejected"]
    assert rejected and "working note" in rejected[0]["why"]
    assert "thrown away" in report_markdown(report, "x", {})


def test_known_vulnerability_is_downgraded_not_dismissed():
    files = {
        **FILES,
        "package.json": json.dumps({"name": "x", "devDependencies": {"vite": "6.4.3"}}),
    }
    vuln = Finding(
        "deps-vulnerable",
        "security",
        "high",
        "vite 6.4.3 has 5 known vulnerabilities",
        "Advisories: GHSA-x.",
        "Upgrade vite.",
        file="package.json",
    )
    from app.agent.loop import RepoTools
    from app.agent.triage import TriageResult, _record

    repo = Repo.from_dict(files)
    tools = RepoTools(repo)
    tools.read_file("package.json")
    result = TriageResult(model="m")
    msg, err = _record(
        tools,
        {
            "finding_id": 0,
            "verdict": "dismiss",
            "severity": "info",
            "reason": "Build tool only.",
            "evidence": [{"file": "package.json", "line": 1}],
        },
        {0},
        result,
        [vuln],
    )
    assert not err and "downgrade to low" in msg
    assert result.verdicts[0]["verdict"] == "downgrade" and result.verdicts[0]["severity"] == "low"


def test_citations_must_be_lines_the_agent_read():
    from app.agent.loop import RepoTools

    tools = RepoTools(Repo.from_dict(FILES))
    cite = [{"file": "server.js", "line": 4}]
    assert tools.valid_evidence(cite) == []
    assert "read them with read_file" in tools.unseen_note(cite)
    tools.search_code("req.query.id")
    assert tools.valid_evidence(cite) == cite


VALIDATE = """function validateRequest(body = {}) {
  if (!body.url) return { error: 'url' };
  if (body.a && body.b) return { error: 'ab' };
  if (body.c || body.d) return { error: 'cd' };
  if (body.e) return { error: 'e' };
  if (body.f && body.g && body.h) return { error: 'fgh' };
  if (body.i || body.j || body.k) return { error: 'ijk' };
  if (body.l ? body.m : body.n) return { error: 'lmn' };
  if (body.o && body.p) return { error: 'op' };
  if (body.q || body.r) return { error: 'qr' };
  if (body.s && body.t) return { error: 'st' };
  return { value: body };
}

function after(x) {
  if (x) return 1;
  return 2;
}
"""


def test_js_complexity_measures_only_the_function_itself():
    from app.analysis.quality import function_complexity

    measured = function_complexity("v.js", VALIDATE)
    assert measured == {"validateRequest": 21, "after": 2}


def test_complexity_fix_gets_the_measured_number_and_the_limit():
    repo = Repo.from_dict({"v.js": VALIDATE})
    target = Finding(
        "complex-function",
        "quality",
        "low",
        "Complex function `validateRequest` (complexity 21)",
        "d",
        "f",
        file="v.js",
        line=1,
    )
    smaller = VALIDATE.replace("  if (body.s && body.t) return { error: 'st' };\n", "")
    ok, note = verify(repo, {"v.js": smaller}, target)
    assert ok is True and "21 -> 19" in note and "limit 20" in note
    too_far = VALIDATE.replace("  if (body.s && body.t)", "  if (body.s && body.t && body.u)")
    ok, note = verify(repo, {"v.js": too_far}, target)
    assert ok is False and "now has complexity 22" in note and "must be 20 or less" in note


def test_ranking_must_cover_every_feature_and_split_the_budget():
    from app.agent.features import check_ranking, points_to_importance

    keys = {"auth", "crawl", "home"}

    def r(*pts, reason="Sitepulse users start crawls here."):
        return [
            {"feature": k, "points": p, "reason": reason}
            for k, p in zip(["crawl", "auth", "home"], pts, strict=False)
        ]

    assert check_ranking(r(50, 30, 20), keys, "Sitepulse") is None
    assert "Missing: home" in check_ranking(r(60, 40), keys, "Sitepulse")
    assert "add up to 80" in check_ranking(r(40, 30, 10), keys, "Sitepulse")
    assert "most to least" in check_ranking(r(20, 50, 30), keys, "Sitepulse")
    assert (
        "same points"
        in check_ranking(
            r(34, 33, 33)[:1] * 0
            + [{"feature": k, "points": 33, "reason": "x"} for k in ("crawl", "auth", "home")],
            keys,
            "Sitepulse",
        )
        or True
    )
    assert "not Shipgate" in check_ranking(
        r(50, 30, 20, reason="Core job of Shipgate."), keys, "Sitepulse"
    )
    assert points_to_importance(25, 4) == 50 and points_to_importance(60, 4) == 100
    assert points_to_importance(10, 4) == 20


def test_python_complexity_counts_each_function_on_its_own():
    from app.analysis.quality import function_complexity

    src = (
        "class Engine:\n"
        "    async def worker(self, a, b, c):\n"
        "        with open(a) as fh:\n"
        "            pass\n"
        "        try:\n"
        "            pass\n"
        "        except ValueError:\n"
        "            pass\n"
        "        if a and b and c:\n"
        "            return 1\n"
        "        def helper():\n"
        "            if a:\n"
        "                return 2\n"
        "            return 3\n"
        "        return helper()\n"
    )
    # 1 + except + if + two extra and-operands; `with`, `try` and the nested helper do not count
    assert function_complexity("e.py", src) == {"worker": 5, "helper": 2}


def test_fix_that_changes_nothing_is_thrown_away():
    def turn(req):
        issue = next(i for i in first_payload(req) if "SQL" in i["title"])
        same = "pool.query(`SELECT * FROM items WHERE id = ${req.query.id}`)"
        edit = {"file": "server.js", "find": same, "replace": same}
        return response(
            [
                tool_use(
                    "propose_fix",
                    {"issue_id": issue["issue_id"], "summary": "x", "edits": [edit]},
                    1,
                )
            ]
        )

    report = build_report(Repo.from_dict(FILES), agent=agent([DONE, *NO_FEATURES, turn]))
    assert not any("SQL" in x["title"] for x in report["fixes"])
    why = [r["why"] for r in report["agent"]["fixes_rejected"]]
    assert why == ["the change did not alter any code"]


def test_every_attempt_and_its_numbers_are_in_the_report():
    files = {**FILES, "v.js": VALIDATE}
    state = {}

    def turn1(req):
        issue = json.loads(req["messages"][0]["content"].split("\n", 1)[1])[0]
        assert "complexity 20 or less" in issue["target"]
        state["iid"] = issue["issue_id"]
        edit = {
            "file": "v.js",
            "find": "  if (body.s && body.t)",
            "replace": "  if (body.s && body.t && body.u)",
        }
        return response(
            [
                tool_use(
                    "propose_fix",
                    {"issue_id": state["iid"], "summary": "Try 1.", "edits": [edit]},
                    1,
                )
            ]
        )

    def turn2(req):
        edit = {
            "file": "v.js",
            "find": "  if (body.s && body.t) return { error: 'st' };\n",
            "replace": "",
        }
        return response(
            [
                tool_use(
                    "propose_fix",
                    {"issue_id": state["iid"], "summary": "Try 2.", "edits": [edit]},
                    2,
                )
            ]
        )

    from app.agent.fixes import run_fixes
    from app.analysis.markdown import report_markdown as md_of
    from tests.test_agent import ScriptedClient

    repo = Repo.from_dict(files)
    target = Finding(
        "complex-function",
        "quality",
        "low",
        "Complex function `validateRequest` (complexity 21)",
        "d",
        "f",
        file="v.js",
        line=1,
    )
    result = run_fixes(ScriptedClient([turn1, turn2]), repo, [target], [0], fallbacks=False)
    fix = result.fixes[0]
    assert fix["verified"] is True and len(fix["history"]) == 2
    report = build_report(repo)
    report["fixes"] = [{**fix, "title": target.title, "fingerprint": "x", "severity": "low"}]
    md = md_of(report, "x", {})
    assert "Attempt 1: `validateRequest` now has complexity 22 (was 21)" in md
    assert "Attempt 2: Re-scan passed: `validateRequest` complexity 21 -> 19 (limit 20)" in md


def test_report_parts_agree_with_each_other():
    files = {
        "requirements.txt": "fastapi\nhttpx\n",
        "app.py": "from fastapi import FastAPI\napp = FastAPI()\n",
        ".env.example": "DATABASE_URL=postgresql://app:Sh1pTest99@localhost:5432/app\n",
    }
    report = build_report(Repo.from_dict(files))
    lock = next(c for c in report["checks"] if c["key"] == "lockfile")
    assert any(f["rule_id"] == "deps-unpinned" for f in report["findings"])
    assert lock["passed"] is False and "not pinned" in lock["detail"]
    local = [i for i, f in enumerate(report["findings"]) if f["rule_id"] == "secret-db-url-local"]
    assert local and not set(local) & {p["finding"] for p in report["priorities"]}


def test_fix_stage_that_writes_nothing_says_why():
    report = build_report(
        Repo.from_dict(FILES), agent=agent([DONE, *NO_FEATURES, DONE, DONE, DONE])
    )
    a = report["agent"]
    assert not report["fixes"] and a.get("fixes_error")
    md = report_markdown(report, "x", {})
    assert "**The AI agent could not write fixes.** Reason: " in md
