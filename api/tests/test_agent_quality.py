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
from tests.test_agent import DONE, FILES, agent, first_payload, response, tool_use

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

    report = build_report(Repo.from_dict(FILES), agent=agent([DONE, DONE, turn, again]))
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
