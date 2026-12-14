"""Gaps found in the SitePulse scan: a refactor that changed a call's arguments was
marked proven, sign-in routes were tested as protected writes, router prefixes were
lost, a shared helper was tagged with the wrong feature, and agent decisions were not
kept for fine-tuning."""

from app.agent.decisions import collect, prompt_hashes
from app.agent.patchcheck import _js_error, behaviour_problems
from app.analysis.features import Feature as Feat
from app.analysis.features import FeatureGraph, assign_findings
from app.analysis.model import Finding
from app.analysis.repo import Repo
from app.analysis.routes import extract_routes
from app.analysis.testgen import playwright_suite

ENGINE = """def get_links(html, base_url):
    return [base_url + h for h in html]


def worker(queue, current_url, html):
    try:
        links = get_links(html, current_url)
    except ValueError as exc:
        log.error("failed %s: %s", current_url, exc)
        return []
    return links
"""


def test_refactor_that_drops_the_base_url_is_refused():
    repo = Repo.from_dict({"crawler/engine.py": ENGINE})
    broken = ENGINE.replace(
        "        links = get_links(html, current_url)",
        "        links = discover_links(html)",
    ).replace(
        "def worker(",
        'def discover_links(html):\n    return get_links(html, "")\n\n\ndef worker(',
    )
    problems = behaviour_problems(repo, {"crawler/engine.py": broken})
    assert problems
    assert "get_links(html, '')" in problems[0] or 'get_links(html, "")' in problems[0]
    assert "current_url" in problems[0] and "fixed value" in problems[0]

    kept = ENGINE.replace(
        "        links = get_links(html, current_url)",
        "        links = discover_links(html, current_url)",
    ).replace(
        "def worker(",
        "def discover_links(html, current_url):\n    return get_links(html, current_url)\n\n\n"
        "def worker(",
    )
    assert behaviour_problems(repo, {"crawler/engine.py": kept}) == []


def test_dropping_a_value_from_an_error_log_is_refused():
    repo = Repo.from_dict({"crawler/engine.py": ENGINE})
    quiet = ENGINE.replace('log.error("failed %s: %s", current_url, exc)', 'log.error("failed")')
    problems = behaviour_problems(repo, {"crawler/engine.py": quiet})
    assert problems and "no longer passed" in problems[0]


def test_removing_a_hard_coded_default_is_allowed():
    old = 'import os\nKEY = os.getenv("JWT_SECRET", "dev-secret")\n'
    new = 'import os\nKEY = os.environ["JWT_SECRET"]\n'
    repo = Repo.from_dict({"app/config.py": old, "app/b.py": 'x = os.getenv("A", "1")\n'})
    assert behaviour_problems(repo, {"app/config.py": new}) == []
    js_old = "const t = jwt.sign(payload, 'hard-coded');\n"
    js_new = "const t = jwt.sign(payload, process.env.JWT_SECRET);\n"
    assert behaviour_problems(Repo.from_dict({"a.js": js_old}), {"a.js": js_new}) == []


def test_javascript_call_that_loses_its_argument_is_refused():
    old = "function crawl(url) {\n  return fetchPage(url, { timeout: 5000 });\n}\n"
    new = "function crawl(url) {\n  return fetchPage(undefined, { timeout: 5000 });\n}\n"
    problems = behaviour_problems(Repo.from_dict({"a.js": old}), {"a.js": new})
    assert problems and "`url`" in problems[0]


MAIN = """from fastapi import FastAPI
from app.api.endpoints import websites
from app.auth.routes import router as auth_router

app = FastAPI()
app.include_router(auth_router, prefix="/api/v1")
app.include_router(websites.router, prefix="/api/v1/websites")
"""
AUTH = """from fastapi import APIRouter
router = APIRouter(prefix="/auth")

@router.post("/login")
def login(): ...

@router.post("/signup")
def signup(): ...
"""
SITES = """from fastapi import APIRouter, Depends
router = APIRouter()

@router.post("/")
def add(user=Depends(get_current_user)): ...
"""
FLASK = """from flask import Blueprint
bp = Blueprint("pages", __name__, url_prefix="/account")

@bp.route("/profile", methods=["GET", "POST"])
def profile(): ...
"""


def test_router_prefixes_give_the_real_paths():
    repo = Repo.from_dict(
        {
            "backend/app/main.py": MAIN,
            "backend/app/auth/routes.py": AUTH,
            "backend/app/api/endpoints/websites.py": SITES,
            "backend/app/pages.py": FLASK,
            "backend/app/__init__.py": "",
        }
    )
    got = {(r.method, r.path) for r in extract_routes(repo)}
    assert ("POST", "/api/v1/auth/login") in got
    assert ("POST", "/api/v1/auth/signup") in got
    assert ("POST", "/api/v1/websites/") in got
    assert ("GET", "/account/profile") in got and ("POST", "/account/profile") in got
    assert ("POST", "/login") not in got and ("POST", "/") not in got


def test_sign_in_and_page_forms_are_not_tested_as_protected_writes():
    report = {
        "routes": [
            {"method": "POST", "path": "/login", "kind": "page", "has_auth": False},
            {"method": "POST", "path": "/signup", "kind": "page", "has_auth": False},
            {"method": "POST", "path": "/", "kind": "page", "has_auth": False},
            {"method": "POST", "path": "/settings", "kind": "page", "has_auth": True},
        ],
        "features": [
            {
                "name": "Auth",
                "importance": 60,
                "routes": [
                    "POST /login",
                    "POST /api/v1/auth/login",
                    "POST /api/v1/auth/register",
                    "POST /signup",
                ],
            },
            {"name": "Home", "importance": 30, "routes": ["GET /", "POST /", "POST /settings"]},
        ],
    }
    spec = playwright_suite(report, None)
    assert 'const LOGIN_PATH = "/api/v1/auth/login";' in spec
    assert "POST /login refuses" not in spec and "POST /login lets" not in spec
    assert "POST /login rejects an empty sign-in" in spec
    assert "POST /signup rejects an empty sign-up" in spec
    assert "POST / refuses" not in spec and "POST / handles an empty form" in spec
    assert "POST /settings refuses a caller who is not signed in" in spec
    assert "maxRedirects: 0" in spec
    assert _js_error("shipgate.spec.ts", spec) is None


def test_shared_helper_belongs_to_the_feature_that_calls_it():
    server = (
        "const { validateCrawlRequest } = require('./validation');\n"
        "app.post('/api/v1/auth/login', async (req, res) => {\n"
        "  const user = await login(req.body);\n"
        "  res.json(user);\n"
        "});\n"
        "app.post('/api/v1/crawls', requireAuth, async (req, res) => {\n"
        "  const v = validateCrawlRequest(req.body);\n"
        "  res.json(v);\n"
        "});\n"
    )
    validation = (
        "function validateCrawlRequest(body) {\n"
        "  return isPublicAddress(body.host);\n"
        "}\n"
        "\n"
        "function isPublicAddress(address) {\n"
        "  return address !== '127.0.0.1';\n"
        "}\n"
        "module.exports = { validateCrawlRequest };\n"
    )
    repo = Repo.from_dict({"backend/server.js": server, "backend/validation.js": validation})
    graph = FeatureGraph(
        features={
            "auth": Feat(
                "auth",
                "Auth",
                routes=["POST /api/v1/auth/login"],
                entry_files=["backend/server.js"],
                files=["backend/server.js", "backend/validation.js"],
            ),
            "crawl": Feat(
                "crawl",
                "Crawl",
                routes=["POST /api/v1/crawls"],
                entry_files=["backend/server.js"],
                files=["backend/server.js", "backend/validation.js"],
            ),
        },
        edges=[],
        file_owner={
            "backend/server.js": ["auth", "crawl"],
            "backend/validation.js": ["auth", "crawl"],
        },
    )
    f = Finding(
        "complex-function",
        "quality",
        "medium",
        "Complex function `isPublicAddress`",
        "d",
        "x",
        file="backend/validation.js",
        line=6,
    )
    assign_findings(graph, [f], repo)
    assert f.feature == "crawl"


def test_agent_decisions_are_collected_with_masked_code():
    code = 'SECRET = "kq83jfa9xz2mvnqp1rzz"\nrun()\n'
    repo = Repo.from_dict({"app/a.py": code})
    report = {
        "agent": {
            "ran": True,
            "model": "gemini-3.5-flash-lite",
            "dismissed": [
                {
                    "rule_id": "sql-injection",
                    "title": "SQL built from strings",
                    "severity": "high",
                    "file": "app/a.py",
                    "line": 2,
                    "reason": "Columns are a fixed list.",
                    "evidence": [{"file": "app/a.py", "line": 1}],
                }
            ],
        },
        "findings": [
            {
                "rule_id": "hardcoded-secret",
                "title": "Secret in code",
                "severity": "high",
                "file": "app/a.py",
                "line": 1,
                "detail": "d",
                "fingerprint": "fp1",
                "agent": {
                    "verdict": "confirm",
                    "from_severity": None,
                    "reason": "Real key.",
                    "evidence": [{"file": "app/a.py", "line": 1}],
                },
            }
        ],
        "features": [],
        "fixes": [
            {
                "fingerprint": "fp1",
                "title": "Secret in code",
                "severity": "high",
                "file": "app/a.py",
                "line": 1,
                "summary": "Read it from the env.",
                "diff": '-SECRET = "kq83jfa9xz2mvnqp1rzz"\n+SECRET = os.environ["SECRET"]',
                "verified": True,
                "check": "ok",
                "attempts": 1,
                "history": ["ok"],
            }
        ],
    }
    rows = collect(report, repo)
    assert [r["stage"] for r in rows] == ["triage", "triage", "fix"]
    assert all(r["prompt_hash"] == prompt_hashes()[r["stage"]] for r in rows)
    assert rows[0]["output"]["verdict"] == "confirm"
    assert rows[1]["output"]["verdict"] == "dismiss"
    blob = repr(rows)
    assert "kq83jfa9xz2mvnqp1rzz" not in blob and "[masked]" in blob
    assert collect({"agent": {"ran": False}}, repo) == []


def test_a_misplaced_snippet_does_not_use_up_an_attempt():
    from app.agent.fixes import run_fixes
    from tests.test_agent import ScriptedClient, response, tool_use

    code = "def a():\n    x = 1\n    return x\n\n\ndef b():\n    x = 1\n    return x\n"
    repo = Repo.from_dict({"app/m.py": code})
    target = Finding(
        "complex-function",
        "quality",
        "medium",
        "Complex function `a`",
        "d",
        "f",
        file="app/m.py",
        line=1,
    )

    def twice(req):
        edit = {"file": "app/m.py", "find": "    x = 1\n", "replace": "    x = 2\n"}
        return response(
            [tool_use("propose_fix", {"issue_id": 0, "summary": "s", "edits": [edit]}, 1)]
        )

    def missing(req):
        note = req["messages"][-1]["content"][0]["content"]
        assert "appears 2 times (lines 2, 7)" in note and "not counted" in note
        edit = {"file": "app/m.py", "find": "  y = 1", "replace": "  y = 2"}
        return response(
            [tool_use("propose_fix", {"issue_id": 0, "summary": "s", "edits": [edit]}, 2)]
        )

    def stop(req):
        note = req["messages"][-1]["content"][0]["content"]
        assert "was not found" in note and "not counted" in note
        return response([{"type": "text", "text": "Done."}])

    result = run_fixes(
        ScriptedClient([twice, missing, stop, stop, stop]), repo, [target], [0], fallbacks=False
    )
    assert 0 not in result.fixes


def test_express_middleware_with_a_path_prefix_protects_later_routes():
    server = (
        "app.post('/api/v1/auth/login', async (req, res) => {});\n"
        "app.use('/api/v1', (req, res, next) => req.path.startsWith('/auth/') ? next() : "
        "requireAuth(req, res, next));\n"
        "app.post('/api/v1/crawls', async (req, res, next) => {\n  res.json({});\n});\n"
        "app.post('/hooks/stripe', async (req, res) => {});\n"
    )
    got = {r.path: r.has_auth for r in extract_routes(Repo.from_dict({"server.js": server}))}
    assert got == {"/api/v1/auth/login": False, "/api/v1/crawls": True, "/hooks/stripe": False}


def test_error_middleware_and_a_pinned_dockerfile_in_a_subfolder_count():
    from app.analysis.deploy import ERROR_HANDLER, run_checks

    assert ERROR_HANDLER.search("app.use((err, _req, res, _next) => { res.end(); });")
    assert ERROR_HANDLER.search("app.use(function (error, req, res, next) {")
    assert not ERROR_HANDLER.search("list.forEach((event, i, all, x) => {})")
    repo = Repo.from_dict({"backend/Dockerfile": "FROM node:22-bookworm-slim\n", "a.js": "x"})
    checks = {c.key: c.passed for c in run_checks(repo, [], [])}
    assert checks["runtime_pinned"]


def test_values_followed_through_a_variable():
    from app.analysis.patterns import scan_patterns

    js = (
        "const jwt = require('jsonwebtoken');\n"
        "const SIGNING_KEY = 'k8Hq2LmZp9Xr4TvB7nWc1YsD5fGj3QaE6uIo0PlK';\n"
        "function issue(user) {\n"
        "  return jwt.sign({ sub: user.id }, SIGNING_KEY, { expiresIn: '1h' });\n"
        "}\n"
        "const msg = new URLSearchParams(location.search).get('msg');\n"
        "document.getElementById('note').innerHTML = msg;\n"
        "document.getElementById('safe').innerHTML = DOMPurify.sanitize(msg);\n"
        "app.get('/file', (req, res) => {\n"
        "  const file = path.join(DIR, req.query.name);\n"
        "  res.sendFile(file);\n"
        "});\n"
    )
    py = (
        "import os\n"
        "from fastapi import APIRouter, Depends\n"
        "from fastapi.responses import FileResponse\n"
        "router = APIRouter()\n"
        "\n"
        "@router.get('/download')\n"
        "def download(name: str, user=Depends(get_user)):\n"
        "    return FileResponse(os.path.join(UPLOAD_DIR, name))\n"
        "\n"
        "@router.get('/safe')\n"
        "def safe(name: str):\n"
        "    return FileResponse(os.path.join(UPLOAD_DIR, os.path.basename(name)))\n"
        "\n"
        "SECRET = os.environ['JWT_SECRET']\n"
        "def make(p):\n"
        "    return jwt.encode(p, SECRET, algorithm='HS256')\n"
    )
    found = {
        (f.rule_id, f.file, f.line)
        for f in scan_patterns(Repo.from_dict({"web/app.js": js, "api/files.py": py}))
    }
    assert ("hardcoded-jwt-secret", "web/app.js", 2) in found
    assert ("xss-innerhtml", "web/app.js", 7) in found
    assert ("xss-innerhtml", "web/app.js", 8) not in found
    assert ("path-traversal", "web/app.js", 11) in found
    assert ("path-traversal", "api/files.py", 8) in found
    assert ("path-traversal", "api/files.py", 12) not in found
    assert not any(r == "hardcoded-jwt-secret" and f == "api/files.py" for r, f, _ in found)


def test_a_candidate_cannot_be_reported_again_as_a_new_issue():
    from app.agent.loop import RepoTools
    from app.agent.triage import TriageResult, _report

    code = "a = 1\n" * 20
    repo = Repo.from_dict({"app/r.js": code})
    tools = RepoTools(repo)
    tools.read_file("app/r.js", 1, 20)  # evidence must cite lines the agent has read
    findings = [
        Finding(
            "path-traversal",
            "security",
            "high",
            "File path taken from the request",
            "d",
            "f",
            file="app/r.js",
            line=10,
        ),
        Finding(
            "complex-function",
            "quality",
            "low",
            "Complex function `x`",
            "d",
            "f",
            file="app/r.js",
            line=12,
        ),
    ]
    result = TriageResult(model="m", checked=1)
    args = {
        "title": "File path traversal in /api/file",
        "category": "security",
        "severity": "high",
        "detail": "d",
        "fix": "f",
        "evidence": [{"file": "app/r.js", "line": 11}],
    }
    msg, err = _report(tools, args, result, set(), findings, {0})
    assert err and "candidate 0" in msg and "record_verdict" in msg and not result.new_issues
    other = {**args, "title": "Open redirect", "evidence": [{"file": "app/r.js", "line": 18}]}
    msg, err = _report(tools, other, result, set(), findings, {0})
    assert not err and len(result.new_issues) == 1
    again = {
        **other,
        "title": "Redirect to any site",
        "evidence": [{"file": "app/r.js", "line": 17}],
    }
    msg, err = _report(tools, again, result, set(), findings, {0})
    assert err and "already reported" in msg


def test_python_order_by_from_an_allow_list_is_identifier_interpolation():
    from app.analysis.patterns import scan_patterns

    py = (
        "SORTS = {'new': 'created_at', 'name': 'name'}\n"
        "def items(db, sort):\n"
        "    order_by = SORTS.get(sort, 'created_at')\n"
        "    return db.execute(f\"SELECT * FROM items WHERE owner = :o ORDER BY {order_by}\", {'o': 1})\n"
        "def bad(db, item_id):\n"
        '    return db.execute(f"SELECT * FROM items WHERE id = {item_id}")\n'
    )
    rules = {(f.rule_id, f.line) for f in scan_patterns(Repo.from_dict({"app/q.py": py}))}
    assert ("sql-identifier-interpolation", 4) in rules and ("sql-injection-concat", 4) not in rules
    assert ("sql-injection-concat", 6) in rules


def test_same_commit_keeps_the_agents_earlier_results_when_it_cannot_run():
    from app.agent.decisions import collect
    from app.agent.loop import LoopStats
    from app.analysis.markdown import report_markdown
    from app.analysis.report import build_report
    from tests.test_agent import FILES, agent, first_payload, response, tool_use

    ids = {}

    def turn1(req):
        ids.update({c["rule"]: c["finding_id"] for c in first_payload(req)["candidates"]})
        return response(
            [
                tool_use("read_file", {"path": ".github/workflows/ci.yml"}, 1),
                tool_use("read_file", {"path": "server.js"}, 2),
            ]
        )

    def turn2(req):
        db = next(v for k, v in ids.items() if k.startswith("secret-db-url"))
        return response(
            [
                tool_use(
                    "record_verdict",
                    {
                        "finding_id": db,
                        "verdict": "dismiss",
                        "severity": "info",
                        "reason": "CI throwaway database.",
                        "evidence": [{"file": ".github/workflows/ci.yml", "line": 7}],
                    },
                    3,
                ),
                tool_use(
                    "record_verdict",
                    {
                        "finding_id": ids["sql-injection-concat"],
                        "verdict": "downgrade",
                        "severity": "medium",
                        "reason": "Only admins reach it.",
                        "evidence": [{"file": "server.js", "line": 3}],
                    },
                    4,
                ),
            ]
        )

    repo = Repo.from_dict(FILES)
    first = build_report(repo, agent=agent([turn1, turn2]))
    assert first["agent"]["checked_any"]

    class Down:
        """An agent whose provider is out of quota for every stage."""

        def __init__(self):
            self.client = None

        def _failed(self, result):
            result.stats = LoopStats(error="gemini-3.5-flash-lite: daily free quota used up (429)")
            return result

        def triage(self, repo, findings, routes):
            from app.agent.triage import TriageResult

            return self._failed(TriageResult(model="gemini-3.5-flash-lite", checked=2))

        def features(self, repo, graph, scores):
            from app.agent.features import FeatureResult

            return self._failed(FeatureResult())

        def fixes(self, repo, findings, targets):
            from app.agent.fixes import FixResult

            return self._failed(FixResult())

    # A scan from before the triage instructions changed: its verdicts are not reused
    # while the agent runs, but they still stand in when it cannot.
    first["agent"].pop("triage_version")
    earlier = {"report": first, "when": "2026-12-10 16:07 UTC"}
    again = build_report(repo, agent=Down(), earlier=earlier)
    a = again["agent"]
    assert a["carried"]["when"] == "2026-12-10 16:07 UTC" and "quota" in a["carried"]["why"]
    assert [d["rule_id"] for d in a["dismissed"]] == [
        d["rule_id"] for d in first["agent"]["dismissed"]
    ]
    sql = next(f for f in again["findings"] if f["rule_id"] == "sql-injection-concat")
    assert (
        sql["severity"] == "medium" and "Kept from the AI agent's check" in sql["agent"]["reason"]
    )
    assert again["scores"]["security"] == first["scores"]["security"]
    md = report_markdown(again, "x", {})
    assert (
        "**The AI agent could not run for this scan** (gemini-3.5-flash-lite: daily free quota"
        in md
    )
    assert not [r for r in collect(again, repo) if r["stage"] == "triage"]

    # Without an earlier check of the same commit, the rules decide and the report says why.
    alone = build_report(repo, agent=Down())
    assert not alone["agent"].get("carried") and "quota" in alone["agent"]["error"]


def test_parameterising_the_only_query_is_allowed():
    js_old = "app.get('/o', async (req, res) => {\n  const r = await pool.query(`SELECT * FROM orders WHERE id = ${req.query.id}`);\n});\n"
    js_new = js_old.replace(
        "pool.query(`SELECT * FROM orders WHERE id = ${req.query.id}`)",
        "pool.query('SELECT * FROM orders WHERE id = $1', [req.query.id])",
    )
    assert behaviour_problems(Repo.from_dict({"s.js": js_old}), {"s.js": js_new}) == []
    py_old = 'def get(cur, uid):\n    cur.execute(f"SELECT * FROM users WHERE id = {uid}")\n'
    py_new = 'def get(cur, uid):\n    cur.execute("SELECT * FROM users WHERE id = %s", (uid,))\n'
    assert behaviour_problems(Repo.from_dict({"a.py": py_old}), {"a.py": py_new}) == []
    # Dropping the value altogether is still refused.
    js_bad = js_old.replace(
        "pool.query(`SELECT * FROM orders WHERE id = ${req.query.id}`)",
        "pool.query('SELECT * FROM orders WHERE id = 1')",
    )
    assert behaviour_problems(Repo.from_dict({"s.js": js_old}), {"s.js": js_bad})


def test_keys_under_any_name_are_masked_before_the_model_sees_them():
    from app.agent.loop import MASK, mask_secrets

    key = "Zq8vR2mXk4Lp9TnB7wYc3HdF6sJa1GeU"  # random-looking test value
    hexkey = "9f2c4e6a8b0d1f3e5a7c9b2d4f6e8a0c"
    src = "\n".join(
        [
            f"const bookingsConfig = {{ cookieName: 'x.sid', sessionKey: '{key}' }};",
            f'hmac = "{key}"',
            f"const material = '{key}';",
            f'SIGNING_KEY = "{hexkey}"',
            f"const unnamed = ['{key}'];",
            "import x from 'react-dom/client-side-rendering';",
            "const url = 'https://api.example.com/v1/bookings/list';",
            "const name = 'very_long_descriptive_identifier_name';",
            "const ok = `${base}/bookings/${bookingId}/cancel-reservation`;",
        ]
    )
    out = mask_secrets("config.js", src)
    assert key not in out and hexkey not in out
    assert out.count(MASK) == 5
    assert "cookieName: 'x.sid'" in out and "sessionKey: '[masked]'" in out
    for kept in (
        "react-dom/client-side-rendering",
        "https://api.example.com/v1/bookings/list",
        "very_long_descriptive_identifier_name",
        "${bookingId}/cancel-reservation",
    ):
        assert kept in out


def test_same_title_elsewhere_in_the_file_is_a_second_issue():
    from app.agent.loop import RepoTools
    from app.agent.triage import TriageResult, _report

    repo = Repo.from_dict({"app/r.py": "a = 1\n" * 60})
    tools = RepoTools(repo)
    tools.read_file("app/r.py", 1, 60)
    result, seen = TriageResult(model="m", checked=1), set()
    args = {
        "title": "SQL built from request input",
        "category": "security",
        "severity": "high",
        "detail": "d",
        "fix": "f",
        "evidence": [{"file": "app/r.py", "line": 10}],
    }
    assert not _report(tools, args, result, seen, [], set())[1]
    msg, err = _report(tools, args, result, seen, [], set())
    assert err and "Already reported" in msg
    later = {**args, "evidence": [{"file": "app/r.py", "line": 50}]}
    msg, err = _report(tools, later, result, seen, [], set())
    assert not err and len(result.new_issues) == 2


def test_triage_coverage_hands_unread_files_to_the_agent():
    from types import SimpleNamespace as NS

    from app.agent.triage import coverage_files, run_triage
    from app.analysis.model import Route

    files = {
        "app/routes/a.js": "app.get('/a', (req, res) => res.send('ok'))\n",
        "app/routes/b.js": "app.get('/b', (req, res) => res.send('ok'))\n",
        "app/view.js": "el.innerHTML = location.hash\n",
        "app/util.js": "export const add = (a, b) => a + b\n",
        "app/auth.js": "export const t = jwt.sign(user, KEY)\n",
        "tests/a.test.js": "el.innerHTML = 'x'\n",
    }
    repo = Repo.from_dict(files)
    routes = [
        Route("GET", "/a", "app/routes/a.js", 1, "express", False),
        Route("GET", "/b", "app/routes/b.js", 1, "express", False),
    ]
    review = coverage_files(repo, [], [], routes)
    assert review == ["app/routes/a.js", "app/routes/b.js", "app/auth.js", "app/view.js"]

    asked = []

    def create(**kw):
        text = kw["messages"][0]["content"]
        asked.append(text)
        if text.startswith("Coverage pass") and len(kw["messages"]) == 1:
            path = text.split(": ", 1)[1].split(",")[0].split(".")[0] + ".js"
            block = NS(type="tool_use", id=f"r{len(asked)}", name="read_file", input={"path": path})
            return NS(
                content=[block],
                stop_reason="tool_use",
                usage=NS(input_tokens=1, output_tokens=1, cache_read_input_tokens=0),
            )
        return NS(
            content=[NS(type="text", text="Done.")],
            stop_reason="end_turn",
            usage=NS(input_tokens=1, output_tokens=1, cache_read_input_tokens=0),
        )

    client = NS(beta=NS(messages=NS(create=create)))
    result = run_triage(client, repo, [], routes=routes, fallbacks=False, time_budget_s=300)
    passes = [t for t in asked if t.startswith("Coverage pass")]
    assert len(passes) >= 2 and "app/routes/a.js" in passes[0]
    assert result.to_review == 4 and 1 <= result.reviewed <= 4


def test_coverage_runs_without_routes_and_needs_whole_files():
    from types import SimpleNamespace as NS

    from app.agent.loop import RepoTools
    from app.agent.triage import run_triage

    long_file = "x = 1\n" * 500 + "el.innerHTML = location.hash\n"
    repo = Repo.from_dict({"lib/render.js": long_file})
    tools = RepoTools(repo)
    first = tools.read_file("lib/render.js")
    assert "start_line=401" in first and not tools.fully_read("lib/render.js")
    tools.read_file("lib/render.js", 401)
    assert tools.fully_read("lib/render.js")

    asked = []

    def create(**kw):
        asked.append(kw["messages"][0]["content"])
        return NS(
            content=[NS(type="text", text="Done.")],
            stop_reason="end_turn",
            usage=NS(input_tokens=1, output_tokens=1, cache_read_input_tokens=0),
        )

    client = NS(beta=NS(messages=NS(create=create)))
    result = run_triage(client, repo, [], routes=[], fallbacks=False)  # no routes, no findings
    assert result.to_review == 1 and any(t.startswith("Coverage pass") for t in asked)


def test_scanning_its_own_style_of_code_gives_no_false_alarms():
    from app.analysis.grading import security_score
    from app.analysis.patterns import scan_patterns
    from app.analysis.routes import extract_routes
    from app.analysis.secrets import scan_secrets

    deps = (
        "from fastapi import Depends, HTTPException\n"
        "BAD = HTTPException(\n    401, detail='bad token'\n)\n\n"
        "def who(authorization: str = Header(default='')):\n"
        "    if not authorization:\n        raise BAD\n    return 1\n\n"
        "def user_db(uid = Depends(who)):\n    yield uid\n"
    )
    api = (
        "from app.deps import user_db\nrouter = APIRouter()\n\n"
        "@router.post('/items')\ndef add(db = Depends(user_db)):\n    return 1\n\n"
        "@router.post('/open')\ndef open_(db = Depends(get_db)):\n    return 1\n\n"
        'def doc():\n    """Mounted `@router.post("/x")` is served at /api/x."""\n'
    )
    repo = Repo.from_dict(
        {
            "app/deps.py": deps,
            "app/api.py": api,
            "web/Landing.tsx": "const code = \"app.get('/api/admin', h)\";\n",
        }
    )
    routes = {(r.method, r.path): r.has_auth for r in extract_routes(repo)}
    assert routes == {("POST", "/items"): True, ("POST", "/open"): False}

    cfg = 'url: str = Field(..., description="postgresql+psycopg://user:pass@host/db")\n'
    real = 'URL = "postgresql://admin:Zq8vR2mXk4@db.prod.acme-corp.net/app"\n'
    found = [f.rule_id for f in scan_secrets(Repo.from_dict({"cfg.py": cfg}))]
    assert "secret-db-url-password" not in found
    weak = 'URL = "postgresql://admin:password@db.prod.acme-corp.net/app"\n'
    for leaked in (real, weak):
        assert any(
            f.rule_id == "secret-db-url-password"
            for f in scan_secrets(Repo.from_dict({"cfg.py": leaked}))
        )

    cookie = (
        "# CSRF token, readable by the page\nset_cookie(CSRF, t, httponly=False, secure=True)\n"
    )
    rule = 'R = _r(r"""verify\\s*=\\s*False|CERT_NONE""")\n'
    hits = scan_patterns(Repo.from_dict({"auth.py": cookie, "rules.py": rule}))
    assert not [f for f in hits if f.rule_id in ("insecure-cookie", "tls-disabled")]

    demo = Finding("xss-innerhtml", "security", "high", "t", "d", "f", file="examples/shop/a.js")
    test = Finding("xss-innerhtml", "security", "high", "t", "d", "f", file="api/tests/test_x.py")
    live = Finding("xss-innerhtml", "security", "high", "t", "d", "f", file="web/src/a.js")
    assert security_score([demo, test]) == 100 and security_score([live]) < 100


def _verdict_turns(ids, verdict):
    """A scripted agent that reads the code, then gives every candidate the same verdict."""
    from tests.test_agent import first_payload, response, tool_use

    def turn1(req):
        ids.clear()
        ids.update({c["finding_id"]: c["rule"] for c in first_payload(req)["candidates"]})
        return response(
            [
                tool_use("read_file", {"path": ".github/workflows/ci.yml"}, 1),
                tool_use("read_file", {"path": "server.js"}, 2),
            ]
        )

    def turn2(req):
        return response(
            [
                tool_use(
                    "record_verdict",
                    {
                        "finding_id": fid,
                        "verdict": verdict,
                        "severity": "info" if verdict == "dismiss" else "medium",
                        "reason": f"{verdict} it.",
                        "evidence": [{"file": "server.js", "line": 3}],
                    },
                    10 + n,
                )
                for n, fid in enumerate(ids)
            ]
        )

    return [turn1, turn2]


def test_same_commit_scanned_twice_gets_the_same_grade():
    """CodeSync got A then D on one commit: the AI judged the same code differently on
    the second run. A second scan of the same commit keeps the first scan's verdicts."""
    from app.analysis.markdown import report_markdown
    from app.analysis.report import build_report
    from tests.test_agent import FILES, agent

    repo = Repo.from_dict(FILES)
    ids: dict = {}
    first = build_report(repo, agent=agent(_verdict_turns(ids, "dismiss")))
    assert first["agent"]["dismissed"] and first["agent"]["triage_version"]
    assert not first["agent"]["reused"]

    # The second run would confirm everything: left alone, the grade would drop.
    fresh = build_report(Repo.from_dict(FILES), agent=agent(_verdict_turns({}, "confirm")))
    assert fresh["scores"]["security"] < first["scores"]["security"]

    second_agent = agent(_verdict_turns({}, "confirm"))
    earlier = {"report": first, "when": "2026-12-14 09:00 UTC"}
    again = build_report(Repo.from_dict(FILES), agent=second_agent, earlier=earlier)
    a = again["agent"]
    assert a["reused"] == {"when": "2026-12-14 09:00 UTC", "kept": len(ids), "judged_now": 0}
    assert again["scores"] == first["scores"]
    assert [d["rule_id"] for d in a["dismissed"]] == [
        d["rule_id"] for d in first["agent"]["dismissed"]
    ]
    assert "Same verdict as the AI agent's check" in a["dismissed"][0]["reason"]
    triage_calls = [r for r in second_agent.client.requests if "record_verdict" in str(r["tools"])]
    assert not triage_calls  # nothing new to judge: the model is not asked again
    assert "identical code gets the same grade" in report_markdown(again, "x", {})

    # New instructions: the earlier verdicts are not reused.
    first["agent"]["triage_version"] = "older"
    redo = build_report(
        Repo.from_dict(FILES), agent=agent(_verdict_turns({}, "confirm")), earlier=earlier
    )
    assert not redo["agent"]["reused"]
    assert redo["scores"]["security"] == fresh["scores"]["security"]


def test_second_look_rejects_an_issue_it_cannot_see_in_the_code():
    from app.agent.triage import run_triage
    from app.analysis.model import Route
    from tests.test_agent import DONE, response, tool_use

    code = "".join(f"line {n}\n" for n in range(1, 30))
    repo = Repo.from_dict({"app/r.js": code, "app/s.js": code})

    def issue(title, path, i):
        args = {
            "title": title,
            "category": "security",
            "severity": "high",
            "detail": "d",
            "fix": "f",
            "evidence": [{"file": path, "line": 5}],
        }
        return tool_use("report_issue", args, i)

    first = [
        response(
            [
                tool_use("read_file", {"path": "app/r.js"}, 1),
                tool_use("read_file", {"path": "app/s.js"}, 2),
            ]
        ),
        response([issue("Open redirect", "app/r.js", 3), issue("Path traversal", "app/s.js", 4)]),
    ]

    def check(decision, path, i):
        args = {
            "decision": decision,
            "reason": f"{decision}ed after reading {path}.",
            "evidence": [{"file": path, "line": 4}],
        }
        return [
            response([tool_use("read_file", {"path": path}, i)]),
            response([tool_use("record_check", args, i + 1)]),
        ]

    second = check("reject", "app/r.js", 20) + check("confirm", "app/s.js", 30)

    class Client:
        """The reporting agent and the second reviewer, each with its own answers."""

        def __init__(self):
            self.beta = type("B", (), {"messages": type("M", (), {"create": self.create})()})()

        def create(self, **kw):
            queue = second if "second security reviewer" in str(kw["system"]) else first
            return queue.pop(0) if queue else DONE

    routes = [Route("GET", "/go", "app/r.js", 1, "express", False)]
    result = run_triage(Client(), repo, [], routes=routes, fallbacks=False)
    assert [i.title for i in result.new_issues] == ["Path traversal"]
    assert result.new_issues[0].agent["second_look"] == "confirmed after reading app/s.js."
    assert result.second_look_rejected == [
        {
            "title": "Open redirect",
            "file": "app/r.js",
            "line": 5,
            "why": "rejected after reading app/r.js.",
        }
    ]


def test_express_login_middleware_is_recognised_by_what_it_does():
    """CodeSync's routes use a middleware called `auth`, defined in another file: the
    rules flagged every room route as having no login check."""
    middleware = (
        "const jwt = require('jsonwebtoken');\n"
        "function auth(req, res, next) {\n"
        "  const token = req.headers.authorization?.split(' ')[1];\n"
        "  if (!token) return res.status(401).json({ message: 'No token' });\n"
        "  req.user = jwt.verify(token, process.env.JWT_SECRET_KEY);\n"
        "  next();\n"
        "}\n"
        "module.exports = auth;\n"
    )
    logger = "function logRequest(req, res, next) {\n  console.log(req.url);\n  next();\n}\n"
    # A harmless middleware defined just above a real login check in the same file.
    both = (
        "function trace(req, res, next) {\n  req.started = Date.now();\n  next();\n}\n"
        "const verify = (req, res, next) => {\n"
        "  if (!req.headers.authorization) return res.status(401).end();\n  next();\n};\n"
        "module.exports = { trace, verify };\n"
    )
    rooms = (
        "const router = require('express').Router();\n"
        "const auth = require('../middleware/auth');\n"
        "router.post('/create', auth, createRoom);\n"
        "router.get('/:roomId', auth, async (req, res) => res.json({}));\n"
        "router.get('/public/list', logRequest, listRooms);\n"
        "router.get('/traced', trace, listRooms);\n"
        "router.get('/verified', verify, listRooms);\n"
        "module.exports = router;\n"
    )
    repo = Repo.from_dict(
        {
            "server/middleware/auth.js": middleware,
            "server/middleware/log.js": logger,
            "server/middleware/both.js": both,
            "server/routes/room.route.js": rooms,
        }
    )
    auth = {r.path: r.has_auth for r in extract_routes(repo)}
    assert auth["/create"] and auth["/:roomId"]
    assert not auth["/public/list"]  # a middleware that only logs is not a login check
    assert auth["/verified"] and not auth["/traced"]  # trace's body stops at its own brace


def test_reliability_set_false_alarms_stay_fixed():
    """False alarms the 15-repository reliability check found on well-built projects."""
    from app.analysis.patterns import scan_patterns
    from app.analysis.quality import analyse_quality
    from app.analysis.secrets import scan_secrets

    decorators = (
        "import functools\n"
        "def admins_only(f):\n"
        "    @functools.wraps(f)\n"
        "    def wrapper(*a, **k):\n"
        "        if is_admin():\n"
        "            return f(*a, **k)\n"
        "        abort(403)\n"
        "    return wrapper\n"
    )
    views = (
        "from app.decorators import admins_only\n"
        "@bp.route('/tokens', methods=['DELETE'])\n"
        "@token_auth.login_required\n"
        "def revoke():\n    return ''\n\n"
        "@bp.route('/admin/plugins', methods=['GET', 'POST'])\n"
        "@admins_only\n"
        "def plugins():\n    return ''\n\n"
        "@bp.route('/notes', methods=['POST'])\n"
        "@limiter.limit('5/minute')\n"
        "def notes():\n    return ''\n\n"
        "@bp.route('/reset_password_request', methods=['POST'])\n"
        "def reset():\n    return ''\n"
    )
    express = (
        "const auth = {\n"
        "  required: expressjwt({ secret: process.env.JWT_SECRET, algorithms: ['HS256'] }),\n"
        "  optional: expressjwt({ secret: process.env.JWT_SECRET, credentialsRequired: false }),\n"
        "};\n"
        "router.put(\n  '/articles/:slug',\n  auth.required,\n  async (req, res) => {\n"
        "    res.json({});\n  },\n);\n"
        "router.post(\n  '/articles/:slug/favorite',\n  auth.optional,\n  async (req, res) => {\n"
        "    res.json({});\n  },\n);\n"
    )
    repo = Repo.from_dict(
        {"app/decorators.py": decorators, "app/views.py": views, "src/articles.ts": express}
    )
    auth = {(r.method, r.path): r.has_auth for r in extract_routes(repo)}
    assert auth[("DELETE", "/tokens")] and auth[("POST", "/admin/plugins")]
    assert not auth[("POST", "/notes")]  # a rate limit is not a login check
    assert auth[("PUT", "/articles/:slug")]
    assert not auth[("POST", "/articles/:slug/favorite")]  # optional login lets anyone in

    files = {
        # Python 3.14 (PEP 758): `except A, B:` without brackets parses
        "app/deps.py": "try:\n    x = 1\nexcept ValueError, TypeError:\n    pass\n",
        "app/cli.py": (
            "import os, hashlib\n"
            "os.system('pybabel extract -o messages.pot .')\n"
            "os.system('pybabel init -l ' + lang)\n"
            "key = hashlib.sha1(code.encode()).hexdigest()\n"
            "pw = hashlib.md5(password.encode()).hexdigest()\n"
            "SECRET_KEY = 'AAAAAAAAAAAAAAAAAAAA'\n"
        ),
        "web/Signup.tsx": "if (data.password === data.confirm_password) ok();\n"
        "if (user.password === req.body.password) login();\n",
        "web/static/bundle.js": "var a=1;" * 400 + "eval(x);\n",
        ".env": "SECRET_KEY=changethis\nPOSTGRES_PASSWORD=changethis\nSMTP_PORT=1025\n",
        "frontend/.env": "VITE_API_URL=http://localhost:8000\n",
        "api/.env": "STRIPE_SECRET_KEY=sk_live_abc123def456\nNEXTAUTH_URL=https://x.dev\n",
    }
    repo = Repo.from_dict(files)
    found = {(f.rule_id, f.file, f.line): f for f in scan_patterns(repo)}
    rules = {(r, p, ln) for r, p, ln in found}
    assert ("command-injection", "app/cli.py", 2) not in rules
    assert ("command-injection", "app/cli.py", 3) in rules
    assert ("weak-hash", "app/cli.py", 4) in rules and found[
        ("weak-hash", "app/cli.py", 4)
    ].severity == "low"
    assert ("weak-password-hash", "app/cli.py", 5) in rules
    assert not [k for k in rules if k[0] == "hardcoded-jwt-secret"]
    assert ("plaintext-password-compare", "web/Signup.tsx", 1) not in rules
    assert ("plaintext-password-compare", "web/Signup.tsx", 2) in rules
    assert not [k for k in rules if k[1] == "web/static/bundle.js"]
    assert not [f for f in analyse_quality(repo)[0] if f.rule_id == "py-syntax-error"]
    env = {f.file: f for f in scan_secrets(repo) if f.rule_id.startswith("env-file")}
    assert env[".env"].rule_id == "env-file-settings" and env[".env"].severity == "low"
    assert env["frontend/.env"].rule_id == "env-file-settings"
    assert (
        env["api/.env"].rule_id == "env-file-committed"
        and "STRIPE_SECRET_KEY" in env["api/.env"].detail
    )
    assert "NEXTAUTH_URL" not in env["api/.env"].detail


def test_gate_ignores_issues_in_examples_and_tests():
    from app.analysis.report import build_report, gate_verdict

    shop = (
        "const express = require('express');\nconst app = express();\n"
        "app.post('/login', (req, res) => {\n"
        "  if (user.password === req.body.password) res.json({});\n});\n"
    )
    report = build_report(Repo.from_dict({"examples/shop/server.js": shop, "README.md": "x"}))
    assert report["scores"]["counts"]["critical"] >= 1
    assert report["scores"]["shipped_counts"]["critical"] == 0
    assert gate_verdict(report, {"baseline": True}, {})["verdict"] == "pass"
