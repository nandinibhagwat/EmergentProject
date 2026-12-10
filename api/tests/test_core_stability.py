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
