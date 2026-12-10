"""Deployment-readiness checklist (static: nothing is built or run)."""

import json
import re

from app.analysis.explain import family
from app.analysis.model import CheckResult, Finding, Route
from app.analysis.repo import Repo

ENV_READ = re.compile(r"process\.env\.|os\.environ|os\.getenv|import\.meta\.env\.|Deno\.env")
DB_USE = re.compile(
    r"(?i)(prisma|sqlalchemy|sequelize|typeorm|knex|drizzle|supabase|pg\.Pool|psycopg|mysql|mongoose|django\.db)"
)
MIGRATIONS = re.compile(
    r"(?i)(^|/)(migrations?|alembic|prisma/migrations|supabase/migrations|drizzle)/"
)
DEPLOY_FILES = (
    "Dockerfile",
    "Procfile",
    "vercel.json",
    "netlify.toml",
    "render.yaml",
    "fly.toml",
    "railway.json",
    "app.yaml",
    "docker-compose.yml",
    "nixpacks.toml",
)
ERROR_HANDLER = re.compile(
    # Express error middleware takes four arguments, the error first: (err, req, res, next),
    # also written (error, _req, res, _next).
    r"\(\s*(?:err\w*|e)\s*,\s*_?\w+\s*,\s*_?\w+\s*,\s*_?\w+\s*\)\s*(?:=>|\{)"
    r"|exception_handler|errorhandler|@app\.errorhandler"
)
RATE_LIMIT = re.compile(
    r"(?i)(express-rate-limit|rateLimit\(|slowapi|Limiter\(|ratelimit|@upstash/ratelimit|throttle)"
)
SEC_HEADERS = re.compile(
    r"(?i)(helmet|Content-Security-Policy|secure_headers|SecurityMiddleware|X-Frame-Options)"
)


def _package_jsons(repo: Repo) -> list[tuple[str, dict]]:
    out = []
    for p in repo.find("package.json"):
        try:
            out.append((p, json.loads(repo.files[p])))
        except json.JSONDecodeError:
            out.append((p, {"__invalid__": True}))
    return out


def run_checks(repo: Repo, findings: list[Finding], routes: list[Route]) -> list[CheckResult]:
    pkgs = _package_jsons(repo)
    code = "\n".join(t for _, t in repo.iter(".js", ".ts", ".jsx", ".tsx", ".mjs", ".py"))
    ids = {f.rule_id for f in findings}
    checks: list[CheckResult] = []

    def add(key, label, passed, weight, detail, gate=False):
        checks.append(CheckResult(key, label, bool(passed), weight, detail, gate))

    scripts = {k for _, d in pkgs for k in (d.get("scripts") or {})}
    py_entry = repo.has("main.py", "app.py", "manage.py", "wsgi.py", "asgi.py", "server.py")
    add(
        "build_config",
        "Build and start configuration",
        ({"build", "start"} & scripts) or py_entry or repo.has("Dockerfile"),
        15,
        "Found a start/build script or entry point."
        if (scripts or py_entry)
        else "No build or start script, entry point or Dockerfile found.",
        gate=True,
    )

    invalid_json = [p for p, d in pkgs if d.get("__invalid__")]
    add(
        "parses",
        "Code and config files parse",
        not invalid_json and "py-syntax-error" not in ids,
        10,
        "All checked files parse."
        if not invalid_json and "py-syntax-error" not in ids
        else "Some files have syntax errors: " + ", ".join(invalid_json or ["Python files"]),
        gate=True,
    )

    reads_env = bool(ENV_READ.search(code))
    env_example = any(
        p.rsplit("/", 1)[-1].startswith(".env") and p.endswith((".example", ".sample", ".template"))
        for p in repo.files
    )
    add(
        "env_documented",
        "Environment variables documented",
        env_example or not reads_env,
        10,
        "A .env.example lists the settings."
        if env_example
        else (
            "The app reads environment variables but has no .env.example."
            if reads_env
            else "No environment variables used."
        ),
    )

    add(
        "no_env_committed",
        "No .env file committed",
        "env-file-committed" not in ids,
        10,
        "No real .env file in the repo."
        if "env-file-committed" not in ids
        else "A .env file with values is committed.",
    )

    secret_hits = [
        f
        for f in findings
        if family(f.rule_id, f.category)[0] == "Secrets"
        and f.rule_id != "env-file-committed"  # checked on its own above
        and f.severity in ("critical", "high")
    ]
    add(
        "no_secrets",
        "No hard-coded secrets",
        not secret_hits,
        10,
        "No secrets found in code."
        if not secret_hits
        else f"{len(secret_hits)} serious secret{'s' if len(secret_hits) != 1 else ''} found in code "
        "(see Secrets in All findings).",
    )

    locked = "deps-no-lockfile" not in ids and "deps-unpinned" not in ids
    add(
        "lockfile",
        "Dependencies locked",
        locked,
        8,
        "Lockfile present and versions pinned."
        if locked
        else "No lockfile, so builds are not reproducible."
        if "deps-no-lockfile" in ids
        else "Some dependencies are not pinned to exact versions (see Dependencies).",
    )

    health = any(re.search(r"(?i)health|ready|ping|status", r.path) for r in routes)
    add(
        "health_route",
        "Health check endpoint",
        health,
        5,
        "A health endpoint exists."
        if health
        else "No /health endpoint for the host to check the app is up.",
    )

    uses_db = bool(DB_USE.search(code))
    has_migrations = any(MIGRATIONS.search(p) for p in repo.files) or "mongoose" in code
    add(
        "migrations",
        "Database migrations in the repo",
        has_migrations or not uses_db,
        8,
        "Schema changes are versioned."
        if has_migrations
        else (
            "The app uses a database but has no migrations folder."
            if uses_db
            else "No database used."
        ),
    )

    add(
        "no_debug",
        "Debug mode off",
        "debug-enabled" not in ids,
        6,
        "No debug flags found."
        if "debug-enabled" not in ids
        else "Debug mode is switched on in code.",
    )

    deploy_cfg = repo.has(*DEPLOY_FILES) or any(
        "next" in (d.get("dependencies") or {}) for _, d in pkgs
    )
    add(
        "deploy_config",
        "Hosting configuration",
        deploy_cfg,
        6,
        "Hosting config found."
        if deploy_cfg
        else "No Dockerfile, Procfile or platform config found.",
    )

    add(
        "error_handling",
        "Central error handling",
        bool(ERROR_HANDLER.search(code))
        or repo.has("error.tsx", "error.js", "_error.js", "_error.tsx"),
        5,
        "Errors are handled in one place."
        if ERROR_HANDLER.search(code)
        else "No central error handler found; crashes may leak stack traces.",
    )

    runtime_pinned = (
        any((d.get("engines") or {}).get("node") for _, d in pkgs)
        or repo.has(".nvmrc", ".node-version", "runtime.txt", ".python-version")
        or any(
            re.search(r"(?m)^FROM\s+\S+:\S+", repo.files[p])
            for p in repo.files
            if p.rsplit("/", 1)[-1].startswith("Dockerfile")
        )
    )
    add(
        "runtime_pinned",
        "Runtime version pinned",
        runtime_pinned,
        4,
        "Node/Python version is pinned."
        if runtime_pinned
        else "No Node/Python version pinned for the host.",
    )

    add(
        "cors_restricted",
        "CORS restricted",
        not ({"cors-wildcard", "cors-wildcard-credentials"} & ids),
        5,
        "CORS is not open to every site."
        if not ({"cors-wildcard", "cors-wildcard-credentials"} & ids)
        else "CORS allows any website.",
    )

    has_auth_routes = any(re.search(r"(?i)login|signin|auth", r.path) for r in routes)
    add(
        "rate_limit",
        "Rate limiting on login",
        bool(RATE_LIMIT.search(code)) or not has_auth_routes,
        4,
        "Rate limiting found."
        if RATE_LIMIT.search(code)
        else (
            "Login routes have no rate limit, so passwords can be guessed quickly."
            if has_auth_routes
            else "No login routes."
        ),
    )

    add(
        "security_headers",
        "Security headers",
        bool(SEC_HEADERS.search(code))
        or any("headers()" in repo.files.get(p, "") for p in repo.find("next.config.js")),
        4,
        "Security headers configured."
        if SEC_HEADERS.search(code)
        else "No security headers (helmet, CSP) found.",
    )
    return checks


def checks_to_findings(checks: list[CheckResult]) -> list[Finding]:
    out = []
    for c in checks:
        if c.passed or c.key in (
            "no_secrets",
            "no_env_committed",
            "no_debug",
            "cors_restricted",
            "lockfile",
        ):
            continue  # those already have their own detailed findings
        out.append(
            Finding(
                f"deploy-{c.key}",
                "deploy",
                "high" if c.gate else ("medium" if c.weight >= 8 else "low"),
                FAIL_TITLES.get(c.key, c.label + " missing"),
                c.detail,
                FIXES.get(c.key, "See the deployment checklist."),
            )
        )
    return out


FAIL_TITLES = {
    "build_config": "No build or start configuration",
    "parses": "Some code or config files do not parse",
    "env_documented": "Environment variables are not documented",
    "health_route": "No health check endpoint",
    "migrations": "Database migrations are not in the repo",
    "deploy_config": "No hosting configuration (Dockerfile, render.yaml, vercel.json...)",
    "error_handling": "No central error handler",
    "runtime_pinned": "Runtime version is not pinned",
    "rate_limit": "Login is not rate limited",
    "security_headers": "No security headers middleware",
}

FIXES = {
    "build_config": "Add build and start scripts to package.json, or an entry point / Dockerfile.",
    "parses": "Fix the syntax errors before deploying.",
    "env_documented": "Add a .env.example listing every variable with empty values.",
    "health_route": "Add GET /health returning 200 so the host can restart the app if it hangs.",
    "migrations": "Use your ORM's migrations (prisma migrate, alembic, supabase/migrations) and commit them.",
    "deploy_config": "Add a Dockerfile or your platform's config file.",
    "error_handling": "Add one error handler that logs the error and returns a generic message.",
    "runtime_pinned": 'Pin the runtime, e.g. "engines": {"node": "22.x"} or a .python-version file.',
    "rate_limit": "Limit login attempts per IP, e.g. with express-rate-limit or slowapi.",
    "security_headers": "Add helmet (Express) or set CSP, X-Frame-Options and HSTS headers.",
}
