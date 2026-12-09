"""Route extraction and authentication checks for common web frameworks.

Supported: Express / Node routers, FastAPI, Flask, Next.js (pages/api, app router
route handlers and pages) and React Router pages. The checks are static and
heuristic: each finding carries a confidence and the evidence it relied on.
"""

import re

from app.analysis.model import Finding, Route
from app.analysis.repo import Repo, line_of

AUTH_WORDS = re.compile(
    r"(?i)\b(require_?auth\w*|is_?authenticated|ensure_?auth\w*|authenticate\w*|authorize\w*|"
    r"protect(ed)?(Route)?|verify_?token|verify_?jwt|jwt_required|login_required|requires?_?login|"
    r"auth_?required|auth_?middleware|check_?auth\w*|with_?auth|passport\.authenticate|"
    r"get_?current_?(active_?)?user|current_?user|getServerSession|getToken|"
    r"auth\(\)|currentUser\(\)|clerkMiddleware|withAuth|supabase\.auth\.getUser|getUser\(|"
    r"jwt\.verify|verifyIdToken|requireUser|requireSession|session\.user|req\.user|request\.user|"
    r"HTTPBearer|OAuth2PasswordBearer|Security\()"
)
PUBLIC_PATH = re.compile(
    r"(?i)(^|/)(login|log-in|signin|sign-in|signup|sign-up|register|logout|auth|oauth|callback|"
    r"health|healthz|ready|status|ping|robots\.txt|sitemap|public|webhooks?|forgot|reset|verify|"
    r"csrf|contact|newsletter|subscribe|docs|openapi|favicon)(\b|/|$)"
)
SENSITIVE_PATH = re.compile(
    r"(?i)(admin|users?|accounts?|orders?|payments?|invoices?|billing|customers?|export|internal|"
    r"debug|settings|profile|reports?|employees?|patients?|transactions?|messages?|bookings?|uploads?)"
)
ID_PARAM = re.compile(r"(:\w*id\b|\{\w*id\}|\[\w*id\]|<\w*:?\w*id>|:\w+|\{\w+\}|\[\w+\])", re.I)
OWNERSHIP = re.compile(
    r"(?i)(user_?id|owner_?id|req\.user|request\.user|current_?user|session\.user|auth\.uid|"
    r"created_?by|tenant_?id|team_?id|org(anization)?_?id|where\(.{0,60}user)"
)

EXPRESS_ROUTE = re.compile(
    r"""\b(?P<obj>app|router|server|api|\w+Router)\s*\.\s*(?P<m>get|post|put|patch|delete|all)\s*\(\s*(?P<q>['"`])(?P<path>[^'"`]+)(?P=q)(?P<args>[^\n]*)""",
    re.I,
)
EXPRESS_USE_AUTH = re.compile(r"\b(app|router|\w+Router)\s*\.\s*use\s*\(([^)]*)\)")
PY_DECORATOR = re.compile(
    r"""@(?P<obj>\w+)\.(?P<m>get|post|put|patch|delete|api_route|route)\(\s*(?P<q>['"])(?P<path>[^'"]+)(?P=q)(?P<rest>[^\n]*)"""
)
NEXT_METHOD = re.compile(
    r"export\s+(async\s+)?function\s+(GET|POST|PUT|PATCH|DELETE)\b|export\s+const\s+(GET|POST|PUT|PATCH|DELETE)\s*="
)
REACT_ROUTE = re.compile(
    r"""<Route\b(?P<attrs>[^>]*\bpath\s*=\s*['"{]+(?P<path>[^'"}]+)['"}]+[^>]*)"""
)
REACT_ELEMENT = re.compile(r"""(?:element\s*=\s*\{\s*<\s*|component\s*=\s*\{\s*)(?P<c>[A-Z]\w*)""")


def _region(text: str, start: int, stop_pattern: re.Pattern, max_lines: int = 60) -> str:
    rest = text[start:]
    m = stop_pattern.search(rest, 1)
    end = m.start() if m else len(rest)
    lines = rest[:end].splitlines()
    return "\n".join(lines[:max_lines])


def _next_path(path: str) -> tuple[str, str] | None:
    """Map a Next.js file path to (url path, kind)."""
    p = re.sub(r"^(src/)", "", path)
    m = re.match(r"pages/api/(.+?)(/index)?\.(js|ts|jsx|tsx)$", p)
    if m:
        return "/api/" + m.group(1), "api"
    m = re.match(r"app/(.*?)/?route\.(js|ts)$", p)
    if m:
        return "/" + re.sub(r"\(.*?\)/?", "", m.group(1)).strip("/"), "api"
    m = re.match(r"app/(.*?)/?page\.(js|ts|jsx|tsx)$", p)
    if m:
        return "/" + re.sub(r"\(.*?\)/?", "", m.group(1)).strip("/"), "page"
    m = re.match(r"pages/(?!_)(.+?)\.(js|ts|jsx|tsx)$", p)
    if m and not p.startswith("pages/api/"):
        route = "/" + re.sub(r"(^|/)index$", "", m.group(1))
        return (route if route != "/" else "/"), "page"
    return None


def extract_routes(repo: Repo) -> list[Route]:
    routes: list[Route] = []
    is_next = any('"next"' in repo.files[p] for p in repo.find("package.json"))
    next_mw = next(
        (
            repo.files[p]
            for p in ("middleware.ts", "middleware.js", "src/middleware.ts", "src/middleware.js")
            if p in repo.files
        ),
        "",
    )
    next_mw_auth = bool(AUTH_WORDS.search(next_mw))

    for path, text in repo.iter(".js", ".ts", ".mjs", ".cjs", ".jsx", ".tsx"):
        # Express-style routers.
        global_auth = None
        for u in EXPRESS_USE_AUTH.finditer(text):
            if AUTH_WORDS.search(u.group(2)):
                global_auth = (u.start(), u.group(0)[:80])
        for m in EXPRESS_ROUTE.finditer(text):
            args = m.group("args")
            region = _region(text, m.start(), EXPRESS_ROUTE)
            auth = (
                AUTH_WORDS.search(args)
                or (global_auth if global_auth and global_auth[0] < m.start() else None)
                or AUTH_WORDS.search(region[:400])
            )
            evidence = auth.group(0) if hasattr(auth, "group") else auth[1] if auth else None
            routes.append(
                Route(
                    m.group("m").upper().replace("ALL", "ANY"),
                    m.group("path"),
                    path,
                    line_of(text, m.start()),
                    "express",
                    bool(auth),
                    evidence,
                )
            )
        # Next.js route handlers and pages.
        mapped = _next_path(path) if is_next else None
        if mapped:
            url, kind = mapped
            auth = AUTH_WORDS.search(text)
            evidence = auth.group(0) if auth else ("middleware" if next_mw_auth else None)
            if kind == "api":
                methods = [g for m in NEXT_METHOD.finditer(text) for g in m.groups()[1:] if g] or [
                    "ANY"
                ]
                for meth in methods:
                    routes.append(
                        Route(meth, url, path, 1, "nextjs", bool(evidence), evidence, "api")
                    )
            else:
                routes.append(
                    Route("GET", url, path, 1, "nextjs", bool(evidence), evidence, "page")
                )
        # React Router pages (client-side).
        for m in REACT_ROUTE.finditer(text):
            # Point the page at its component's file, not the router file that lists every page.
            target = path
            el = REACT_ELEMENT.search(m.group("attrs") + text[m.end() : m.end() + 120])
            if el:
                imp = re.search(
                    r"import\s+" + re.escape(el.group("c")) + r"\b[^'\"]*['\"]([^'\"]+)['\"]", text
                )
                if imp:
                    from app.analysis.features import resolve_js

                    target = resolve_js(repo, path, imp.group(1)) or path
            routes.append(
                Route(
                    "GET",
                    m.group("path"),
                    target,
                    line_of(text, m.start()),
                    "react-router",
                    False,
                    None,
                    "page",
                )
            )

    for path, text in repo.iter(".py"):
        router_auth = re.search(r"APIRouter\([^)]*dependencies\s*=\s*\[[^\]]*\]", text)
        for m in PY_DECORATOR.finditer(text):
            region = _region(
                text, m.start(), re.compile(r"\n@|\nclass |\n(async )?def \w+\(.*\n\n"), 40
            )
            # The decorator stack plus the function signature.
            sig = region[: region.find(":\n") + 1] if ":\n" in region else region
            auth = (
                AUTH_WORDS.search(m.group("rest"))
                or AUTH_WORDS.search(sig)
                or (
                    router_auth if router_auth and AUTH_WORDS.search(router_auth.group(0)) else None
                )
            )
            # Flask: @login_required usually sits right above or below the route decorator.
            around = text[max(0, m.start() - 120) : m.end() + 200]
            auth = auth or re.search(
                r"@(login_required|jwt_required|auth_required|requires_auth)\w*", around
            )
            meth = m.group("m").upper()
            if meth in ("ROUTE", "API_ROUTE"):
                methods = re.search(r"methods\s*=\s*\[([^\]]+)\]", m.group("rest"))
                meth = (
                    methods.group(1).replace("'", "").replace('"', "").split(",")[0].strip().upper()
                    if methods
                    else "GET"
                )
            framework = "flask" if m.group("m") == "route" else "fastapi"
            routes.append(
                Route(
                    meth,
                    m.group("path"),
                    path,
                    line_of(text, m.start()),
                    framework,
                    bool(auth),
                    auth.group(0) if auth else None,
                )
            )
    return routes


def check_routes(repo: Repo, routes: list[Route]) -> list[Finding]:
    findings: list[Finding] = []
    for r in routes:
        if r.kind != "api":
            continue
        loc = {"file": r.file, "line": r.line}
        label = f"{r.method} {r.path}"
        if re.search(r"(?i)webhook", r.path):
            text = repo.files.get(r.file, "")
            if not re.search(r"(?i)(signature|constructEvent|hmac|verify)", text):
                findings.append(
                    Finding(
                        "webhook-unsigned",
                        "security",
                        "high",
                        f"Webhook {r.path} does not verify the sender's signature",
                        "Anyone can send fake events (for example a fake 'payment succeeded').",
                        "Verify the provider's signature header (e.g. stripe.webhooks.constructEvent) before acting.",
                        cwe="CWE-345",
                        confidence=0.6,
                        **loc,
                    )
                )
        if PUBLIC_PATH.search(r.path):
            continue
        if not r.has_auth and r.method in ("POST", "PUT", "PATCH", "DELETE", "ANY"):
            findings.append(
                Finding(
                    "route-no-auth-write",
                    "security",
                    "high",
                    f"{label} changes data without a login check",
                    "Anyone on the internet can call this endpoint and create, change or delete data.",
                    "Require a signed-in user (auth middleware or dependency) and check they may change this record.",
                    cwe="CWE-306",
                    confidence=0.75,
                    evidence=f"{r.framework} route, no auth found",
                    **loc,
                )
            )
        elif not r.has_auth and SENSITIVE_PATH.search(r.path):
            findings.append(
                Finding(
                    "route-no-auth-read",
                    "security",
                    "high",
                    f"{label} returns sensitive data without a login check",
                    "The path suggests private data, and no authentication was found for it.",
                    "Require a signed-in user, and return only that user's records.",
                    cwe="CWE-306",
                    confidence=0.65,
                    evidence=f"{r.framework} route, no auth found",
                    **loc,
                )
            )
        elif r.has_auth and ID_PARAM.search(r.path):
            text = repo.files.get(r.file, "")
            start = sum(len(ln) + 1 for ln in text.splitlines()[: r.line - 1])
            body = text[start : start + 1500]
            if not OWNERSHIP.search(body):
                findings.append(
                    Finding(
                        "route-idor",
                        "security",
                        "medium",
                        f"{label} may let a user read another user's record",
                        "The route takes a record id and checks login, but no ownership check was found nearby "
                        "(insecure direct object reference).",
                        "Load the record with both its id and the signed-in user's id (or team id), "
                        "and return 404 when it belongs to someone else.",
                        cwe="CWE-639",
                        confidence=0.45,
                        **loc,
                    )
                )
    return findings
