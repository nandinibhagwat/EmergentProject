"""Route extraction and authentication checks for common web frameworks.

Supported: Express / Node routers, FastAPI, Flask, Next.js (pages/api, app router
route handlers and pages) and React Router pages. The checks are static and
heuristic: each finding carries a confidence and the evidence it relied on.
"""

import re

from app.analysis.model import Finding, Route
from app.analysis.quality import parse_python
from app.analysis.repo import Repo, line_of

AUTH_WORDS = re.compile(
    r"(?i)\b(require_?auth\w*|is_?authenticated|ensure_?auth\w*|authenticate\w*|authorize\w*|"
    r"protect(ed)?(Route)?|verify_?token|verify_?jwt|jwt_required|login_required|requires?_?login|"
    r"auth_?required|auth_?middleware|check_?auth\w*|with_?auth|passport\.authenticate|"
    r"get_?current_?(active_?)?user|current_?user|getServerSession|getToken|"
    r"auth\(\)|currentUser\(\)|clerkMiddleware|withAuth|supabase\.auth\.getUser|getUser\(|"
    r"jwt\.verify|verifyIdToken|requireUser|requireSession|session\.user|req\.user|request\.user|"
    r"HTTPBearer|OAuth2PasswordBearer|Security\(|expressjwt|expressJwt|express-jwt)"
)
PUBLIC_PATH = re.compile(
    r"(?i)(^|/)(login|log-in|signin|sign-in|signup|sign-up|register|logout|auth|oauth|callback|"
    r"health|healthz|ready|status|ping|robots\.txt|sitemap|public|webhooks?|forgot|reset|verify|"
    r"csrf|contact|newsletter|subscribe|docs|openapi|favicon|password-recovery|recover|"
    r"confirm|activate|unsubscribe)(?=$|[/_\-.{<:?])"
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
EXPRESS_USE_AUTH = re.compile(
    r"""\b(app|router|\w+Router)\s*\.\s*use\s*\(\s*(?:(['"`])(?P<prefix>[^'"`]*)\2\s*,)?([^\n]*)"""
)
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


ROUTER_CALLS = {"APIRouter": "prefix", "Blueprint": "url_prefix"}
MOUNT_CALLS = {"include_router": "prefix", "register_blueprint": "url_prefix"}


def _module_file(repo: Repo, here: str, module: str | None, level: int) -> str | None:
    """The repository file a Python import points at, or None."""
    parts = (module or "").split(".") if module else []
    if level:
        base = here.split("/")[:-1]
        base = base[: len(base) - (level - 1)] if level > 1 else base
        stems = ["/".join(base + parts)]
    else:
        stems = ["/".join(parts)]
    for stem in stems:
        for cand in (stem + ".py", stem + "/__init__.py"):
            cand = cand.lstrip("/")
            if cand in repo.files:
                return cand
            # The Python package may sit in a sub-folder of the repository (backend/app/...).
            hits = [p for p in repo.files if p.endswith("/" + cand)]
            if len(hits) == 1:
                return hits[0]
    return None


def _kwarg(call, name: str) -> str | None:
    import ast

    for k in call.keywords:
        if k.arg == name and isinstance(k.value, ast.Constant) and isinstance(k.value.value, str):
            return k.value.value
    return None


def python_route_prefixes(repo: Repo) -> dict[tuple[str, str], str]:
    """Full URL prefix of each FastAPI router and Flask blueprint, by (file, variable).

    `router = APIRouter(prefix="/websites")` mounted with
    `api.include_router(websites.router, prefix="/api/v1")` serves `@router.post("/")`
    at /api/v1/websites/, not at /.
    """
    import ast

    own: dict[tuple[str, str], str] = {}
    mounts: dict[tuple[str, str], tuple[tuple[str, str], str]] = {}
    for path, text in repo.iter(".py"):
        if "APIRouter" not in text and "Blueprint" not in text and "include_router" not in text:
            if "register_blueprint" not in text:
                continue
        try:
            tree = parse_python(text)
        except SyntaxError:
            continue
        names: dict[str, tuple[str, str]] = {}  # local name -> (file, variable) or (file, "")
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom):
                mod_file = _module_file(repo, path, node.module, node.level)
                for a in node.names:
                    local = a.asname or a.name
                    sub = _module_file(
                        repo, path, ((node.module or "") + "." + a.name).lstrip("."), node.level
                    )
                    if sub:
                        names[local] = (sub, "")
                    elif mod_file:
                        names[local] = (mod_file, a.name)
            elif isinstance(node, ast.Import):
                for a in node.names:
                    f = _module_file(repo, path, a.name, 0)
                    if f and a.asname:
                        names[a.asname] = (f, "")
            elif isinstance(node, ast.Assign) and isinstance(node.value, ast.Call):
                func = node.value.func
                fname = func.attr if isinstance(func, ast.Attribute) else getattr(func, "id", "")
                if fname in ROUTER_CALLS:
                    for t in node.targets:
                        if isinstance(t, ast.Name):
                            own[(path, t.id)] = _kwarg(node.value, ROUTER_CALLS[fname]) or ""
        for node in ast.walk(tree):
            if not (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and node.func.attr in MOUNT_CALLS
                and isinstance(node.func.value, ast.Name)
                and node.args
            ):
                continue
            arg, parent = node.args[0], (path, node.func.value.id)
            if isinstance(arg, ast.Name):
                child = names.get(arg.id, (path, arg.id))
            elif isinstance(arg, ast.Attribute) and isinstance(arg.value, ast.Name):
                mod = names.get(arg.value.id)
                child = (mod[0], arg.attr) if mod and not mod[1] else None
            else:
                child = None
            if child and child[1]:
                mounts.setdefault(child, (parent, _kwarg(node, MOUNT_CALLS[node.func.attr]) or ""))

    def full(key: tuple[str, str], seen: frozenset = frozenset()) -> str:
        prefix = own.get(key, "")
        if key in mounts and key not in seen:
            parent, at = mounts[key]
            prefix = full(parent, seen | {key}) + at.rstrip("/") + prefix
        return prefix.rstrip("/") if prefix != "/" else ""

    return {k: full(k) for k in set(own) | set(mounts) if full(k)}


def _join(prefix: str, path: str) -> str:
    if not prefix:
        return path
    return prefix + (path if path.startswith("/") else "/" + path) if path else prefix


PY_DEF = re.compile(r"^(?:async\s+)?def\s+(\w+)\s*\(", re.MULTILINE)
DEPENDS = re.compile(r"\b(?:Depends|Security)\(\s*([A-Za-z_]\w*)")
# What a login dependency does when nobody is signed in.
REJECTS_ANON = re.compile(
    r"HTTP_401|HTTP_403|status_code\s*=\s*40[13]|\b40[13]\b|UNAUTHENTICATED|Unauthorized"
    r"|NotAuthenticated|PermissionDenied"
)


REJECTION_CONST = re.compile(r"^(\w+)\s*=\s*HTTPException\(([^)]{0,300})", re.MULTILINE)
RAISES = re.compile(r"\braise\s+(\w+)\b")


def _python_defs(repo: Repo) -> dict[str, list[str]]:
    """Every top-level Python function, by name: its signature and body. Module-level
    `NAME = HTTPException(401...)` constants are kept under '#rejects', so a dependency
    that raises one counts as turning callers away."""
    defs: dict[str, list[str]] = {"#rejects": []}
    for _path, text in repo.iter(".py"):
        for c in REJECTION_CONST.finditer(text):
            if REJECTS_ANON.search(c.group(2)):
                defs["#rejects"].append(c.group(1))
        starts = list(PY_DEF.finditer(text))
        for i, m in enumerate(starts):
            end = starts[i + 1].start() if i + 1 < len(starts) else len(text)
            nxt = re.search(r"\n(class |@|[A-Za-z_]\w*\s*=)", text[m.end() : end])
            body = text[m.start() : m.end() + nxt.start() if nxt else end]
            defs.setdefault(m.group(1), []).append(body[:4000])
    return defs


def _auth_dependency(sig: str, defs: dict[str, list[str]], depth: int = 3) -> re.Match | None:
    """A FastAPI dependency in `sig` that checks the login: its own code names one or
    turns away callers who are not signed in, or it depends on one that does."""
    if depth == 0:
        return None
    for dep in DEPENDS.finditer(sig):
        for body in defs.get(dep.group(1), []):
            if AUTH_WORDS.search(body) or REJECTS_ANON.search(body):
                return dep
            if any(r.group(1) in defs["#rejects"] for r in RAISES.finditer(body)):
                return dep
            if _auth_dependency(body.split(":\n", 1)[0] + body, defs, depth - 1):
                return dep
    return None


DECORATOR_NAME = re.compile(r"^\s*@((?:\w+\.)*\w+)", re.MULTILINE)


def _decorator_stack(text: str, pos: int) -> str:
    """The decorator lines around the one at `pos`, up to the function they decorate."""
    start = text.rfind("\n", 0, pos) + 1
    while start > 0:
        prev = text.rfind("\n", 0, start - 1) + 1
        if not text[prev:start].lstrip().startswith("@"):
            break
        start = prev
    end = re.search(r"^\s*(async\s+)?def\s", text[pos:], re.MULTILINE)
    return text[start : pos + (end.start() if end else 400)]


def _decorator_auth(stack: str, defs: dict[str, list[str]]) -> re.Match | None:
    """A decorator in the stack that checks the login: by its library name
    (`@login_required`, `@token_auth.login_required`, `@jwt_required()`), or because its
    own code turns away callers who are not signed in (`abort(403)`)."""
    for d in DECORATOR_NAME.finditer(stack):
        name = d.group(1)
        if PY_DECORATOR.match(stack, d.start(1) - 1):
            continue  # the route decorator itself
        hit = AUTH_WORDS.search(name)
        if hit:
            return hit
        for body in defs.get(name.split(".")[-1], []):
            if AUTH_WORDS.search(body) or REJECTS_ANON.search(body):
                return d
            if any(r.group(1) in defs["#rejects"] for r in RAISES.finditer(body)):
                return d
    return None


JS_DEF = re.compile(
    r"(?:\bfunction\s+(?P<f>[A-Za-z_$][\w$]*)\s*\("
    r"|\b(?:const|let|var)\s+(?P<v>[A-Za-z_$][\w$]*)\s*=\s*(?:async\s*)?"
    r"(?:function\b|\([^)]*\)\s*=>|[A-Za-z_$][\w$]*\s*=>)"
    r"|\bexports\.(?P<e>[A-Za-z_$][\w$]*)\s*=\s*(?:async\s*)?(?:function\b|\()"
    # a property of an exported object: `const auth = { required: jwt({...}) }`
    r"|^\s+(?P<p>[A-Za-z_$][\w$]*)\s*:\s*(?:async\s*)?"
    r"(?:function\b|\([^)]*\)\s*=>|[A-Za-z_$][\w$]*\s*=>|[A-Za-z_$][\w$.]*\(\s*\{))",
    re.MULTILINE,
)
# A login middleware that lets anonymous callers through is not a login check.
JS_OPTIONAL_AUTH = re.compile(r"credentialsRequired\s*:\s*false")
# What a login middleware does when nobody is signed in.
JS_REJECTS = re.compile(
    r"status\(\s*40[13]\s*\)|sendStatus\(\s*40[13]\s*\)|statusCode\s*=\s*40[13]"
    r"|\b(Unauthorized|Forbidden)Error\b"
)


def _js_defs(repo: Repo) -> dict[str, list[str]]:
    """Every named JavaScript function, by name: its body, up to the closing brace (and
    never past the next definition, so a logger above `auth` is not credited with its
    login check)."""
    defs: dict[str, list[str]] = {}
    for _path, text in repo.iter(".js", ".ts", ".mjs", ".cjs"):
        starts = list(JS_DEF.finditer(text))
        for n, m in enumerate(starts):
            name = m.group("f") or m.group("v") or m.group("e") or m.group("p")
            stop = starts[n + 1].start() if n + 1 < len(starts) else len(text)
            after = m.end() - 1 if text[m.end() - 1] == "{" else m.end()  # `jwt({` opens it
            defs.setdefault(name, []).append(_js_body(text, after, stop, m.start())[:4000])
    return defs


def _js_body(text: str, after: int, stop: int, start: int) -> str:
    """From `start` to the brace that closes the function's body, or the end of the line
    for an arrow function without braces."""
    line_end = text.find("\n", after)
    line_end = stop if line_end < 0 else min(line_end, stop)
    brace = text.find("{", after, stop)
    arrow = text.find("=>", after, stop)
    if brace < 0 or (0 <= arrow < brace and text[arrow + 2 : brace].strip()):
        return text[start:line_end]  # `(req) => check(req)`: a one-line body
    depth = 0
    for i in range(brace, stop):
        c = text[i]
        if c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                return text[start : i + 1]
    return text[start:stop]


def _js_middleware_auth(args: str, defs: dict[str, list[str]]) -> re.Match | None:
    """A middleware passed to a route by name (`router.post('/x', auth, handler)`) whose
    own code checks the login or turns away callers who are not signed in. The last bare
    name is the handler, not middleware, unless an inline handler follows."""
    parts = [p.strip() for p in args.lstrip(" ,").split(",")]
    if parts:  # `handler);` closes the call
        parts[-1] = re.sub(r"[)\s;]+$", "", parts[-1])
    names = []
    inline = False
    for part in parts:
        bare = re.fullmatch(r"[A-Za-z_$][\w$.]*", part)
        if not bare:
            inline = bool(re.search(r"=>|function|\{|\(", part))
            break
        names.append(part.split(".")[-1])
    middleware = names if inline else names[:-1]
    for name in middleware:
        for body in defs.get(name, []):
            if JS_OPTIONAL_AUTH.search(body):
                continue
            hit = AUTH_WORDS.search(body) or JS_REJECTS.search(body)
            if hit:
                return re.match(re.escape(name), name)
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

    js_defs = _js_defs(repo)
    for path, text in repo.iter(".js", ".ts", ".mjs", ".cjs", ".jsx", ".tsx"):
        # Express-style routers.
        global_auth = []  # (where, evidence, path prefix it covers)
        for u in EXPRESS_USE_AUTH.finditer(text):
            if AUTH_WORDS.search(u.group(4)) or _js_middleware_auth(
                u.group(4).strip().rstrip(";").rstrip(")") + ", _", js_defs
            ):
                global_auth.append((u.start(), u.group(0)[:80], u.group("prefix") or ""))
        for m in EXPRESS_ROUTE.finditer(text):
            before = text[text.rfind("\n", 0, m.start()) + 1 : m.start()]
            if re.search(r"""["'`]|//|^\s*\*""", before):
                continue  # sample code inside a string or a comment, not a route
            args = m.group("args")
            if args.strip() in ("", ","):  # one argument per line: read on to the handler
                rest = text[m.end("args") : m.end("args") + 600]
                handler = re.search(r"=>|\bfunction\b", rest)
                args = " ".join((rest[: handler.end()] if handler else rest[:300]).split())
            region = _region(text, m.start(), EXPRESS_ROUTE)
            later_use = EXPRESS_USE_AUTH.search(region, 1)
            if later_use:  # middleware set up after this route does not protect it
                region = region[: later_use.start()]
            covering = next(
                (
                    g
                    for g in global_auth
                    if g[0] < m.start() and m.group("path").startswith(g[2].rstrip("/"))
                ),
                None,
            )
            auth = (
                AUTH_WORDS.search(args)
                or _js_middleware_auth(args, js_defs)
                or covering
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

    prefixes = python_route_prefixes(repo)
    defs = _python_defs(repo)
    for path, text in repo.iter(".py"):
        router_auth = re.search(r"APIRouter\([^)]*dependencies\s*=\s*\[[^\]]*\]", text)
        if router_auth and not AUTH_WORDS.search(router_auth.group(0)):
            router_auth = _auth_dependency(router_auth.group(0), defs)
        for m in PY_DECORATOR.finditer(text):
            if text[text.rfind("\n", 0, m.start()) + 1 : m.start()].strip():
                continue  # inside a docstring or comment, not a decorator
            region = _region(
                text, m.start(), re.compile(r"\n@|\nclass |\n(async )?def \w+\(.*\n\n"), 40
            )
            # The decorator stack plus the function signature.
            sig = region[: region.find(":\n") + 1] if ":\n" in region else region
            auth = (
                AUTH_WORDS.search(m.group("rest"))
                or AUTH_WORDS.search(sig)
                or router_auth
                or _auth_dependency(sig, defs)
            )
            # Flask: @login_required, @token_auth.login_required or the app's own
            # @admins_only sit in the same decorator stack as the route.
            auth = auth or _decorator_auth(_decorator_stack(text, m.start()), defs)
            meths = [m.group("m").upper()]
            if meths[0] in ("ROUTE", "API_ROUTE"):
                listed = re.search(r"methods\s*=\s*[\[(]([^\])]+)[\])]", m.group("rest"))
                meths = (
                    [
                        x.strip().upper()
                        for x in listed.group(1).replace("'", "").replace('"', "").split(",")
                        if x.strip() and x.strip().upper() not in ("HEAD", "OPTIONS")
                    ]
                    if listed
                    else ["GET"]
                ) or ["GET"]
            framework = "flask" if m.group("m") == "route" else "fastapi"
            url = _join(prefixes.get((path, m.group("obj")), ""), m.group("path"))
            for meth in dict.fromkeys(meths):
                routes.append(
                    Route(
                        meth,
                        url,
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
