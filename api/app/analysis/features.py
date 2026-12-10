"""Feature map and feature dependency graph.

A *feature* is a user-facing part of the app ("Checkout", "Login", "Orders"),
derived from the app's routes and pages and the code they reach through imports.
Edges between features record why one feature can break another: shared code,
shared database tables, or one feature calling another's API.
"""

import posixpath
import re
from collections import defaultdict
from dataclasses import asdict, dataclass, field

from app.analysis.model import Route
from app.analysis.repo import CODE_EXTENSIONS, Repo, line_of

JS_IMPORT = re.compile(
    r"""(?:import\s+(?:[\w*{}\s,]+\s+from\s+)?|export\s+[\w*{}\s,]+\s+from\s+|require\(\s*|import\(\s*)['"](?P<p>[^'"]+)['"]"""
)
PY_IMPORT = re.compile(
    r"^\s*(?:from\s+(?P<from>[.\w]+)\s+import\s+(?P<names>[\w*,\s()]+)|import\s+(?P<mod>[\w.]+))",
    re.M,
)
# Any call whose first argument is an /api/ path: fetch, axios, a project's own
# get()/post() helpers, SWR... Route definitions are excluded by line below.
API_CALL = re.compile(r"""(?<![\w$.])[\w$.]{1,80}\(\s*[`'"](?P<url>/api/[^`'"?$]{0,200})""")
SERVER_ROUTE_CALL = re.compile(
    r"^(app|router|server|fastify|routes|r)\.(get|post|put|patch|delete|all|route|use)$", re.I
)
# Infrastructure endpoints are not user-facing features.
INFRA_KEYS = {
    "healthz",
    "health",
    "ready",
    "readyz",
    "livez",
    "ping",
    "metric",
    "status",
    "robotstxt",
    "favicon",
    "well-known",
    "sitemap",
}
SQL_TABLE = re.compile(
    r"(?i)\b(?:from|join|into|update|table)\s+[\"`]?(?P<t>[a-z_][a-z0-9_]{2,})[\"`]?"
)
ORM_TABLE = re.compile(
    r"""(?:\.from\(\s*['"](?P<a>\w+)['"]|prisma\.(?P<b>\w+)\.|__tablename__\s*=\s*['"](?P<c>\w+)['"]|model\(\s*['"](?P<d>\w+)['"]|collection\(\s*['"](?P<e>\w+)['"])"""
)
SQL_NOISE = {
    "the",
    "where",
    "select",
    "set",
    "values",
    "and",
    "dual",
    "information_schema",
    "pg_catalog",
    "now",
    "unnest",
    "json",
    "jsonb",
    "lateral",
    "generate_series",
}

GROUPS = {
    "auth": {
        "login",
        "logout",
        "signin",
        "signup",
        "register",
        "auth",
        "session",
        "sessions",
        "password",
        "reset",
        "forgot",
        "verify",
        "oauth",
        "callback",
        "me",
        "token",
        "otp",
    },
    "checkout": {
        "checkout",
        "cart",
        "payment",
        "payments",
        "pay",
        "billing",
        "stripe",
        "subscription",
        "subscriptions",
        "plans",
        "pricing",
    },
    "admin": {"admin", "dashboard-admin", "backoffice"},
    "account": {"profile", "account", "settings", "preferences"},
    "content": {
        "about",
        "blog",
        "faq",
        "terms",
        "privacy",
        "contact",
        "careers",
        "press",
        "legal",
        "help",
    },
}
SKIP_SEGMENTS = {
    "api",
    "v1",
    "v2",
    "v3",
    "rest",
    "graphql",
    "trpc",
    "app",
    "src",
    "pages",
    "routes",
    "",
}


def feature_key_for_path(path: str) -> str:
    segments = [s for s in re.split(r"[/]", path.lower()) if s]
    for seg in segments:
        if seg in SKIP_SEGMENTS or re.match(r"^[:{\[<]", seg) or seg.startswith("("):
            continue
        seg = re.sub(r"[^a-z0-9-]", "", seg)
        if not seg:
            continue
        for group, words in GROUPS.items():
            if seg in words:
                return group
        if len(seg) > 4 and seg.endswith("s") and not seg.endswith("ss"):
            seg = seg[:-1]
        return seg
    return "home"


@dataclass
class Feature:
    key: str
    name: str
    routes: list[str] = field(default_factory=list)  # "GET /api/orders"
    entry_files: list[str] = field(default_factory=list)
    files: list[str] = field(default_factory=list)
    tables: list[str] = field(default_factory=list)
    calls: list[str] = field(default_factory=list)  # feature keys whose API this feature calls
    has_api: bool = False
    has_page: bool = False


@dataclass
class Edge:
    source: str  # the feature that breaks first
    target: str  # the feature that may break because of it
    weight: float
    reasons: list[str]


@dataclass
class FeatureGraph:
    features: dict[str, Feature]
    edges: list[Edge]
    file_owner: dict[str, list[str]]

    def to_dict(self) -> dict:
        return {
            "features": {k: asdict(v) for k, v in self.features.items()},
            "edges": [asdict(e) for e in self.edges],
        }


# --- import resolution --------------------------------------------------------


def resolve_js(repo: Repo, from_file: str, spec: str) -> str | None:
    if spec.startswith(("@/", "~/")):
        bases = ["src/" + spec[2:], spec[2:]]
    elif spec.startswith("."):
        bases = [posixpath.normpath(posixpath.join(posixpath.dirname(from_file), spec))]
    else:
        return None  # package import
    for base in bases:
        for cand in (
            base,
            *(base + e for e in (".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".vue")),
            *(base + "/index" + e for e in (".ts", ".tsx", ".js", ".jsx")),
        ):
            if cand in repo.files:
                return cand
    return None


def _resolve_py(repo: Repo, from_file: str, module: str) -> list[str]:
    if module.startswith("."):
        dots = len(module) - len(module.lstrip("."))
        base = posixpath.dirname(from_file)
        for _ in range(dots - 1):
            base = posixpath.dirname(base)
        module_path = (
            posixpath.join(base, module.lstrip(".").replace(".", "/"))
            if module.strip(".")
            else base
        )
    else:
        module_path = module.replace(".", "/")
    out = []
    for prefix in ("", "src/", "app/", "backend/", "api/"):
        for cand in (prefix + module_path + ".py", prefix + module_path + "/__init__.py"):
            if cand in repo.files:
                out.append(cand)
        if out:
            break
    return out


def import_graph(repo: Repo) -> dict[str, set[str]]:
    graph: dict[str, set[str]] = defaultdict(set)
    for path, text in repo.iter(*CODE_EXTENSIONS):
        if path.endswith(".py"):
            for m in PY_IMPORT.finditer(text):
                if m.group("from"):
                    targets = _resolve_py(repo, path, m.group("from"))
                    # "from pkg import module" may name submodules.
                    for name in re.split(r"[,\s()]+", m.group("names") or ""):
                        if name and name != "*":
                            targets += _resolve_py(
                                repo,
                                path,
                                m.group("from").rstrip(".") + "." + name
                                if not m.group("from").endswith(".")
                                else m.group("from") + name,
                            )
                else:
                    targets = _resolve_py(repo, path, m.group("mod"))
                graph[path].update(t for t in targets if t != path)
        else:
            for m in JS_IMPORT.finditer(text):
                target = resolve_js(repo, path, m.group("p"))
                if target and target != path:
                    graph[path].add(target)
    return graph


def _reach(graph: dict[str, set[str]], starts: list[str], limit: int = 400) -> set[str]:
    seen, stack = set(starts), list(starts)
    while stack and len(seen) < limit:
        for nxt in graph.get(stack.pop(), ()):
            if nxt not in seen:
                seen.add(nxt)
                stack.append(nxt)
    return seen


def _tables(text: str, known: set[str]) -> set[str]:
    found = {m.group("t").lower() for m in SQL_TABLE.finditer(text)}
    found |= {next(g for g in m.groups() if g).lower() for m in ORM_TABLE.finditer(text)}
    found -= SQL_NOISE
    return found & known if known else found


def build_feature_graph(repo: Repo, routes: list[Route]) -> FeatureGraph:
    imports = import_graph(repo)
    known_tables: set[str] = set()
    for _, text in repo.iter(".sql", ".prisma"):
        known_tables |= {
            m.group(2).lower()
            for m in re.finditer(
                r"(?i)create\s+table\s+(if\s+not\s+exists\s+)?(?:\"?public\"?\.)?\"?(\w+)", text
            )
        }
        known_tables |= {m.group(1).lower() for m in re.finditer(r"\bmodel\s+(\w+)\s*\{", text)}

    features: dict[str, Feature] = {}
    route_lines = {(r.file, r.line) for r in routes}
    for r in routes:
        key = feature_key_for_path(r.path)
        if key in INFRA_KEYS:
            continue
        f = features.setdefault(key, Feature(key=key, name=key.replace("-", " ").title()))
        label = f"{r.method} {r.path}"
        if label not in f.routes:
            f.routes.append(label)
        if r.file not in f.entry_files:
            f.entry_files.append(r.file)
        f.has_api |= r.kind == "api"
        f.has_page |= r.kind == "page"

    # Files that define routes for several features (one big server.js) are entry
    # files of all of them; reach through imports from each entry file.
    # A client router file (App.jsx listing every <Route>) is not part of each page's
    # code: following its imports would tie every page to every other page.
    router_files = {p for p, t in repo.files.items() if t.count("<Route") >= 2}
    for f in features.values():
        starts = [e for e in f.entry_files if e not in router_files]
        f.files = sorted(_reach(imports, starts) | (set(f.entry_files) & router_files))

    file_owner: dict[str, list[str]] = defaultdict(list)
    for f in features.values():
        for path in f.files:
            file_owner[path].append(f.key)

    # Tables and API calls per feature (from the code it reaches).
    for f in features.values():
        tables, calls = set(), set()
        for path in f.files:
            text = repo.files.get(path, "")
            # A shared router file only counts for the routes of this feature.
            if len(file_owner[path]) > 1 and path in f.entry_files:
                text = _slice_for_feature(text, f)
            tables |= _tables(text, known_tables)
            full = repo.files.get(path, "")
            for m in API_CALL.finditer(text):
                # Skip the route definitions themselves (app.get('/api/x', ...)).
                if text is full and (path, line_of(full, m.start())) in route_lines:
                    continue
                if SERVER_ROUTE_CALL.match(m.group(0).split("(")[0]):
                    continue
                calls.add(feature_key_for_path(m.group("url")))
        f.tables = sorted(tables)
        f.calls = sorted(c for c in calls - {f.key} if c in features)

    edges = _edges(features, file_owner)
    return FeatureGraph(features, edges, dict(file_owner))


ROUTE_DEF = re.compile(
    r"\.(get|post|put|patch|delete|all|route|api_route)\s*\(\s*['\"`]|<Route\b", re.I
)


def _slice_for_feature(text: str, f: Feature) -> str:
    """The handler bodies of this feature's routes inside a shared router file."""
    lines = text.splitlines()
    keep = []
    paths = [label.split(" ", 1)[1] for label in f.routes]
    for i, ln in enumerate(lines):
        if ROUTE_DEF.search(ln) and any(
            f"'{p}'" in ln or f'"{p}"' in ln or f"`{p}`" in ln for p in paths
        ):
            keep.append(ln)
            for nxt in lines[i + 1 : i + 60]:
                if ROUTE_DEF.search(nxt):
                    break
                keep.append(nxt)
    return "\n".join(keep)


def _edges(features: dict[str, Feature], file_owner: dict[str, list[str]]) -> list[Edge]:
    n = max(len(features), 1)
    weights: dict[tuple[str, str], list[tuple[float, str]]] = defaultdict(list)
    for a in features.values():
        for b in features.values():
            if a.key == b.key:
                continue
            # b calls a's API: a broken -> b broken.
            if a.key in b.calls:
                weights[(a.key, b.key)].append((0.7, f"{b.name} calls the {a.name} API"))
            shared_tables = set(a.tables) & set(b.tables)
            if shared_tables:
                w = min(0.25 + 0.15 * len(shared_tables), 0.6)
                weights[(a.key, b.key)].append(
                    (w, "both use table " + ", ".join(sorted(shared_tables)[:3]))
                )
            # Shared code that few features use is a strong coupling; code used by
            # almost every feature (a db helper) is a weaker, general one.
            shared = [
                p
                for p in set(a.files) & set(b.files)
                if p not in a.entry_files or p not in b.entry_files
            ]
            specific = [p for p in shared if len(file_owner.get(p, [])) <= max(2, n // 3)]
            if specific:
                w = min(0.2 + 0.1 * len(specific), 0.55)
                weights[(a.key, b.key)].append(
                    (w, "share code in " + ", ".join(sorted(specific)[:2]))
                )
            elif shared:
                weights[(a.key, b.key)].append((0.08, "share common modules"))
            same_file = set(a.entry_files) & set(b.entry_files)
            if same_file and a.has_api and b.has_api:
                weights[(a.key, b.key)].append(
                    (0.05, "defined in the same file " + sorted(same_file)[0])
                )
    edges = []
    for (s, t), parts in weights.items():
        p = 1.0
        for w, _ in parts:
            p *= 1 - w
        edges.append(Edge(s, t, round(1 - p, 3), [r for _, r in parts]))
    return sorted(edges, key=lambda e: -e.weight)


def assign_findings(graph: FeatureGraph, findings: list, repo: Repo) -> None:
    """Attach each finding to the feature that owns its file and line."""
    table_owner: dict[str, list[str]] = defaultdict(list)
    for key, feat in graph.features.items():
        for t in feat.tables:
            table_owner[t].append(key)
    for f in findings:
        if not f.file:
            continue
        owners = graph.file_owner.get(f.file, [])
        own_folder = feature_key_for_path(f.file.rsplit("/", 1)[0]) if "/" in f.file else None
        if own_folder in graph.features and own_folder != "home":
            # A file inside a feature's own folder (app/auth/jwt.py) belongs to that feature,
            # even when another feature imports it.
            f.feature = own_folder
            continue
        if not owners and f.file.endswith(".sql"):
            # A database rule about one table belongs to the features using that table.
            m = re.search(r"\b(?:Table|on)\s+(?:public\.)?(\w+)", f.title)
            users = table_owner.get(m.group(1).lower(), []) if m else []
            if users:
                f.feature = max(users, key=lambda k: len(graph.features[k].routes))
            continue
        if len(owners) == 1:
            f.feature = owners[0]
            continue
        user = _feature_calling(graph, owners, repo, f.file, f.line or 0)
        if user:
            # A helper module several features import (validation.js): the finding belongs
            # to the feature whose route handlers actually call the code at that line.
            f.feature = user
        elif owners:
            # Shared file: pick the feature whose route is defined closest above the line.
            lines = repo.files.get(f.file, "").splitlines()
            best, best_line = None, -1
            for key in owners:
                for label in graph.features[key].routes:
                    path = label.split(" ", 1)[1]
                    for i, ln in enumerate(lines, 1):
                        if path in ln and best_line < i <= (f.line or 0):
                            best, best_line = key, i
            f.feature = best or owners[0]


DEF_LINE = re.compile(
    r"^[ \t]*(?:async\s+)?def\s+(\w+)\s*\("
    r"|^[ \t]*(?:export\s+)?(?:default\s+)?(?:async\s+)?function\s*\*?\s*([A-Za-z_$][\w$]*)\s*\("
    r"|^[ \t]*(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s+)?"
    r"(?:function\b|\([^)]*\)\s*=>|[A-Za-z_$][\w$]*\s*=>)",
    re.M,
)


def _functions(text: str) -> list[tuple[str, int, int]]:
    """(name, start offset, end offset) of each function, ending where the next begins."""
    found = [(m.group(1) or m.group(2) or m.group(3), m.start()) for m in DEF_LINE.finditer(text)]
    out = []
    for i, (name, start) in enumerate(found):
        end = found[i + 1][1] if i + 1 < len(found) else len(text)
        route = EXPRESS_OR_DECORATOR.search(text, start + 1, end)  # a route ends it too
        out.append((name, start, route.start() if route else end))
    return out


def _callers(text: str, names: set[str]) -> set[str]:
    """`names` plus every function in `text` that calls one of them, directly or not."""
    funcs = _functions(text)
    names = set(names)
    for _ in range(5):
        more = {
            name
            for name, start, end in funcs
            if name not in names
            and any(re.search(rf"\b{re.escape(n)}\b", text[start:end]) for n in names)
        }
        if not more:
            break
        names |= more
    return names


def _names_leading_to(text: str, line: int) -> set[str]:
    """The function around `line` and every function in the same file that calls it."""
    offset = sum(len(x) + 1 for x in text.splitlines()[: max(line - 1, 0)])
    here = [name for name, start, end in _functions(text) if start <= offset < end]
    return _callers(text, {here[0]}) if here else set()


def _feature_calling(
    graph: "FeatureGraph", owners: list[str], repo: Repo, file: str, line: int
) -> str | None:
    """The one owner whose route handlers call the function at file:line, if exactly one."""
    if any(file in graph.features[k].entry_files for k in owners):
        return None  # the routes themselves are in this file: handled by line position
    names = _names_leading_to(repo.files.get(file, ""), line)
    if not names:
        return None
    users = []
    for key in owners:
        feat = graph.features[key]
        paths = [label.split(" ", 1)[1] for label in feat.routes if " " in label]
        for entry in feat.entry_files:
            text = repo.files.get(entry, "")
            # Handlers often reach the helper through a function of their own file
            # (ensurePublicHost -> isPublicAddress).
            reach = _callers(text, names)
            pattern = re.compile(r"\b(" + "|".join(re.escape(n) for n in reach) + r")\b")
            for m in re.finditer(r"""['"`]([^'"`\n]+)['"`]""", text):
                if m.group(1) not in paths:
                    continue
                handler = text[m.start() : m.start() + 3000]
                nxt = EXPRESS_OR_DECORATOR.search(handler, 1)
                if pattern.search(handler[: nxt.start()] if nxt else handler):
                    users.append(key)
                    break
            if key in users:
                break
    return users[0] if len(users) == 1 else None


EXPRESS_OR_DECORATOR = re.compile(
    r"\n[ \t]*(?:@\w+\.(?:get|post|put|patch|delete|route|api_route)\b|"
    r"(?:app|router|server|api|\w+Router)\s*\.\s*(?:get|post|put|patch|delete|all)\s*\()"
)
