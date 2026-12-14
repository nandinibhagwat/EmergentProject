"""Risky code patterns: injection, unsafe crypto, disabled TLS checks, debug flags and more.

Each rule is a regular expression applied to files of the given languages. Rules
are deliberately specific to keep false positives low; every hit is reported with
its line and a fix in plain language.
"""

import re
from dataclasses import dataclass

from app.analysis.model import Finding
from app.analysis.quality import parse_python
from app.analysis.repo import Repo, line_of

JS = (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".vue", ".svelte")
PY = (".py",)


@dataclass(frozen=True)
class Rule:
    id: str
    langs: tuple[str, ...]
    pattern: re.Pattern
    severity: str
    title: str
    detail: str
    fix: str
    cwe: str
    category: str = "security"
    confidence: float = 0.8


def _r(p: str) -> re.Pattern:
    return re.compile(p, re.MULTILINE)


RULES: list[Rule] = [
    Rule(
        "sql-injection-concat",
        JS + PY,
        _r(
            r"""(?i)\b(query|execute|raw|exec|executemany|\$queryRawUnsafe|sequelize\.query)\s*\(\s*(f["'](?=[^"'\n]*\b(select|insert|update|delete)\b)[^"'\n]*\{|(?P<q>["'])(?:(?!(?P=q)).)*\b(select|insert|update|delete)\b(?:(?!(?P=q)).)*(?P=q)\s*\+|`[^`]*\b(select|insert|update|delete)\b[^`]*\$\{)"""
        ),
        "high",
        "SQL built from strings (SQL injection)",
        "User input joined into an SQL string can change the query and read or destroy data.",
        "Use parameterised queries (placeholders such as $1 or %s) instead of building SQL strings.",
        "CWE-89",
    ),
    Rule(
        "py-sql-format",
        PY,
        _r(
            r"""(?i)\.execute\(\s*(["'][^"']*\b(select|insert|update|delete)\b[^"']*["']\s*%|["'][^"']*\b(select|insert|update|delete)\b[^"']*["']\.format\()"""
        ),
        "high",
        "SQL built with string formatting (SQL injection)",
        "Formatting values into SQL lets input change the query.",
        "Pass values as query parameters: cursor.execute(sql, (value,)).",
        "CWE-89",
    ),
    Rule(
        "nosql-injection",
        JS,
        _r(
            r"""\.(find|findOne|updateOne|deleteOne|deleteMany|updateMany)\(\s*req\.(body|query|params)\s*\)"""
        ),
        "high",
        "Database query built directly from the request (NoSQL injection)",
        'Passing the request object as a query lets attackers send operators like {"$ne": null}.',
        "Pick the exact fields you expect and validate their types before querying.",
        "CWE-943",
    ),
    Rule(
        "eval",
        JS + PY,
        _r(r"""(?<![\w.])(eval|exec|new\s+Function)\s*\("""),
        "high",
        "Dynamic code execution (eval/exec)",
        "Running strings as code lets crafted input execute anything on the server or in the browser.",
        "Remove eval/exec; parse data with JSON.parse / json.loads or use a lookup table.",
        "CWE-95",
        confidence=0.6,
    ),
    Rule(
        "command-injection",
        JS + PY,
        _r(
            r"""(child_process\.)?\b(exec|execSync)\s*\(\s*(`[^`]*\$\{|[^,)]*\+\s*req\.)|subprocess\.\w+\([^)]*shell\s*=\s*True|os\.system\((?!\s*(?P<lit>['"])[^'"\n]*(?P=lit)\s*\))"""
        ),
        "high",
        "Shell command built from variables (command injection)",
        "Input placed in a shell command can run extra commands on the server.",
        "Use execFile/spawn (Node) or subprocess.run([...]) (Python) with an argument list, never a shell string.",
        "CWE-78",
        confidence=0.7,
    ),
    Rule(
        "xss-dangerously-set",
        JS,
        _r(r"""dangerouslySetInnerHTML\s*=\s*\{\{\s*__html\s*:\s*(?!DOMPurify|sanitize)"""),
        "medium",
        "Raw HTML inserted into the page (XSS risk)",
        "If this HTML contains user input, attackers can run scripts in other users' browsers.",
        "Render text normally, or sanitise with DOMPurify before using dangerouslySetInnerHTML.",
        "CWE-79",
        confidence=0.6,
    ),
    Rule(
        "xss-innerhtml",
        JS,
        _r(
            r"""\.(innerHTML|outerHTML)\s*=\s*(?!['"`]\s*['"`])[^;\n]*(\$\{|\+|req\.|params|query|input|value)"""
        ),
        "medium",
        "innerHTML set from a variable (XSS risk)",
        "Assigning untrusted text to innerHTML runs any scripts it contains.",
        "Use textContent, or sanitise the HTML first.",
        "CWE-79",
        confidence=0.6,
    ),
    Rule(
        "tls-disabled",
        JS + PY,
        _r(
            r"""rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['"]?0|verify\s*=\s*False|ssl\s*=\s*False|CERT_NONE"""
        ),
        "high",
        "TLS certificate checks turned off",
        "Connections accept any certificate, so traffic can be intercepted and changed.",
        "Remove the override and fix the certificate problem instead.",
        "CWE-295",
    ),
    Rule(
        "weak-password-hash",
        JS + PY,
        _r(
            r"""(?i)(createHash\(\s*['"](md5|sha1)['"]\)|hashlib\.(md5|sha1)\(|md5\(\s*(password|pass|pwd))"""
        ),
        "high",
        "Weak hash (MD5/SHA-1) used, possibly for passwords",
        "MD5 and SHA-1 are fast to crack; stolen password hashes would be recovered quickly.",
        "Hash passwords with bcrypt, scrypt or Argon2id.",
        "CWE-328",
        confidence=0.6,
    ),
    Rule(
        "plaintext-password-compare",
        JS + PY,
        _r(
            r"""(?i)\.password\s*(={2,3}|!={1,2})\s*[\w.\[\]'"]*password\b|\bpassword\s*(={2,3}|!={1,2})\s*\w+\.password\b"""
        ),
        "critical",
        "Passwords stored or compared as plain text",
        "Comparing passwords directly means they are stored unhashed: one leak exposes every account.",
        "Store a bcrypt/Argon2 hash and compare with bcrypt.compare / argon2.verify.",
        "CWE-256",
        confidence=0.75,
    ),
    Rule(
        "jwt-no-verify",
        JS + PY,
        _r(
            r"""jwt\.decode\([^)]*(verify\s*=\s*False|options\s*=\s*\{[^}]*["']verify_signature["']\s*:\s*False|algorithms\s*=\s*\[\s*["']none["'])|jwt\.decode\(\s*\w+\s*\)(?!.*verify)"""
        ),
        "critical",
        "JWT accepted without checking its signature",
        "Anyone can forge a token and sign in as any user.",
        "Use jwt.verify (Node) or jwt.decode(token, key, algorithms=[...]) with signature checks on.",
        "CWE-347",
        confidence=0.7,
    ),
    Rule(
        "cors-wildcard-credentials",
        JS + PY,
        _r(
            r"""(?s)(origin\s*:\s*(['"]\*['"]|true)[^}]{0,200}credentials\s*:\s*true|allow_origins\s*=\s*\[\s*["']\*["']\s*\][^)]{0,200}allow_credentials\s*=\s*True)"""
        ),
        "high",
        "CORS allows any website to make logged-in requests",
        "Any site a user visits can call this API with their cookies.",
        "List the exact origins you trust instead of '*' or reflecting the request origin.",
        "CWE-942",
    ),
    Rule(
        "cors-wildcard",
        JS + PY,
        _r(
            r"""\bcors\(\s*\)|allow_origins\s*=\s*\[\s*["']\*["']\s*\]|Access-Control-Allow-Origin['"]?\s*[,:]\s*['"]\*"""
        ),
        "low",
        "CORS open to every website",
        "Any website can read this API's responses. Fine for public data, risky for private data.",
        "Restrict CORS to your own front-end's origin.",
        "CWE-942",
        confidence=0.6,
    ),
    Rule(
        "debug-enabled",
        PY + JS,
        _r(r"""(?i)(app\.run\([^)]*debug\s*=\s*True|^DEBUG\s*=\s*True|app\.debug\s*=\s*True)"""),
        "medium",
        "Debug mode enabled in code",
        "Debug mode shows stack traces and, in Flask, an interactive console to anyone who triggers an error.",
        "Read debug from an environment variable and keep it off in production.",
        "CWE-489",
        category="deploy",
    ),
    Rule(
        "hardcoded-jwt-secret",
        JS + PY,
        _r(
            r"""(?i)(jwt\.sign\([^,]+,\s*['"][^'"]{1,64}['"]|SECRET_KEY\s*=\s*['"][^'"]{1,64}['"]|JWT_SECRET\s*[=:]\s*['"][^'"]{1,64}['"])"""
        ),
        "high",
        "Token signing secret hard-coded",
        "Anyone who reads the code can sign their own session tokens and log in as any user.",
        "Load the signing secret from an environment variable and rotate it.",
        "CWE-798",
    ),
    Rule(
        "secret-env-fallback",
        JS + PY,
        _r(
            r"""(?i)((os\.environ\.get|os\.getenv|environ\.get)\(\s*['"][A-Z0-9_]*(?:SECRET|TOKEN|PASSWORD|PASSWD|API_?KEY|PRIVATE_?KEY|SIGNING_?KEY|JWT)[A-Z0-9_]*['"]\s*,\s*['"][^'"]{4,}['"]"""
            r"""|process\.env(\.[A-Z0-9_]*(?:SECRET|TOKEN|PASSWORD|PASSWD|API_?KEY|PRIVATE_?KEY|SIGNING_?KEY|JWT)[A-Z0-9_]*|\[['"][A-Z0-9_]*(?:SECRET|TOKEN|PASSWORD|PASSWD|API_?KEY|PRIVATE_?KEY|SIGNING_?KEY|JWT)[A-Z0-9_]*['"]\])\s*(\|\||\?\?)\s*['"`][^'"`]{4,}['"`])"""
        ),
        "high",
        "Secret falls back to a value written in the code",
        "If the environment variable is missing in production, the app quietly uses the value "
        "in the code, which anyone who reads it can use (for example, to sign their own login "
        "tokens).",
        "Read the secret from the environment with no default, and stop the app at startup "
        "if it is missing.",
        "CWE-798",
    ),
    Rule(
        "open-redirect",
        JS + PY,
        _r(
            r"""res\.redirect\(\s*req\.(query|body|params)\.|redirect\(\s*request\.(args|GET|query_params)"""
        ),
        "medium",
        "Redirect target taken from the request (open redirect)",
        "Attackers can send links on your domain that forward users to phishing sites.",
        "Only redirect to relative paths or a list of allowed URLs.",
        "CWE-601",
        confidence=0.7,
    ),
    Rule(
        "path-traversal",
        JS + PY,
        _r(
            r"""(readFile|readFileSync|createReadStream|sendFile|open)\(\s*[^)]*(req\.(params|query|body)|request\.(args|GET|query_params))"""
        ),
        "high",
        "File path taken from the request (path traversal)",
        "Input such as ../../.env can read any file the server can.",
        "Map ids to known files, or resolve the path and check it stays inside the allowed folder.",
        "CWE-22",
        confidence=0.65,
    ),
    Rule(
        "insecure-cookie",
        JS + PY,
        _r(
            r"""(?i)(httpOnly\s*:\s*false|secure\s*:\s*false|httponly\s*=\s*False|SESSION_COOKIE_SECURE\s*=\s*False)"""
        ),
        "medium",
        "Session cookie without HttpOnly or Secure",
        "Scripts or network attackers may be able to steal the session cookie.",
        "Set HttpOnly, Secure and SameSite on session cookies.",
        "CWE-614",
        confidence=0.6,
    ),
    Rule(
        "math-random-token",
        JS,
        _r(r"""(?i)(token|secret|password|otp|code|session)\w*\s*=\s*[^;\n]*Math\.random\("""),
        "medium",
        "Security token made with Math.random()",
        "Math.random() is predictable, so these tokens can be guessed.",
        "Use crypto.randomUUID() or crypto.getRandomValues().",
        "CWE-338",
        confidence=0.7,
    ),
    Rule(
        "console-log-secret",
        JS + PY,
        _r(
            r"""(?i)(console\.log|print|logger\.\w+|logging\.\w+)\([^)\n]*\b(password|token|secret|api_?key)\b"""
        ),
        "low",
        "Secret value may be written to logs",
        "Logs are often widely readable and kept for a long time.",
        "Do not log passwords, tokens or keys.",
        "CWE-532",
        confidence=0.5,
    ),
]


QUOTED = re.compile(r"(['\"`])[^'\"`]{3,}\1")


# A password compared with its confirmation field on a sign-up form is not a stored password.
CONFIRM_FIELD = re.compile(
    r"(?i)(confirm|repeat|retype|again|verify|password_?2|new_?pass|old_?pass|current_?pass)"
)
PASSWORD_WORD = re.compile(r"(?i)pass(word)?|pwd|passwd")
# One character repeated: a test or placeholder value, not a secret ("AAAAAAAA").
REPEATED = re.compile(r"""['"](.)\1{5,}['"]""")


def _generated(text: str) -> bool:
    """A minified or bundled file (built assets checked in): its code is not the app's
    source, and the patterns misfire on it."""
    lines = text.splitlines() or [""]
    return max(map(len, lines)) > 2000 or len(text) / len(lines) > 250


def _is_test(path: str) -> bool:
    p = path.lower()
    return any(s in p for s in ("test", "spec", "__mocks__", "fixtures", "e2e/"))


SQL_PLACEHOLDER = re.compile(r"(\$\d+|\?|%s|%\(\w+\)s|(?<![:\w]):[a-z_]\w*)")
IDENTIFIER_SLOT = re.compile(
    r"(?i)\$\{\s*[\w.]*(column|col|field|table|order|sort|key|name)s?\b[\w.]*(\.join\([^)]*\))?\s*\}"
)
TEMPLATE_SLOT = re.compile(r"\$\{[^}]*\}")


PY_SLOT = re.compile(r"(?<!\{)\{([^{}]*)\}(?!\})")
PY_IDENTIFIER_SLOT = re.compile(
    r"(?i)\s*[\w.]*(column|col|field|table|order|sort|direction|dir|key)s?(?![a-z])[\w.]*\s*(![rsa])?"
)


def _sql_only_interpolates_identifiers(text: str, start: int) -> bool:
    """A template whose values all go through placeholders and whose only ${...} slots
    are column or table names: not value injection, but the names must be allow-listed."""
    fstring = re.compile(r"""\(\s*f(["'])""").search(text, start, start + 120)
    if fstring:  # Python f-string: {order_by}, {sort_column}
        quote = fstring.group(1)
        body_start = fstring.end()
        end = text.find(quote, body_start)
        sql = text[body_start : end if end > 0 else body_start + 600]
        slots = PY_SLOT.findall(sql)
        return bool(slots) and all(PY_IDENTIFIER_SLOT.fullmatch(slot) for slot in slots)
    end = text.find("`", text.find("`", start) + 1)
    sql = text[start : end if end > 0 else start + 600]
    slots = TEMPLATE_SLOT.findall(sql)
    return (
        bool(slots)
        and bool(SQL_PLACEHOLDER.search(sql))
        and all(IDENTIFIER_SLOT.fullmatch(slot) for slot in slots)
    )


REGEX_SOURCE = re.compile(r"\\s[*+]|\(\?i\)|\\b\w|\[\^")


def _csrf_cookie(text: str, m: re.Match) -> bool:
    """A CSRF token cookie must be readable by the page (double-submit), so HttpOnly off
    is intended there; Secure off still counts."""
    if "secure" in m.group(0).lower() and "httponly" not in m.group(0).lower():
        return False
    return bool(re.search(r"(?i)csrf|xsrf", text[max(0, m.start() - 300) : m.start()]))


def _near_password(text: str, line: int) -> bool:
    """Whether the hashed value is a password: the word is in the hash call's line, or in
    the line that set the variable it hashes."""
    lines = text.splitlines()
    here = lines[line - 1]
    if PASSWORD_WORD.search(here):
        return True
    arg = re.search(r"(?:md5|sha1|createHash\([^)]*\)\.update)\(\s*([A-Za-z_]\w*)", here)
    if arg:
        assign = re.compile(rf"\b{re.escape(arg.group(1))}\s*=[^=]")
        for ln in reversed(lines[max(0, line - 30) : line - 1]):
            if assign.search(ln):
                return bool(PASSWORD_WORD.search(ln.split("=", 1)[1]))
    return False


def _weak_hash(path: str, line: int, full_line: str) -> Finding:
    return Finding(
        "weak-hash",
        "security",
        "low",
        "MD5 or SHA-1 used (not for a password)",
        "Fine for checksums, cache keys and ids; not for passwords or signatures, where "
        "collisions and fast cracking matter.",
        "If this hash protects anything (a signature, a token), use SHA-256 or HMAC-SHA-256.",
        file=path,
        line=line,
        evidence=full_line.strip()[:160],
        cwe="CWE-328",
        confidence=0.5,
    )


def scan_patterns(repo: Repo) -> list[Finding]:
    findings: list[Finding] = []
    for path, text in repo.files.items():
        lower = path.lower()
        if _is_test(lower) or (lower.endswith(JS) and _generated(text)):
            continue
        for rule in RULES:
            if not lower.endswith(rule.langs):
                continue
            for count, m in enumerate(rule.pattern.finditer(text)):
                if count >= 5:  # cap repeats of one rule per file
                    break
                line = line_of(text, m.start())
                full_line = text.splitlines()[line - 1]
                if REGEX_SOURCE.search(full_line):
                    continue  # the text of a search pattern (a linter's own rules), not code
                if rule.id == "insecure-cookie" and _csrf_cookie(text, m):
                    continue
                if rule.id == "plaintext-password-compare" and CONFIRM_FIELD.search(m.group(0)):
                    continue
                if "secret" in rule.id and REPEATED.search(m.group(0)):
                    continue
                if rule.id == "weak-password-hash" and not _near_password(text, line):
                    findings.append(_weak_hash(path, line, full_line))
                    continue
                evidence = full_line.strip()[:160]
                if "secret" in rule.id:
                    evidence = QUOTED.sub(lambda q: q.group(1) + "…" + q.group(1), evidence)
                if rule.id == "sql-injection-concat" and _sql_only_interpolates_identifiers(
                    text, m.start()
                ):
                    findings.append(
                        Finding(
                            "sql-identifier-interpolation",
                            "security",
                            "medium",
                            "SQL column or table names built from a variable",
                            "Values go through placeholders, but column or table names are joined "
                            "into the SQL. If those names can come from a request, input can still "
                            "change the query.",
                            "Check the names against a fixed allow-list of columns before building "
                            "the query.",
                            file=path,
                            line=line,
                            evidence=evidence,
                            cwe="CWE-89",
                            confidence=0.6,
                        )
                    )
                    continue
                findings.append(
                    Finding(
                        rule.id,
                        rule.category,
                        rule.severity,
                        rule.title,
                        rule.detail,
                        rule.fix,
                        file=path,
                        line=line,
                        evidence=evidence,
                        cwe=rule.cwe,
                        confidence=rule.confidence,
                    )
                )
        if lower.endswith(JS):
            findings += _js_flows(path, text)
        elif lower.endswith(PY):
            findings += _py_flows(path, text)
    return _dedupe(findings)


def _dedupe(findings: list[Finding]) -> list[Finding]:
    seen, out = set(), []
    for f in findings:
        key = (f.rule_id, f.file, f.line)
        if key not in seen:
            seen.add(key)
            out.append(f)
    return out


# --- values followed through a variable, inside one file ---------------------------
# The line rules above see a literal key passed straight to the signing call, or request
# input assigned straight to innerHTML. These follow the value one step further: a key
# kept in a constant, a URL parameter kept in a variable, a route parameter joined into
# a file path.

SIGN_CALL = re.compile(
    r"\bjwt\.(?:sign|verify|encode|decode)\(\s*[^,()]+(?:\([^()]*\))?\s*,\s*([A-Za-z_$][\w$.]*)\s*[,)]"
)
JS_URL_SOURCE = re.compile(
    r"location\.(?:search|hash|href)|URLSearchParams|document\.(?:URL|referrer|location)|"
    r"window\.name|\breq\.(?:query|params|body)|\brequest\.(?:query|params|body)"
)
JS_ASSIGN = re.compile(r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*([^;\n]+)")
JS_HTML_SINK = re.compile(
    r"\.(?:innerHTML|outerHTML)\s*=\s*([^;\n]+)|document\.write(?:ln)?\(([^;\n]+)\)"
    r"|\.insertAdjacentHTML\(\s*[^,]+,\s*([^;\n]+)\)"
)
JS_FILE_SINK = re.compile(
    r"\b(?:sendFile|readFile|readFileSync|createReadStream|download)\(\s*([^;\n]+)"
)
SANITISED = re.compile(r"(?i)DOMPurify|sanitize|escapeHtml|encodeURIComponent|textContent")
PATH_GUARD = re.compile(
    r"basename\(|secure_filename\(|is_relative_to\(|commonpath\(|startsWith\(|startswith\("
)


def _uses(expr: str, names: set[str]) -> str | None:
    return next((n for n in names if re.search(rf"(?<![\w$.]){re.escape(n)}\b", expr)), None)


def _key_constant(text: str, name: str) -> tuple[int, str] | None:
    """Where `name` is given a fixed string of 8 or more characters in this file."""
    last = name.rsplit(".", 1)[-1]
    m = re.search(
        rf"""(?m)^[ \t]*(?:export\s+)?(?:(?:const|let|var)\s+)?(?:self\.)?{re.escape(last)}"""
        rf"""\s*(?::\s*\w+\s*)?=\s*(['"`])([^'"`\n]{{8,}})\1""",
        text,
    )
    if not m or "${" in m.group(2) or "process.env" in m.group(2):
        return None
    return line_of(text, m.start()), m.group(0).strip()


def _signing_key_findings(path: str, text: str) -> list[Finding]:
    out = []
    for call in SIGN_CALL.finditer(text):
        name = call.group(1)
        if name.startswith(("process.env", "os.environ", "settings.", "config.")):
            continue
        found = _key_constant(text, name)
        if not found:
            continue
        line, code = found
        out.append(
            Finding(
                "hardcoded-jwt-secret",
                "security",
                "high",
                "Token signing secret hard-coded",
                "Anyone who reads the code can sign their own session tokens and log in as any "
                f"user. The key `{name}` used at line {line_of(text, call.start())} is a fixed "
                "string in the code.",
                "Load the signing secret from an environment variable and rotate it.",
                file=path,
                line=line,
                evidence=QUOTED.sub(lambda q: q.group(1) + "…" + q.group(1), code)[:160],
                cwe="CWE-798",
                confidence=0.85,
            )
        )
    return out


def _js_flows(path: str, text: str) -> list[Finding]:
    out = _signing_key_findings(path, text)
    tainted: set[str] = set()
    for _ in range(2):  # a value copied once more is still followed
        for m in JS_ASSIGN.finditer(text):
            if JS_URL_SOURCE.search(m.group(2)) or _uses(m.group(2), tainted):
                tainted.add(m.group(1))
    if not tainted:
        return out
    for m in JS_HTML_SINK.finditer(text):
        expr = next(g for g in m.groups() if g)
        name = _uses(expr, tainted)
        if name and not SANITISED.search(expr):
            line = line_of(text, m.start())
            out.append(
                Finding(
                    "xss-innerhtml",
                    "security",
                    "high",
                    "Text from the request inserted as HTML (XSS)",
                    f"`{name}` comes from the URL or the request and is inserted into the page as "
                    "HTML, so a crafted link runs its own script in the victim's browser.",
                    "Use textContent, or sanitise the HTML (for example with DOMPurify) first.",
                    file=path,
                    line=line,
                    evidence=text.splitlines()[line - 1].strip()[:160],
                    cwe="CWE-79",
                    confidence=0.8,
                )
            )
    for m in JS_FILE_SINK.finditer(text):
        name = _uses(m.group(1), tainted)
        if name and not PATH_GUARD.search(text[max(0, m.start() - 600) : m.start()]):
            out.append(_traversal(path, text, m.start(), name))
    return out


def _traversal(path: str, text: str, pos: int, name: str) -> Finding:
    line = line_of(text, pos)
    return Finding(
        "path-traversal",
        "security",
        "high",
        "File path taken from the request (path traversal)",
        f"`{name}` comes from the request and becomes part of a file path, so input such as "
        "../../.env can read any file the server can.",
        "Map ids to known files, or take the base name and check the resolved path stays "
        "inside the allowed folder.",
        file=path,
        line=line,
        evidence=text.splitlines()[line - 1].strip()[:160],
        cwe="CWE-22",
        confidence=0.75,
    )


PY_ROUTE = re.compile(r"\.(get|post|put|patch|delete|route|api_route)$")
PY_FILE_CALLS = {"FileResponse", "open", "send_file", "send_from_directory_unsafe"}
NOT_INPUT = {"request", "db", "session", "user", "current_user", "self", "background_tasks"}


def _py_flows(path: str, text: str) -> list[Finding]:
    import ast

    out = _signing_key_findings(path, text)
    try:
        tree = parse_python(text)
    except SyntaxError:
        return out
    for fn in ast.walk(tree):
        if not isinstance(fn, ast.FunctionDef | ast.AsyncFunctionDef):
            continue
        routed = any(
            isinstance(d, ast.Call)
            and isinstance(d.func, ast.Attribute)
            and PY_ROUTE.search("." + d.func.attr)
            for d in fn.decorator_list
        )
        if not routed:
            continue
        args = fn.args.args + fn.args.kwonlyargs
        defaults = [None] * (len(fn.args.args) - len(fn.args.defaults)) + list(fn.args.defaults)
        defaults += list(fn.args.kw_defaults)
        inputs = {
            a.arg
            for a, d in zip(args, defaults, strict=False)
            if a.arg not in NOT_INPUT
            and not (
                isinstance(d, ast.Call) and getattr(d.func, "id", "") in ("Depends", "Security")
            )
        }
        body = ast.get_source_segment(text, fn) or ""
        if not inputs or PATH_GUARD.search(body):
            continue
        # Values built from an input are inputs too (p = os.path.join(DIR, name)).
        for _ in range(2):
            for node in ast.walk(fn):
                if isinstance(node, ast.Assign) and any(
                    isinstance(n, ast.Name) and n.id in inputs for n in ast.walk(node.value)
                ):
                    inputs |= {t.id for t in node.targets if isinstance(t, ast.Name)}
        for node in ast.walk(fn):
            if not isinstance(node, ast.Call):
                continue
            func = node.func
            name = func.attr if isinstance(func, ast.Attribute) else getattr(func, "id", "")
            if name not in PY_FILE_CALLS or not node.args:
                continue
            used = next(
                (
                    n.id
                    for n in ast.walk(node.args[0])
                    if isinstance(n, ast.Name) and n.id in inputs
                ),
                None,
            )
            if used:
                pos = sum(len(x) + 1 for x in text.splitlines()[: node.lineno - 1])
                out.append(_traversal(path, text, pos, used))
    return out
