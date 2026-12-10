"""Risky code patterns: injection, unsafe crypto, disabled TLS checks, debug flags and more.

Each rule is a regular expression applied to files of the given languages. Rules
are deliberately specific to keep false positives low; every hit is reported with
its line and a fix in plain language.
"""

import re
from dataclasses import dataclass

from app.analysis.model import Finding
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
            r"""(child_process\.)?\b(exec|execSync)\s*\(\s*(`[^`]*\$\{|[^,)]*\+\s*req\.)|subprocess\.\w+\([^)]*shell\s*=\s*True|os\.system\("""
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


def _is_test(path: str) -> bool:
    p = path.lower()
    return any(s in p for s in ("test", "spec", "__mocks__", "fixtures", "e2e/"))


SQL_PLACEHOLDER = re.compile(r"(\$\d+|\?|%s|%\(\w+\)s|(?<![:\w]):[a-z_]\w*)")
IDENTIFIER_SLOT = re.compile(
    r"(?i)\$\{\s*[\w.]*(column|col|field|table|order|sort|key|name)s?\b[\w.]*(\.join\([^)]*\))?\s*\}"
)
TEMPLATE_SLOT = re.compile(r"\$\{[^}]*\}")


def _sql_only_interpolates_identifiers(text: str, start: int) -> bool:
    """A template whose values all go through placeholders and whose only ${...} slots
    are column or table names: not value injection, but the names must be allow-listed."""
    end = text.find("`", text.find("`", start) + 1)
    sql = text[start : end if end > 0 else start + 600]
    slots = TEMPLATE_SLOT.findall(sql)
    return (
        bool(slots)
        and bool(SQL_PLACEHOLDER.search(sql))
        and all(IDENTIFIER_SLOT.fullmatch(slot) for slot in slots)
    )


def scan_patterns(repo: Repo) -> list[Finding]:
    findings: list[Finding] = []
    for path, text in repo.files.items():
        lower = path.lower()
        if _is_test(lower):
            continue
        for rule in RULES:
            if not lower.endswith(rule.langs):
                continue
            for count, m in enumerate(rule.pattern.finditer(text)):
                if count >= 5:  # cap repeats of one rule per file
                    break
                line = line_of(text, m.start())
                evidence = text.splitlines()[line - 1].strip()[:160]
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
    return findings
