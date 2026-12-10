"""Plain-language context for findings: why it matters, how it is attacked, OWASP
category, effort, and the code around the problem (with secrets masked)."""

import re

from app.analysis.importance import effort_for
from app.analysis.repo import Repo
from app.analysis.secrets import GENERIC_ASSIGN, KNOWN_KEYS

# (rule-id prefixes, group, OWASP Top 10 2021 category, why it matters, how it is attacked)
FAMILIES: list[tuple[tuple[str, ...], str, str, str, str]] = [
    (
        (
            "secret-",
            "stripe-",
            "aws-",
            "github-token",
            "openai-",
            "anthropic-",
            "google-api",
            "slack-",
            "sendgrid-",
            "twilio-",
            "private-key",
            "db-url-password",
            "env-file-committed",
            "hardcoded-jwt-secret",
            "console-log-secret",
        ),
        "Secrets",
        "A07 Identification and Authentication Failures",
        "A credential in the code is readable by anyone who can see the repository or the "
        "JavaScript sent to browsers. It stays valid until someone rotates it.",
        "Bots scan public repositories and websites for keys within minutes. With the key an "
        "attacker can call the paid API on your bill, read your database, or forge logins.",
    ),
    (
        (
            "route-no-auth",
            "route-idor",
            "rls-",
            "firebase-",
            "live-open-api",
            "supabase-no-migrations",
        ),
        "Access control",
        "A01 Broken Access Control",
        "Some data or actions are reachable without checking who is asking, or without "
        "checking that the record belongs to them.",
        "An attacker calls the endpoint directly (no UI needed), or changes an id in the URL, "
        "and reads or changes other customers' records.",
    ),
    (
        (
            "sql-injection",
            "sql-identifier",
            "py-sql",
            "nosql-injection",
            "command-injection",
            "eval",
            "path-traversal",
        ),
        "Injection",
        "A03 Injection",
        "User input is pasted into a database query, shell command or file path, so the input "
        "can change what the command does.",
        "Typing a crafted value such as ' OR 1=1 -- into a form field makes the query return "
        "every row, log in as anyone, or delete data.",
    ),
    (
        ("xss-", "open-redirect"),
        "Injection",
        "A03 Injection",
        "Text from users or the database is inserted into the page as HTML, or used as a "
        "redirect target, without cleaning it.",
        "An attacker stores a <script> in a product description or profile. Every visitor who "
        "opens the page runs it, and it can steal their session.",
    ),
    (
        ("plaintext-password", "weak-password-hash", "jwt-no-verify", "math-random-token"),
        "Authentication",
        "A02 Cryptographic Failures",
        "Passwords or tokens are not protected with proper cryptography.",
        "After any database leak, plain or weakly hashed passwords are readable at once and are "
        "reused on other sites; unverified or predictable tokens can be forged.",
    ),
    (
        (
            "cors-",
            "debug-enabled",
            "tls-disabled",
            "insecure-cookie",
            "live-cookie-flags",
            "content-security-policy",
            "x-content-type-options",
            "live-version-leak",
        ),
        "Configuration",
        "A05 Security Misconfiguration",
        "A setting that should be locked down in production is left open.",
        "Attackers use open CORS, debug pages, missing cookie flags or disabled TLS checks to "
        "read logged-in users' data, see stack traces or intercept traffic.",
    ),
    (
        ("webhook-unsigned",),
        "Integrity",
        "A08 Software and Data Integrity Failures",
        "The app trusts incoming webhook calls without checking they really come from the "
        "provider.",
        "Anyone can POST a fake 'payment succeeded' event and get orders marked as paid.",
    ),
    (
        ("deps-",),
        "Dependencies",
        "A06 Vulnerable and Outdated Components",
        "A package the app depends on has a published vulnerability, or versions are not locked.",
        "Public advisories include proof-of-concept exploits, so known-vulnerable versions are "
        "scanned for and attacked automatically.",
    ),
]
OTHER = ("Code quality", "", "This makes the code harder to change safely or to run reliably.", "")
DEPLOY = ("Deployment", "", "Hosting this app without it risks outages or slow recovery.", "")
DEPLOY_WHY = {
    "deploy-rate_limit": (
        "Without a limit, a script can try thousands of passwords a minute against one account.",
        "Attackers replay leaked email and password lists against the login route until one works.",
    ),
    "deploy-security_headers": (
        "Without these headers, browsers let other sites frame your pages and run injected "
        "scripts more easily.",
        "A hostile page loads yours in a hidden frame to trick users into clicking, or an "
        "injected script runs because no Content-Security-Policy blocks it.",
    ),
    "deploy-error_handling": (
        "An unhandled error can crash the server or send a stack trace with file paths and "
        "settings to the visitor.",
        "",
    ),
    "deploy-runtime_pinned": (
        "The host may pick a different Node or Python version on the next deploy, and the app "
        "can fail to start.",
        "",
    ),
}

SECURITY_GROUPS = [
    "Secrets",
    "Access control",
    "Injection",
    "Authentication",
    "Configuration",
    "Integrity",
    "Dependencies",
]


def family(rule_id: str, category: str) -> tuple[str, str, str, str]:
    for prefixes, group, owasp, why, attack in FAMILIES:
        if rule_id.startswith(prefixes):
            return group, owasp, why, attack
    if category == "deploy":
        if rule_id in DEPLOY_WHY:
            why, attack = DEPLOY_WHY[rule_id]
            return DEPLOY[0], DEPLOY[1], why, attack
        return DEPLOY
    return OTHER


def effort_label(rule_id: str) -> str:
    e = effort_for(rule_id)
    return "S" if e <= 1 else "M" if e <= 3 else "L"


QUOTED = re.compile(r"""(["'`])([^"'`\n]{4,})\1""")
ENV_VALUE = re.compile(r"^(\s*[A-Za-z_][A-Za-z0-9_]*\s*=\s*)(.+)$")
URL_PASSWORD = re.compile(r"(://[^:/\s@]+:)([^@\s]+)(@)")
MASK = "••••••"


def _mask_line(text: str, quoted: bool, env_file: bool) -> str:
    for _, _, pattern, _ in KNOWN_KEYS:
        text = pattern.sub(MASK, text)
    text = GENERIC_ASSIGN.sub(lambda m: m.group(0).replace(m.group("s"), MASK), text)
    text = URL_PASSWORD.sub(rf"\g<1>{MASK}\g<3>", text)
    if env_file:
        text = ENV_VALUE.sub(rf"\g<1>{MASK}", text)
    if quoted:
        text = QUOTED.sub(rf"\g<1>{MASK}\g<1>", text)
    return text


def snippet(
    repo: Repo,
    file: str | None,
    line: int | None,
    secret_lines: set[tuple[str, int]] = frozenset(),
    context: int = 3,
) -> list[dict]:
    """Lines around a finding, numbered. Secret-looking values are masked on every line,
    and lines where a secret was found have all their string literals masked."""
    if not file or not line or file not in repo.files:
        return []
    lines = repo.files[file].splitlines()
    if line > len(lines):
        return []
    env_file = file.rsplit("/", 1)[-1].startswith(".env")
    start, end = max(1, line - context), min(len(lines), line + context)
    return [
        {
            "n": n,
            "text": _mask_line(lines[n - 1][:240], (file, n) in secret_lines, env_file),
            "hit": n == line,
        }
        for n in range(start, end + 1)
    ]
