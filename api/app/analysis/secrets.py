"""Leaked secret detection: known key formats, generic assignments with high entropy,
committed .env files and secrets that end up in the browser bundle."""

import json
import math
import os
import re
from collections.abc import Callable
from functools import lru_cache

from app.analysis.model import Finding
from app.analysis.models import model_path
from app.analysis.repo import Repo, is_client_file, line_of

# (rule id, name, pattern, severity). Group "s" is the secret value.
KNOWN_KEYS: list[tuple[str, str, re.Pattern, str]] = [
    (
        "aws-access-key",
        "AWS access key",
        re.compile(r"(?P<s>\b(AKIA|ASIA)[0-9A-Z]{16}\b)"),
        "critical",
    ),
    (
        "github-token",
        "GitHub token",
        re.compile(
            r"(?P<s>\b(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b|\bgithub_pat_[A-Za-z0-9_]{60,}\b)"
        ),
        "critical",
    ),
    (
        "stripe-secret",
        "Stripe secret key",
        re.compile(r"(?P<s>\b(sk|rk)_live_[A-Za-z0-9]{20,}\b)"),
        "critical",
    ),
    (
        "stripe-test",
        "Stripe test secret key",
        re.compile(r"(?P<s>\bsk_test_[A-Za-z0-9]{20,}\b)"),
        "medium",
    ),
    (
        "openai-key",
        "OpenAI API key",
        re.compile(r"(?P<s>\bsk-(proj-)?[A-Za-z0-9_-]{32,}\b)"),
        "critical",
    ),
    (
        "anthropic-key",
        "Anthropic API key",
        re.compile(r"(?P<s>\bsk-ant-[A-Za-z0-9_-]{32,}\b)"),
        "critical",
    ),
    ("google-api-key", "Google API key", re.compile(r"(?P<s>\bAIza[0-9A-Za-z_-]{35}\b)"), "high"),
    ("slack-token", "Slack token", re.compile(r"(?P<s>\bxox[baprs]-[A-Za-z0-9-]{10,}\b)"), "high"),
    (
        "sendgrid-key",
        "SendGrid API key",
        re.compile(r"(?P<s>\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b)"),
        "high",
    ),
    ("twilio-key", "Twilio API key", re.compile(r"(?P<s>\bSK[0-9a-fA-F]{32}\b)"), "high"),
    (
        "private-key",
        "Private key",
        re.compile(r"(?P<s>-----BEGIN (RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----)"),
        "critical",
    ),
    (
        "db-url-password",
        "Database URL with password",
        re.compile(
            r"(?P<s>\b(postgres(ql)?|mysql|mongodb(\+srv)?|rediss?|amqp)(\+\w+)?://[^\s:/'\"@]*:[^\s'\"@]{3,}@[^\s'\"]+)"
        ),
        "critical",
    ),
]

# A URL that only shows the format: user:pass@host/db, user:password@localhost:5432/name.
DB_URL_PARTS = re.compile(r"://(?P<user>[^\s:/'\"@]*):(?P<pw>[^\s'\"@]+)@(?P<host>[^\s/:'\"]+)")
PLACEHOLDER_PASSWORDS = {"pass", "password", "passwd", "pwd", "pw", "secret", "changeme", "xxx"}
PLACEHOLDER_HOSTS = {"host", "hostname", "server", "dbhost", "db-host", "your-host"}


PLACEHOLDER_USERS = {"user", "username", "usr", "name"}


def _placeholder_db_url(value: str) -> bool:
    """Only a format example: a made-up host, or a made-up user and password together.
    A weak password on a real host (admin:password@db.prod...) is still reported."""
    m = DB_URL_PARTS.search(value)
    return bool(m) and (
        m.group("host").lower() in PLACEHOLDER_HOSTS
        or (
            m.group("pw").lower() in PLACEHOLDER_PASSWORDS
            and m.group("user").lower() in PLACEHOLDER_USERS
        )
    )


# A Supabase service_role key is a JWT whose payload says role=service_role.
SUPABASE_JWT = re.compile(
    r"(?P<s>\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}\b)"
)

GENERIC_ASSIGN = re.compile(
    r"""(?ix)
    (?<![a-z0-9_.-])  # start at a token boundary, so long runs are scanned once (no ReDoS)
    (?P<name>[a-z0-9_.-]{0,60}?(secret|passw(or)?d|pwd|api[_-]?key|access[_-]?key|private[_-]?key|token|auth[_-]?key|client[_-]?secret)[a-z0-9_]{0,60})
    \s*["']?\s*[:=]{1,2}\s*
    (?P<q>["'`])(?P<s>[^"'`\s]{8,200})(?P=q)
    """
)
PLACEHOLDER = re.compile(
    r"(?i)(x{4,}|\*{3,}|your[_-]|change[_-]?me|example|placeholder|dummy|sample|test|fake|redacted|"
    r"<.*>|\$\{|process\.env|os\.environ|getenv|import\.meta\.env|todo|replace|insert|1234|abcd|secret_key_here|password123)"
)
KNOWN_PLACEHOLDER = re.compile(
    r"(?i)(x{6,}|0{8,}|example|your|placeholder|dummy|fake|redacted|\.\.\.|<|\$\{)"
)
PUBLIC_ENV_PREFIX = re.compile(r"\b(NEXT_PUBLIC_|VITE_|REACT_APP_|EXPO_PUBLIC_|PUBLIC_)[A-Z0-9_]*")


def entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = {c: s.count(c) for c in set(s)}
    return -sum(n / len(s) * math.log2(n / len(s)) for n in counts.values())


def redact(value: str) -> str:
    return f"{value[:4]}…({len(value)} chars)"


def _is_supabase_service_role(token: str) -> bool:
    import base64
    import json

    try:
        payload = token.split(".")[1]
        payload += "=" * (-len(payload) % 4)
        return json.loads(base64.urlsafe_b64decode(payload)).get("role") == "service_role"
    except (ValueError, IndexError):
        return False


LOCAL_DB_HOST = re.compile(
    r"@\[?(localhost|127\.0\.0\.1|0\.0\.0\.0|::1|host\.docker\.internal|"
    r"(db|database|postgres|postgresql|mysql|mariadb|mongo|mongodb|redis|rabbitmq|amqp))\]?(:\d+)?(/|$)",
    re.I,
)


def _is_local_db_url(value: str) -> bool:
    """A connection string to this machine or a docker-compose / CI service container.

    Its password only opens a throwaway database that does not exist outside the
    developer's laptop or the CI runner, so it is not a leaked production credential."""
    return bool(LOCAL_DB_HOST.search("@" + value.rsplit("@", 1)[-1]))


def _is_test_path(path: str) -> bool:
    p = path.lower()
    return any(s in p for s in ("test", "spec", "fixture", "mock", "example", "sample", "docs/"))


SecretScorer = Callable[[str, str, str], float]


SECRET_NAME = re.compile(
    r"(?i)(secret|token|passw|pwd|api_?key|private|credential|auth|signing|salt)"
)
TEST_CONTEXT = re.compile(r"(?i)(test|mock|fake|dummy|example|sample|fixture|describe\(|it\()")


def secret_features(name: str, value: str, context: str) -> dict[str, float]:
    """Features of a candidate name=value pair, shared by training (ml/) and serving."""
    return {
        "entropy": min(entropy(value), 6.0) / 6.0,
        "length": min(len(value), 80) / 80,
        "has_digit": float(bool(re.search(r"\d", value))),
        "has_upper": float(bool(re.search(r"[A-Z]", value))),
        "has_symbol": float(bool(re.search(r"[^A-Za-z0-9]", value))),
        "plain_words": float(bool(re.fullmatch(r"[a-z]+([_ -][a-z]+)*", value))),
        "placeholder": float(bool(PLACEHOLDER.search(value))),
        "secret_name": float(bool(SECRET_NAME.search(name))),
        "public_name": float(bool(PUBLIC_ENV_PREFIX.match(name.upper()))),
        "test_context": float(bool(TEST_CONTEXT.search(context))),
        "url_like": float(value.startswith(("http://", "https://", "/"))),
        "hex_only": float(bool(re.fullmatch(r"[0-9a-fA-F]+", value))),
    }


@lru_cache
def _secret_model(path: str | None) -> dict | None:
    if not path or not os.path.isfile(path):
        return None
    with open(path) as fh:
        return json.load(fh)


def trained_score(model: dict, name: str, value: str, context: str) -> float:
    feats = secret_features(name, value, context)
    z = model.get("bias", 0.0) + sum(model["weights"].get(k, 0.0) * v for k, v in feats.items())
    return 1 / (1 + math.exp(-z))


def heuristic_score(name: str, value: str, context: str) -> float:
    """Probability that a generic name=value pair is a real secret.

    When SECRET_MODEL_PATH points to a model trained by ml/secrets (a logistic
    model distilled from an LLM labeller), that model decides instead.
    """
    model = _secret_model(model_path("secret"))
    if model is not None:
        return trained_score(model, name, value, context)
    if PLACEHOLDER.search(value) or value.lower() in {"true", "false", "none", "null"}:
        return 0.05
    if re.fullmatch(r"[a-z]+([_-][a-z]+)*", value):  # plain words: an identifier, not a secret
        return 0.1
    ent = entropy(value)
    score = 0.2 + min(ent, 5.0) / 5.0 * 0.6
    if len(value) >= 20:
        score += 0.1
    if re.search(r"\d", value) and re.search(r"[A-Za-z]", value):
        score += 0.1
    return min(score, 0.99)


ENV_SECRET_NAME = re.compile(
    r"(?i)(secret|token|passw|pwd|private|api_?key|access_?key|credential|auth|dsn|"
    r"database_url|db_url|conn(ection)?_?str)"
)


# A whole env value that only stands in for a secret: the app cannot run with it as is.
ENV_PLACEHOLDER = re.compile(
    r"(?i)change[_-]?(this|me)|placeholder|dummy|redacted|your[_-]?[\w-]*|x{3,}|\*+|<[^>]*>"
    r"|\.\.\.|todo|tbd|none|null|true|false"
)
# Settings that name where or which, not a secret (NEXTAUTH_URL, AUTH0_DOMAIN).
ENV_SETTING_SUFFIX = re.compile(
    r"(?i)_(url|uri|domain|host|port|id|issuer|audience|region|enabled)$"
)
DB_URL_NAME = re.compile(r"(?i)(database|db)_?(url|uri)$")


def _env_values(text: str) -> tuple[list[str], bool]:
    """The keys of an env file that hold a real-looking secret, and whether it holds any
    value at all. Public (browser) keys and placeholders are not secrets."""
    secret_keys, has_values = [], False
    for ln in text.splitlines():
        if "=" not in ln or ln.lstrip().startswith("#"):
            continue
        key, value = ln.split("=", 1)
        key = key.replace("export ", "").strip()
        value = value.strip().strip("'\"")
        if not value:
            continue
        has_values = True
        if (
            ENV_SECRET_NAME.search(key)
            and (DB_URL_NAME.search(key) or not ENV_SETTING_SUFFIX.search(key))
            and not PUBLIC_ENV_PREFIX.match(key)
            and not ENV_PLACEHOLDER.fullmatch(value)
            and "${" not in value  # filled in from another variable
        ):
            secret_keys.append(key)
    return secret_keys, has_values


def scan_secrets(repo: Repo, scorer: SecretScorer = heuristic_score) -> list[Finding]:
    findings: list[Finding] = []
    seen: set[tuple[str, str]] = set()

    def add(f: Finding, value: str) -> None:
        key = (f.file or "", value)
        if key not in seen:
            seen.add(key)
            findings.append(f)

    for path, text in repo.files.items():
        name = path.rsplit("/", 1)[-1]
        is_env = name.startswith(".env")
        if is_env and not name.endswith((".example", ".sample", ".template")):
            secret_keys, has_values = _env_values(text)
            if secret_keys:
                findings.append(
                    Finding(
                        "env-file-committed",
                        "security",
                        "high",
                        "Environment file with secrets committed to the repository",
                        f"{path} holds values for {', '.join(secret_keys[:5])}. Anyone with "
                        "access to the code can read them.",
                        "Delete the file from git, add .env* to .gitignore, rotate every value it held, "
                        "and keep a .env.example with empty values instead.",
                        file=path,
                        cwe="CWE-538",
                    )
                )
            elif has_values:
                findings.append(
                    Finding(
                        "env-file-settings",
                        "security",
                        "low",
                        "Environment file committed (settings and placeholders only)",
                        f"{path} holds no real secrets, only settings and placeholder values. "
                        "A real secret added to it later would be committed too.",
                        "Rename it to .env.example and add .env to .gitignore.",
                        file=path,
                        cwe="CWE-538",
                        confidence=0.5,
                    )
                )

        client = is_client_file(path, text)
        test_path = _is_test_path(path)

        for rule_id, label, pattern, severity in KNOWN_KEYS:
            for m in pattern.finditer(text):
                value = m.group("s")
                if KNOWN_PLACEHOLDER.search(value):
                    continue
                if rule_id == "db-url-password" and _placeholder_db_url(value):
                    continue
                sev = "medium" if test_path and severity in ("critical", "high") else severity
                if rule_id == "db-url-password" and _is_local_db_url(value):
                    add(
                        Finding(
                            "secret-db-url-local",
                            "security",
                            "info",  # fine where it is: shown, but never scored or prioritised
                            "Local test database password in code",
                            "A database password is written into the code, but the address points at "
                            "this machine or a CI/docker service container, so it only opens a "
                            "throwaway database.",
                            "Fine for local development and CI. Make sure production reads its "
                            "DATABASE_URL from an environment variable and never reuses this password.",
                            file=path,
                            line=line_of(text, m.start()),
                            evidence=redact(value),
                            cwe="CWE-798",
                            confidence=0.9,
                        ),
                        value,
                    )
                    continue
                where = (
                    "browser code, so every visitor can read it" if client else "the source code"
                )
                add(
                    Finding(
                        f"secret-{rule_id}",
                        "security",
                        sev,
                        f"{label} in {'client' if client else 'source'} code",
                        f"A {label.lower()} is written into {where}.",
                        "Revoke this key now, then load it from an environment variable on the server. "
                        "Never ship secret keys to the browser.",
                        file=path,
                        line=line_of(text, m.start()),
                        evidence=redact(value),
                        cwe="CWE-798",
                        confidence=0.95,
                    ),
                    value,
                )

        for m in SUPABASE_JWT.finditer(text):
            value = m.group("s")
            if _is_supabase_service_role(value):
                add(
                    Finding(
                        "secret-supabase-service-role",
                        "security",
                        "critical",
                        "Supabase service_role key in code",
                        "The service_role key bypasses all row-level security. "
                        + (
                            "It is in browser code, so anyone can read and write every table."
                            if client
                            else "Anyone with the code has full database access."
                        ),
                        "Rotate the key in Supabase, keep it only on the server, and use the anon key in the browser.",
                        file=path,
                        line=line_of(text, m.start()),
                        evidence=redact(value),
                        cwe="CWE-798",
                        confidence=0.99,
                    ),
                    value,
                )

        for m in GENERIC_ASSIGN.finditer(text):
            value, var = m.group("s"), m.group("name")
            context = text[max(0, m.start() - 80) : m.end() + 40]
            score = scorer(var, value, context)
            if score < 0.6:
                continue
            public_var = bool(PUBLIC_ENV_PREFIX.match(var.upper()))
            sev = "high" if (client or public_var) else "medium"
            if test_path:
                sev = "low"
            add(
                Finding(
                    "secret-generic",
                    "security",
                    sev,
                    f"Hard-coded secret in `{var}`",
                    "A value that looks like a password, token or key is written directly in the code"
                    + (" that runs in the browser." if client else "."),
                    "Move it to an environment variable on the server and rotate the old value.",
                    file=path,
                    line=line_of(text, m.start()),
                    evidence=redact(value),
                    cwe="CWE-798",
                    confidence=round(score, 2),
                ),
                value,
            )

        # Secret-looking variables exposed to the browser through public env prefixes.
        if is_env or name in ("next.config.js", "vite.config.ts", "vite.config.js"):
            for m in re.finditer(
                r"\b((?:NEXT_PUBLIC_|VITE_|REACT_APP_|EXPO_PUBLIC_)[A-Z0-9_]*(SECRET|SERVICE_ROLE|PRIVATE|PASSWORD)[A-Z0-9_]*)",
                text,
            ):
                add(
                    Finding(
                        "secret-public-env",
                        "security",
                        "high",
                        f"Secret exposed through public variable {m.group(1)}",
                        "Variables with this prefix are copied into the browser bundle at build time.",
                        "Rename it without the public prefix and read it only in server code.",
                        file=path,
                        line=line_of(text, m.start()),
                        cwe="CWE-200",
                        confidence=0.85,
                    ),
                    m.group(1),
                )
    return findings
