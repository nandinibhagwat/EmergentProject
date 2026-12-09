"""Database access rules: Supabase row-level security and Firebase security rules.

Open Supabase tables were the most common critical issue in published scans of
AI-built apps: the anon key is public by design, so any table without RLS is
readable and writable by anyone.
"""

import re

from app.analysis.model import Finding
from app.analysis.repo import Repo, line_of

CREATE_TABLE = re.compile(
    r"(?i)create\s+table\s+(if\s+not\s+exists\s+)?(?P<name>(\"?[\w]+\"?\.)?\"?[\w]+\"?)"
)
ENABLE_RLS = re.compile(
    r"(?i)alter\s+table\s+(only\s+)?(?P<name>(\"?[\w]+\"?\.)?\"?[\w]+\"?)\s+enable\s+row\s+level\s+security"
)
PERMISSIVE_POLICY = re.compile(
    r"(?i)create\s+policy\s+[^;]*?\bon\s+(?P<name>(\"?[\w]+\"?\.)?\"?[\w]+\"?)[^;]*?(using|with\s+check)\s*\(\s*true\s*\)"
)


SENSITIVE_TABLE = re.compile(
    r"(?i)(user|profile|order|payment|invoice|message|account|customer|token|secret|session|address|"
    r"card|billing|subscription|admin|member|employee|patient|booking)"
)
SELECT_ONLY = re.compile(r"(?i)\bfor\s+select\b")


def _norm(name: str) -> str:
    name = name.replace('"', "").lower()
    return name.split(".", 1)[1] if name.startswith("public.") else name


def _uses_supabase(repo: Repo) -> bool:
    return any("supabase" in p.lower() for p in repo.files) or any(
        "@supabase/supabase-js" in t or "createClient(" in t and "supabase" in t
        for _, t in repo.iter(".js", ".ts", ".jsx", ".tsx", ".json")
    )


def check_supabase(repo: Repo) -> list[Finding]:
    findings: list[Finding] = []
    sql_files = list(repo.iter(".sql"))
    if not sql_files:
        if _uses_supabase(repo):
            findings.append(
                Finding(
                    "supabase-no-migrations",
                    "security",
                    "medium",
                    "Supabase is used but no SQL migrations are in the repo",
                    "Row-level security cannot be verified from the code. Tables created in the dashboard are "
                    "often left without RLS.",
                    "Export your schema to supabase/migrations and enable RLS on every table.",
                    confidence=0.5,
                )
            )
        return findings

    created: dict[str, tuple[str, int]] = {}
    enabled: set[str] = set()
    for path, text in sql_files:
        for m in CREATE_TABLE.finditer(text):
            name = _norm(m.group("name"))
            if not name.startswith(("auth.", "storage.")):
                created.setdefault(name, (path, line_of(text, m.start())))
        enabled |= {_norm(m.group("name")) for m in ENABLE_RLS.finditer(text)}
        for m in PERMISSIVE_POLICY.finditer(text):
            table = _norm(m.group("name"))
            public_read = SELECT_ONLY.search(m.group(0)) and not SENSITIVE_TABLE.search(table)
            findings.append(
                Finding(
                    "rls-policy-true",
                    "security",
                    "low" if public_read else "high",
                    f"Table {table} is readable by everyone"
                    if public_read
                    else f"Policy on {table} allows every row to everyone",
                    "Anyone with the public anon key can read every row. That is fine for public catalog "
                    "data, but make sure no private columns live in this table."
                    if public_read
                    else "A policy of USING (true) or WITH CHECK (true) gives the same access as no RLS at all.",
                    "Keep private fields in a separate table with its own policy."
                    if public_read
                    else "Restrict the policy, e.g. USING (auth.uid() = user_id).",
                    file=path,
                    line=line_of(text, m.start()),
                    cwe="CWE-284",
                    confidence=0.6 if public_read else 0.85,
                )
            )
    if not _uses_supabase(repo) and not enabled:
        return findings  # plain Postgres app without RLS is a design choice, not a leak
    for table, (path, line) in created.items():
        if table not in enabled:
            findings.append(
                Finding(
                    "rls-disabled",
                    "security",
                    "critical",
                    f"Table {table} has no row-level security",
                    "With Supabase the anon key ships in the browser, so anyone can read and change every row "
                    "of this table.",
                    f"Run: ALTER TABLE {table} ENABLE ROW LEVEL SECURITY; then add policies for who may see each row.",
                    file=path,
                    line=line,
                    cwe="CWE-284",
                    confidence=0.85,
                )
            )
    return findings


def check_firebase(repo: Repo) -> list[Finding]:
    findings = []
    for path in (
        repo.find("firestore.rules") + repo.find("database.rules.json") + repo.find("storage.rules")
    ):
        text = repo.files[path]
        for m in re.finditer(r"allow\s+(read|write|read\s*,\s*write)\s*(:\s*if\s+true|;)", text):
            findings.append(
                Finding(
                    "firebase-open-rules",
                    "security",
                    "critical",
                    f"Firebase rules in {path} allow {m.group(1)} to everyone",
                    "Anyone with the project id can access this data.",
                    "Require request.auth != null and match the user id, e.g. "
                    "allow read, write: if request.auth.uid == userId;",
                    file=path,
                    line=line_of(text, m.start()),
                    cwe="CWE-284",
                    confidence=0.9,
                )
            )
        if re.search(r'"\.(read|write)"\s*:\s*true', text):
            findings.append(
                Finding(
                    "firebase-open-rules",
                    "security",
                    "critical",
                    f"Realtime Database rules in {path} are open",
                    "Anyone can read or write the database.",
                    "Require auth in .read/.write rules.",
                    file=path,
                    cwe="CWE-284",
                    confidence=0.9,
                )
            )
    return findings
