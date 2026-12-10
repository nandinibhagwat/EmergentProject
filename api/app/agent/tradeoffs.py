"""What a fix costs: the tradeoffs shown next to every fix and again before it is applied.

Two sources, kept apart so the reader knows which is which:
- checks: facts read from the change itself (new environment variables, dependency or
  database files touched, a secret that must be rotated, how big the change is);
- agent: what the fix engineer says might break, which behaviour changes, and the risk.

The risk shown is never lower than the checks imply: a change that needs a new
setting, touches dependencies or a migration is at least medium.
"""

import difflib
import hashlib
import json
import re

RISKS = ("low", "medium", "high")
LABELS = {
    "config": "Needs config",
    "breaks": "Might break",
    "behaviour": "Behaviour change",
    "migration": "One-off step",
    "performance": "Performance",
    "compat": "Dependencies",
}

# Part of the propose_fix tool schema (strict: every property is required).
SCHEMA = {
    "type": "object",
    "additionalProperties": False,
    "description": (
        "Honest costs of this change for whoever ships it, specific to this code. "
        "Empty lists when there is nothing to say."
    ),
    "properties": {
        "risk": {
            "type": "string",
            "enum": list(RISKS),
            "description": "How likely the change is to break something once deployed.",
        },
        "effort": {
            "type": "string",
            "description": "What applying it takes, e.g. 'Merge and redeploy, about 10 minutes'.",
        },
        "might_break": {
            "type": "array",
            "items": {"type": "string"},
            "description": "Callers, clients or features that could stop working, and why.",
        },
        "behaviour_changes": {
            "type": "array",
            "items": {"type": "string"},
            "description": "What users or API clients will see differently.",
        },
        "config_needed": {
            "type": "array",
            "items": {"type": "string"},
            "description": "Environment variables or settings that must exist before deploying.",
        },
        "migration_steps": {
            "type": "array",
            "items": {"type": "string"},
            "description": "One-off steps: key rotation, data migration, cache flush...",
        },
        "performance": {
            "type": "string",
            "description": "Speed, memory or compatibility impact, or empty if none.",
        },
    },
    "required": [
        "risk",
        "effort",
        "might_break",
        "behaviour_changes",
        "config_needed",
        "migration_steps",
        "performance",
    ],
}

PROMPT = """In tradeoffs, tell whoever ships the fix what it costs, specific to this code: \
which callers or clients might break, what users will see differently (for example \
"requests without a token now get 401"), every environment variable that must be set \
before deploying and what happens if it is not (for example "the server refuses to \
start without JWT_SECRET"), one-off steps such as rotating a key, any speed or \
compatibility impact, the effort to ship it, and a risk of low, medium or high. Do not \
pad: leave a list empty when there is nothing real to say."""

ENV_READ = re.compile(
    r"os\.environ\[\s*['\"]([A-Z][A-Z0-9_]*)['\"]|os\.environ\.get\(\s*['\"]([A-Z][A-Z0-9_]*)['\"]"
    r"|os\.getenv\(\s*['\"]([A-Z][A-Z0-9_]*)['\"]|process\.env\.([A-Z][A-Z0-9_]*)"
    r"|process\.env\[\s*['\"]([A-Z][A-Z0-9_]*)['\"]|import\.meta\.env\.([A-Z][A-Z0-9_]*)"
    r"|Deno\.env\.get\(\s*['\"]([A-Z][A-Z0-9_]*)['\"]"
)
ENV_TEMPLATE = re.compile(
    r"(^|/)(\.env\.(example|sample|template|dist)|example\.env|env\.example)$"
)
MANIFESTS = re.compile(
    r"(^|/)(package\.json|package-lock\.json|yarn\.lock|pnpm-lock\.yaml|requirements[^/]*\.txt"
    r"|pyproject\.toml|poetry\.lock|Pipfile(\.lock)?|go\.(mod|sum)|Gemfile(\.lock)?|Cargo\.toml)$"
)
MIGRATIONS = re.compile(
    r"(^|/)(migrations?|alembic|prisma|supabase/migrations)/|\.sql$|schema\.prisma$"
)


def _env_names(text: str) -> set[str]:
    return {next(g for g in m.groups() if g) for m in ENV_READ.finditer(text)}


def _clean(items, limit: int = 6) -> list[str]:
    out = []
    for x in items if isinstance(items, list) else []:
        s = " ".join(str(x).split())[:300]
        if s and s.lower() not in ("none", "n/a", "nothing", "-") and s not in out:
            out.append(s)
    return out[:limit]


def _size(old: dict[str, str], changed: dict[str, str]) -> tuple[int, int]:
    added = removed = 0
    for path, new in changed.items():
        for line in difflib.unified_diff(old.get(path, "").splitlines(), new.splitlines(), n=0):
            if line.startswith("+") and not line.startswith("+++"):
                added += 1
            elif line.startswith("-") and not line.startswith("---"):
                removed += 1
    return added, removed


def _checks(old: dict[str, str], changed: dict[str, str], follow_up: str | None) -> list[dict]:
    """Facts about the change that need no model to see."""
    items = []
    new_env: set[str] = set()
    for path, text in changed.items():
        if not ENV_TEMPLATE.search(path):
            new_env |= _env_names(text) - _env_names(old.get(path, ""))
    for name in sorted(new_env):
        items.append(
            {
                "kind": "config",
                "text": f"The code now reads {name}. Set it in every environment (local, "
                "preview, production) before this ships; without it the app can fail to "
                "start or this feature will error.",
            }
        )
    for path in sorted(p for p in changed if MANIFESTS.search(p)):
        items.append(
            {
                "kind": "compat",
                "text": f"Changes {path}: reinstall dependencies, update the lockfile and "
                "redeploy; check that nothing else relied on the old versions.",
            }
        )
    for path in sorted(p for p in changed if MIGRATIONS.search(p)):
        items.append(
            {
                "kind": "migration",
                "text": f"Touches the database schema ({path}): run the migration on each "
                "database and take a backup first.",
            }
        )
    if follow_up:
        items.append({"kind": "migration", "text": follow_up})
    return items


def build(
    old: dict[str, str],
    changed: dict[str, str],
    proposed: dict | None,
    follow_up: str | None = None,
    verified: bool | None = True,
) -> dict:
    """The tradeoffs of one fix: what the checks found plus what the agent said."""
    p = proposed if isinstance(proposed, dict) else {}
    checks = _checks(old, changed, follow_up)
    agent = []
    for kind, key in (
        ("breaks", "might_break"),
        ("behaviour", "behaviour_changes"),
        ("config", "config_needed"),
        ("migration", "migration_steps"),
    ):
        agent += [{"kind": kind, "text": t} for t in _clean(p.get(key))]
    perf = _clean([p.get("performance")], 1)
    agent += [{"kind": "performance", "text": t} for t in perf]
    known = {i["text"] for i in checks}
    items = [{**i, "by": "check"} for i in checks] + [
        {**i, "by": "agent"} for i in agent if i["text"] not in known
    ]

    added, removed = _size(old, changed)
    risk = p.get("risk") if p.get("risk") in RISKS else None
    floor = "low"
    if any(i["kind"] in ("config", "compat", "migration") for i in checks) or verified is None:
        floor = "medium"
    if added + removed > 80:
        floor = "medium"
    risk_by = "agent" if risk else "check"
    if risk is None or RISKS.index(risk) < RISKS.index(floor):
        risk = floor
        if p.get("risk") in RISKS:
            risk_by = "check"  # raised above what the agent said
    files = len(changed)
    size = f"{files} file{'s' if files != 1 else ''}, +{added} / -{removed} lines"
    effort = " ".join(str(p.get("effort") or "").split())[:200]
    return {
        "risk": risk,
        "risk_by": risk_by,
        "effort": effort
        or (
            "Small: review and merge"
            if added + removed <= 20
            else "Review the change carefully before merging"
        ),
        "size": size,
        "items": items[:14],
        "from_agent": bool(p),
    }


def approval_key(fix: dict) -> str:
    """Names the exact change and tradeoffs a person approves; any change to either
    gives a new key, so an approval never carries over to something not shown."""
    blob = json.dumps(
        {"diff": fix.get("diff"), "edits": fix.get("edits"), "tradeoffs": fix.get("tradeoffs")},
        sort_keys=True,
    )
    return hashlib.sha256(blob.encode()).hexdigest()[:32]
