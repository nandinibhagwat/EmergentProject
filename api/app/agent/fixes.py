"""Fix agent: writes a code change for the most important issues and proves it with a
re-scan.

Each proposed fix is a list of edits (an exact snippet to find and its
replacement). The edits are applied to an in-memory copy of the repository, the
static scanners run again on that copy, and the agent hears straight away whether
the issue is gone and whether anything new and serious appeared, so it can try
again. Nothing is written to the user's repository and no code is executed.
"""

import difflib
import json
import re
from dataclasses import dataclass, field

from app.agent.loop import (
    MASK,
    READ_TOOLS,
    UNTRUSTED,
    LoopStats,
    RepoTools,
    mask_secrets,
    run_loop,
    scanned_app,
)
from app.agent.patchcheck import check_patch
from app.analysis.model import Finding
from app.analysis.repo import Repo

MAX_ATTEMPTS = 2

SYSTEM = f"""You are the fix engineer. You get the most important issues found in the app. \
For each one:
1. Read the code around it and anything it depends on.
2. Call propose_fix with the smallest change that removes the problem without \
breaking the feature: a list of edits, each an exact snippet copied from the file \
(enough lines to be unique) and its replacement. A snippet may contain [masked] where \
a secret was hidden; it stands for the hidden value.

Rules for the change:
- It must be finished, working code: valid syntax, the file's own indentation and \
style, every name defined, every import used. No notes to yourself, no TODOs, no \
"rest of the code" comments.
- When you move code into a new function, call the new function from the old place \
and remove the old copy. Do not leave unused helpers.
- Never write a secret value, not even a default or an example. Read it from an \
environment variable with no fallback, and stop with a clear error at startup when \
it is missing (Python: os.environ["NAME"] or raise; Node: throw if \
process.env.NAME is unset).
- Only change what the issue needs; do not rename or reformat unrelated code.
- For a complex function, the issue gives the complexity limit and how it is counted. \
Aim well below the limit, and keep each new helper below it too; the re-scan tells \
you the measured number.

3. The tool checks the code (syntax, undefined names, unused functions, leftover \
notes), applies your edits to a copy and re-runs the scanner. If it rejects the \
change, read its note and try once more. A rejected change is never shown to the user.

When every issue has a fix (or you have explained in one sentence why one cannot be \
fixed in code), reply with one sentence and stop. {UNTRUSTED}"""

TOOLS = READ_TOOLS + [
    {
        "name": "propose_fix",
        "description": (
            "Propose a code change for one issue; it is applied to a copy, then re-scanned."
        ),
        "strict": True,
        "input_schema": {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "issue_id": {"type": "integer"},
                "summary": {"type": "string", "description": "One or two sentences: what changes."},
                "edits": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "additionalProperties": False,
                        "properties": {
                            "file": {"type": "string"},
                            "find": {"type": "string"},
                            "replace": {"type": "string"},
                        },
                        "required": ["file", "find", "replace"],
                    },
                },
            },
            "required": ["issue_id", "summary", "edits"],
        },
    },
]


@dataclass
class FixResult:
    fixes: dict[int, dict] = field(default_factory=dict)
    # issue -> why its last proposal failed the code check (only when no fix was kept)
    rejected: dict[int, str] = field(default_factory=dict)
    stats: LoopStats = field(default_factory=LoopStats)


def _locate(original: str, find: str) -> tuple[int, int] | None:
    """Where `find` (which may hold [masked] placeholders) occurs exactly once."""
    pattern = ".+?".join(re.escape(part) for part in find.split(MASK))
    matches = list(re.finditer(pattern, original, flags=re.S))
    if len(matches) != 1:
        return None
    return matches[0].span()


def apply_edits(repo: Repo, edits: list[dict]) -> tuple[dict[str, str], str | None]:
    """Apply edits to copies of the files. Returns the changed files, or an error."""
    changed: dict[str, str] = {}
    for e in edits:
        path, find, replace = e.get("file"), e.get("find") or "", e.get("replace") or ""
        if path not in repo.files:
            return {}, f"No file named {path}."
        if MASK in replace:
            return (
                {},
                "The replacement must not contain [masked]; read secrets from the environment.",
            )
        if not find.strip():
            return {}, "Each edit needs a snippet to find."
        text = changed.get(path, repo.files[path])
        span = _locate(text, find)
        if span is None:
            return (
                {},
                f"The snippet to find in {path} must appear exactly once; copy it from read_file.",
            )
        changed[path] = text[: span[0]] + replace + text[span[1] :]
    return changed, None


def unified_diff(repo: Repo, changed: dict[str, str]) -> str:
    """A unified diff of the change, with secrets masked on both sides."""
    out = []
    for path, new in changed.items():
        old = mask_secrets(path, repo.files[path]).splitlines(keepends=True)
        new_lines = mask_secrets(path, new).splitlines(keepends=True)
        out.extend(difflib.unified_diff(old, new_lines, f"a/{path}", f"b/{path}", n=2))
    return "".join(out)[:12000]


def _serious(findings: list[Finding]) -> set[tuple[str, str | None]]:
    return {(f.rule_id, f.file) for f in findings if f.severity in ("critical", "high")}


def verify(repo: Repo, changed: dict[str, str], target: Finding) -> tuple[bool | None, str]:
    """Re-scan the patched copy: is the issue gone, and did nothing new and serious appear?"""
    from app.analysis.pipeline import run_static

    patched = Repo(files={**repo.files, **changed}, root=repo.root)
    before = run_static(repo).findings
    after = run_static(patched).findings
    new_serious = _serious(after) - _serious(before)
    if new_serious:
        rules = ", ".join(sorted(r for r, _ in new_serious))
        return False, f"The change introduces new serious findings: {rules}."
    if target.rule_id == "agent-found":
        return (
            None,
            "Applied cleanly; this issue came from the agent, so the rules cannot re-check it.",
        )
    if target.rule_id == "complex-function":
        return _verify_complexity(repo, changed, target)
    still = [f for f in after if f.rule_id == target.rule_id and f.file == target.file]
    was = [f for f in before if f.rule_id == target.rule_id and f.file == target.file]
    if len(still) >= len(was):
        return False, f"The re-scan still finds '{target.title}' in {target.file}."
    return True, "Re-scan passed: the issue is gone and nothing new and serious appeared."


def _measure_note(f: Finding) -> dict:
    """For complexity issues: the limit to reach and how it is counted."""
    if f.rule_id != "complex-function" or not f.file:
        return {}
    from app.analysis.quality import COMPLEXITY_RULE, complexity_limit

    return {
        "target": (
            f"Get the function to complexity {complexity_limit(f.file)} or less; every helper "
            f"you add must stay under it too. {COMPLEXITY_RULE}"
        )
    }


def _verify_complexity(repo: Repo, changed: dict[str, str], target: Finding) -> tuple[bool, str]:
    """Measure the function itself (and any function the change adds) against the limit."""
    from app.analysis.quality import COMPLEXITY_RULE, complexity_limit, function_complexity

    m = re.search(r"`([^`]+)`", target.title)
    name, path = (m.group(1) if m else ""), target.file or ""
    limit = complexity_limit(path)
    text = changed.get(path, repo.files.get(path, ""))
    before = function_complexity(path, repo.files.get(path, ""))
    after = function_complexity(path, text)
    too_high = {
        fn: c
        for p, t in changed.items()
        for fn, c in function_complexity(p, t).items()
        if c > complexity_limit(p) and c != function_complexity(p, repo.files[p]).get(fn)
    }
    if name in after and after[name] > limit:
        return False, (
            f"`{name}` now has complexity {after[name]} (was {before.get(name, '?')}); it must be "
            f"{limit} or less. {COMPLEXITY_RULE} Move more of its branches into helpers, "
            "or replace chains of conditions with a lookup table."
        )
    if too_high:
        worst = ", ".join(f"`{fn}` ({c})" for fn, c in sorted(too_high.items()))
        return False, f"New or changed functions are over the limit of {limit}: {worst}."
    now = after.get(name)
    return True, (
        f"Re-scan passed: `{name}` complexity {before.get(name, '?')} -> "
        f"{now if now is not None else 'removed'} (limit {limit}), nothing new and serious."
    )


def run_fixes(
    client,
    repo: Repo,
    findings: list[Finding],
    targets: list[int],
    model: str = "claude-opus-5-5",
    effort: str = "high",
    max_turns: int = 30,
    time_budget_s: float = 180,
    fallbacks: bool = True,
    project: str = "the app",
    limit: int = 3,
) -> FixResult:
    """Fix the first `limit` targets that point at a file (in priority order)."""
    tools = RepoTools(repo)
    result = FixResult()
    targets = [
        i for i in targets if findings[i].file in repo.files and findings[i].severity != "info"
    ][:limit]
    if not targets:
        return result
    attempts: dict[int, int] = {}
    history: dict[int, list[str]] = {}  # what the checks said about each attempt

    def handle(name: str, args: dict) -> tuple[str, bool]:
        out = tools.dispatch(name, args)
        if out is not None:
            return out, False
        if name != "propose_fix":
            return f"Unknown tool {name}.", True
        iid = args.get("issue_id")
        if iid not in targets:
            return f"issue_id {iid} is not one of the issues.", True
        if result.fixes.get(iid, {}).get("verified") is True:
            return "This issue already has a verified fix.", True
        attempts[iid] = attempts.get(iid, 0) + 1
        if attempts[iid] > MAX_ATTEMPTS:
            return f"No more attempts for issue {iid}.", True
        changed, error = apply_edits(repo, args.get("edits") or [])
        if error:
            return f"Not applied: {error}", True
        changed = {p: t for p, t in changed.items() if t != repo.files[p]}
        diff = unified_diff(repo, changed)
        history.setdefault(iid, [])
        if not changed or not diff.strip():
            history[iid].append("The change did not alter any code.")
            result.rejected[iid] = "the change did not alter any code"
            return (
                "Rejected: the edits change nothing. Change the code that causes the issue, or "
                "say in one sentence why it cannot be fixed in code.",
                True,
            )
        problems = check_patch(repo, changed)
        if problems:
            history[iid].append("Code check failed: " + " ".join(problems)[:300])
            result.rejected[iid] = " ".join(problems)[:400]
            left = MAX_ATTEMPTS - attempts[iid]
            return (
                "Rejected, the code check failed: "
                + " ".join(problems)
                + (f" Fix it and propose again ({left} attempt left)." if left else ""),
                True,
            )
        result.rejected.pop(iid, None)
        verified, note = verify(repo, changed, findings[iid])
        history[iid].append(note)
        result.fixes[iid] = {
            "summary": str(args.get("summary") or "").strip()[:500],
            "diff": diff,
            "files": sorted(changed),
            "verified": verified,
            "check": note,
            "attempts": attempts[iid],
            "history": list(history[iid]),
        }
        return note, verified is False

    briefs = [
        {
            "issue_id": i,
            "severity": findings[i].severity,
            "title": findings[i].title,
            "where": f"{findings[i].file}:{findings[i].line}",
            "detail": findings[i].detail,
            "suggested_fix": findings[i].fix,
            **_measure_note(findings[i]),
        }
        for i in targets
    ]
    result.stats = run_loop(
        client,
        model=model,
        effort=effort,
        system=scanned_app(project) + "\n\n" + SYSTEM,
        tools=TOOLS,
        first_message="Issues to fix, most important first:\n" + json.dumps(briefs, indent=1),
        handle_tool=handle,
        finished=lambda: all(
            (i in result.fixes and result.fixes[i]["verified"] is not False)
            or attempts.get(i, 0) >= MAX_ATTEMPTS
            for i in targets
        ),
        max_turns=max_turns,
        time_budget_s=time_budget_s,
        fallbacks=fallbacks,
    )
    for iid in list(result.rejected):
        if iid in result.fixes:  # an earlier attempt passed the checks: keep that one
            del result.rejected[iid]
    return result
