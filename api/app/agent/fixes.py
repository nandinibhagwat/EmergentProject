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

from app.agent import tradeoffs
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
from app.agent.patchcheck import behaviour_problems, check_patch
from app.analysis.model import Finding
from app.analysis.repo import Repo

MAX_ATTEMPTS = 2
# A snippet that could not be placed changed no code, so it does not use up an attempt;
# this many such misses are forgiven per issue.
FREE_MISSES = 2
LOCATE_ERROR = "The snippet to find in"
BEHAVIOUR_NOTE = (
    "Every call the old code made still gets the same values. The code was checked, not run."
)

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
- If the code starts reading a new environment variable, add it to the project's \
env template (.env.example or similar) with an empty or <placeholder> value. Touch no \
other line of that file: comments and other settings stay exactly as they are.
- Lines shown with [masked] hide a value: copy such a line unchanged or leave it out of \
the edit. Never move [masked] to another line or write it as new text.
- Only change what the issue needs; do not rename or reformat unrelated code.
- A refactor must not change what the code does. Every call keeps receiving the same \
values (when you move code into a helper, pass the values it needs as parameters; \
never replace a variable with "" or None), error handling catches the same errors as \
before, and log and error messages keep the details they had.
- Update or remove comments that describe the code you changed, so none is left \
describing the old code (for example "hard-coded key" above a line that now reads \
an environment variable).
- For a complex function, the issue gives the complexity limit and how it is counted. \
Aim well below the limit, and keep each new helper below it too; the re-scan tells \
you the measured number.

3. The tool checks the code (syntax, undefined names, unused functions, leftover \
notes, calls whose arguments changed), applies your edits to a copy and re-runs \
the scanner. If it rejects the change, read its note and try once more. A rejected \
change is never shown to the user.

{tradeoffs.PROMPT}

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
                "tradeoffs": tradeoffs.SCHEMA,
            },
            "required": ["issue_id", "summary", "edits", "tradeoffs"],
        },
    },
]


@dataclass
class FixResult:
    fixes: dict[int, dict] = field(default_factory=dict)
    # issue -> why its last proposal failed the code check (only when no fix was kept)
    rejected: dict[int, str] = field(default_factory=dict)
    history: dict[int, list[str]] = field(default_factory=dict)  # attempts of rejected fixes
    stats: LoopStats = field(default_factory=LoopStats)


def _locate(original: str, find: str) -> re.Match | None:
    """Where `find` (which may hold [masked] placeholders) occurs exactly once."""
    parts = find.split(MASK)
    # A hidden value is one line long; at the end of the snippet it runs to the line end.
    pattern = "([^\n]+?)".join(re.escape(part) for part in parts)
    if len(parts) > 1 and parts[-1] == "":
        pattern += r"(?=\r?\n|$)"
    matches = list(re.finditer(pattern, original))
    if len(matches) != 1:
        return None
    return matches[0]


def _locate_error(path: str, original: str, find: str) -> str:
    """Why a snippet could not be placed, with line numbers the agent can act on."""
    parts = find.split(MASK)
    pattern = "([^\n]+?)".join(re.escape(part) for part in parts)
    starts = [original.count("\n", 0, m.start()) + 1 for m in re.finditer(pattern, original)]
    if len(starts) > 1:
        where = ", ".join(str(n) for n in starts[:6])
        return (
            f"{LOCATE_ERROR} {path} appears {len(starts)} times (lines {where}). Include more "
            "of the surrounding lines (for example the def line above) so it matches only once."
        )
    first = next((ln.strip() for ln in find.splitlines() if ln.strip()), "")
    near = [n for n, line in enumerate(original.splitlines(), 1) if first and first[:40] in line][
        :3
    ]
    hint = f" Its first line is at line {', '.join(map(str, near))}." if near else ""
    return (
        f"{LOCATE_ERROR} {path} was not found. Copy it exactly from read_file, indentation "
        f"included, and do not include the line numbers.{hint}"
    )


def _restore_masked_lines(find: str, original: str, replace: str) -> tuple[str | None, str]:
    """Put hidden values back, but only on lines copied unchanged from the snippet.

    A line of the replacement that contains [masked] must be one of the snippet's own
    masked lines, word for word; it then gets its original text back. Anything else
    (a mask moved to another line, a changed masked line, a new one) is refused, so a
    hidden value can never land somewhere new or replace other text."""
    find_lines, orig_lines = find.split("\n"), original.split("\n")
    if len(find_lines) != len(orig_lines):
        return None, "A hidden value spans lines; copy the snippet again from read_file."
    restore = {f: o for f, o in zip(find_lines, orig_lines, strict=True) if MASK in f}
    out = []
    for line in replace.split("\n"):
        if MASK not in line:
            out.append(line)
        elif line in restore:
            out.append(restore[line])
        else:
            return None, (
                f"The replacement line '{line.strip()[:80]}' holds [masked] but is not copied "
                "unchanged from the snippet. Keep masked lines exactly as they are, or leave "
                "them out of the edit; never move [masked] to another line."
            )
    return "\n".join(out), ""


def apply_edits(repo: Repo, edits: list[dict]) -> tuple[dict[str, str], str | None]:
    """Apply edits to copies of the files. Returns the changed files, or an error."""
    changed: dict[str, str] = {}
    for e in edits:
        path, find, replace = e.get("file"), e.get("find") or "", e.get("replace") or ""
        if path not in repo.files:
            return {}, f"No file named {path}."
        if not find.strip():
            return {}, "Each edit needs a snippet to find."
        text = changed.get(path, repo.files[path])
        match = _locate(text, find)
        if match is None:
            return {}, _locate_error(path, text, find)
        if MASK in replace:
            replace, error = _restore_masked_lines(find, match.group(0), replace)
            if replace is None:
                return {}, error
        changed[path] = text[: match.start()] + replace + text[match.end() :]
    for path, new in changed.items():
        if MASK in new and MASK not in repo.files[path]:  # last line of defence
            return {}, f"The change would write the text [masked] into {path}."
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


ENV_TEMPLATES = re.compile(
    r"(^|/)(\.env\.(example|sample|template|dist)|example\.env|env\.example)$"
)
ENV_READ = re.compile(
    r"os\.environ\[\s*['\"]([A-Z][A-Z0-9_]*)['\"]|os\.environ\.get\(\s*['\"]([A-Z][A-Z0-9_]*)['\"]"
    r"|os\.getenv\(\s*['\"]([A-Z][A-Z0-9_]*)['\"]|process\.env\.([A-Z][A-Z0-9_]*)"
    r"|process\.env\[\s*['\"]([A-Z][A-Z0-9_]*)['\"]"
)


def _env_names(text: str) -> set[str]:
    return {next(g for g in m.groups() if g) for m in ENV_READ.finditer(text)}


def env_template_problems(repo: Repo, changed: dict[str, str]) -> list[str]:
    """Variables the change starts reading that the project's env template does not list."""
    templates = [p for p in repo.files if ENV_TEMPLATES.search(p)]
    if not templates:
        return []
    listed = set()
    for p in templates:
        listed |= set(
            re.findall(
                r"(?m)^\s*(?:export\s+)?([A-Z][A-Z0-9_]*)\s*=", changed.get(p, repo.files[p])
            )
        )
    new = set()
    for p, text in changed.items():
        new |= _env_names(text) - _env_names(repo.files.get(p, ""))
    missing = sorted(new - listed)
    if not missing:
        return []
    it = "it" if len(missing) == 1 else "them"
    return [
        f"The code now needs {', '.join(missing)}, which {templates[0]} does not list. Add "
        f"{it} there with an empty or <placeholder> value (e.g. {missing[0]}=) so whoever "
        f"deploys knows to set {it}."
    ]


IMPORT_LINE = re.compile(r"^\s*(import\s|from\s+\S+\s+import\s|(const|let|var)\s+.*=\s*require\()")
KEY_LINE = re.compile(r"^\s*(?:export\s+)?([A-Z][A-Z0-9_]*)\s*=")
SECRET_FIX_WINDOW = 12  # lines around the finding a secret fix may change


def _changed_spans(old: str, new: str):
    """(first old line, last old line, removed lines, added lines) for each change."""
    a, b = old.splitlines(), new.splitlines()
    for tag, i1, i2, j1, j2 in difflib.SequenceMatcher(a=a, b=b, autojunk=False).get_opcodes():
        if tag != "equal":
            yield i1 + 1, max(i1 + 1, i2), a[i1:i2], b[j1:j2]


def scope_problems(repo: Repo, changed: dict[str, str], target: Finding) -> list[str]:
    """Changes outside what the issue needs: lines of an env template other than the
    variables the code now reads, and, for a secret, code far from the finding."""
    from app.analysis.explain import family

    problems = []
    needed = set()
    for p, text in changed.items():
        if not ENV_TEMPLATES.search(p):
            needed |= _env_names(text)
    for p, new in changed.items():
        if not ENV_TEMPLATES.search(p):
            continue
        for _start, _end, removed, added in _changed_spans(repo.files[p], new):
            for line in removed + added:
                if not line.strip():
                    continue
                m = KEY_LINE.match(line)
                if not m or m.group(1) not in needed:
                    problems.append(
                        f"{p}: the change touches a line the fix does not need: "
                        f"'{line.strip()[:80]}'. In an env template only add or blank out the "
                        "variables the code now reads; leave every other line as it is."
                    )
                    break
            else:
                continue
            break
    is_secret = family(target.rule_id, target.category)[0] == "Secrets"
    if is_secret and target.file in changed and target.line:
        lo, hi = target.line - SECRET_FIX_WINDOW, target.line + SECRET_FIX_WINDOW
        for start, end, removed, added in _changed_spans(
            repo.files[target.file], changed[target.file]
        ):
            if end < lo or start > hi:
                if all(not ln.strip() or IMPORT_LINE.match(ln) for ln in removed + added):
                    continue  # imports at the top are fine
                problems.append(
                    f"{target.file}: lines {start}-{end} are far from the secret at line "
                    f"{target.line}; change only the lines that hold or load the secret."
                )
                break
    return problems


ROTATE_NOTE = (
    "The old value is still in your git history, so treat it as leaked: create a new one, "
    "set it in your host's environment, and revoke the old one."
)


def _follow_up(f: Finding) -> str | None:
    from app.analysis.explain import family

    return ROTATE_NOTE if family(f.rule_id, f.category)[0] == "Secrets" else None


def _left(targets, result: "FixResult", attempts: dict, history: dict) -> str | None:
    """What is still open, said back to the model when it stops early."""
    open_ = []
    for i in targets:
        if result.fixes.get(i, {}).get("verified") is True:
            continue
        if attempts.get(i, 0) >= MAX_ATTEMPTS:
            continue
        last = (history.get(i) or ["no fix proposed yet"])[-1]
        open_.append(f"issue {i}: {last}")
    if not open_:
        return None
    return (
        "Not finished. Use your remaining attempt on each of these, fixing exactly what the "
        "check said, or reply that it cannot be fixed in code:\n" + "\n".join(open_)
    )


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


def _complexity_summary(repo: Repo, changed: dict[str, str], target: Finding) -> str:
    """'Complexity: `worker` 33 -> 12, new `_parse` 21 (limit 15).'"""
    from app.analysis.quality import complexity_limit, function_complexity

    m = re.search(r"`([^`]+)`", target.title)
    name, path = (m.group(1) if m else ""), target.file or ""
    before = function_complexity(path, repo.files.get(path, ""))
    after = function_complexity(path, changed.get(path, repo.files.get(path, "")))
    parts = [f"`{name}` {before.get(name, '?')} -> {after.get(name, 'removed')}"]
    for fn, c in sorted(after.items()):
        if fn != name and before.get(fn) != c and c > complexity_limit(path):
            parts.append(f"{'new ' if fn not in before else ''}`{fn}` {c}")
    return f"Complexity: {', '.join(parts)} (limit {complexity_limit(path)})."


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
    misses: dict[int, int] = {}  # snippets that could not be placed, per issue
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
            history.setdefault(iid, []).append(f"Not applied: {error}")
            result.rejected[iid] = error[:400]
            if error.startswith(LOCATE_ERROR) and misses.get(iid, 0) < FREE_MISSES:
                misses[iid] = misses.get(iid, 0) + 1
                attempts[iid] -= 1  # nothing was changed: this try is not counted
                return f"Not applied: {error} This try was not counted; propose again.", True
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
        problems = (
            check_patch(repo, changed)
            + behaviour_problems(repo, changed)
            + env_template_problems(repo, changed)
            + scope_problems(repo, changed, findings[iid])
        )
        if problems:
            measured = ""
            if findings[iid].rule_id == "complex-function":
                measured = " " + _complexity_summary(repo, changed, findings[iid])
            history[iid].append("Code check failed: " + " ".join(problems)[:300] + measured)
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
        if verified is not False:
            note += " " + BEHAVIOUR_NOTE
        follow_up = _follow_up(findings[iid]) if verified is not False else None
        history[iid].append(note)
        result.fixes[iid] = {
            "summary": str(args.get("summary") or "").strip()[:500],
            "diff": diff,
            "files": sorted(changed),
            "verified": verified,
            "check": note,
            "attempts": attempts[iid],
            "history": list(history[iid]),
            "follow_up": follow_up,
            # The edits as proposed (secrets stay masked), so the fix can be re-applied
            # to the real files when a person approves it.
            "edits": [
                {k: str(e.get(k) or "") for k in ("file", "find", "replace")}
                for e in args.get("edits") or []
            ],
            "tradeoffs": tradeoffs.build(
                repo.files, changed, args.get("tradeoffs"), follow_up, verified
            ),
        }
        result.fixes[iid]["approval_key"] = tradeoffs.approval_key(result.fixes[iid])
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
        unfinished=lambda: _left(targets, result, attempts, history),
        max_turns=max_turns,
        time_budget_s=time_budget_s,
        fallbacks=fallbacks,
    )
    for iid in list(result.rejected):
        if iid in result.fixes:  # an earlier attempt passed the checks: keep that one
            del result.rejected[iid]
    result.history = {i: h for i, h in history.items() if i in result.rejected}
    return result
