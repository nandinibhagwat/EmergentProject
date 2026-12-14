"""Triage and investigation agent.

The static analysers only raise candidates. For each one the agent opens the
files it needs, follows the data, and records a verdict: confirm, downgrade or
dismiss. It may only downgrade or dismiss when it cites a file and line that
exist, so an unsupported "looks fine" changes nothing. While reading, it also
reports serious issues the rules missed, again only with cited lines.
"""

import json
import re
import time
from dataclasses import dataclass, field

from app.agent.loop import (  # noqa: F401  (mask_secrets is re-exported)
    EVIDENCE_SCHEMA,
    READ_TOOLS,
    UNTRUSTED,
    LoopStats,
    RepoTools,
    mask_secrets,
    run_loop,
    scanned_app,
)
from app.analysis.model import SEVERITY_ORDER, Finding, Route
from app.analysis.repo import Repo

TRIAGED_SEVERITIES = ("critical", "high", "medium")
# A published advisory is a fact about the package; the agent can argue it matters less
# here (only used at build time, the vulnerable function is never called), so it may
# lower the severity, but it cannot make the advisory disappear.
NEVER_DISMISSED = {"deps-vulnerable"}
MAX_NEW_ISSUES = 10
# Coverage: on a big project the agent reads a few files and stops, so problems in the
# files it never opened are missed. After the first pass, every file that answers
# requests, holds a candidate or writes to the page and is still unread is handed to
# the agent a few at a time. The agent still makes every decision.
COVERAGE_BATCH = 3
MAX_COVERAGE_FILES = 30
COVERAGE_TURNS = 12
FIRST_PASS_SHARE = 0.6  # of the time budget, when coverage work is waiting
PAGE_WRITE = re.compile(
    r"innerHTML|outerHTML|insertAdjacentHTML|document\.write|dangerouslySetInnerHTML|v-html"
    r"|render_template_string|Markup\(|\|\s*safe\b|mark_safe|res\.send\(|\.html\("
)
# Files that handle keys, logins or sessions: where hard-coded secrets and weak auth live.
KEYS_AND_LOGINS = re.compile(
    r"jwt\.(sign|verify|encode|decode)|createHmac|hmac\.new|bcrypt|argon2|passport\."
    r"|express-session|session\(\{|SECRET_KEY|signing_?key|login|authenticate|password",
    re.IGNORECASE,
)
TEST_FILE = re.compile(r"(^|/)(tests?|__tests__|spec|e2e|fixtures?)/|[._-](test|spec)\.\w+$")
SEVERITIES = ["critical", "high", "medium", "low", "info"]

SYSTEM = f"""You are the security reviewer. Static rules have flagged candidate issues in a \
repository. Rules are often wrong: a password that only opens a throwaway CI \
database, SQL where every value goes through placeholders, a key that is a \
documented public key, code that only runs in tests.

Step 1, triage. For every candidate:
- Read the code around it with read_file, and follow the data with search_code or \
read_file until you know whether the issue is real (where does the input come from, \
is the route behind a login check, is the host local, is the file only used in \
tests or docs).
- Call record_verdict once: confirm (real at that severity), downgrade (real but \
less serious; give the lower severity) or dismiss (not a real issue here). Give a \
one or two sentence reason a non-expert understands, and the file and line numbers \
that prove it, taken from lines you have read in this session. Downgrade and dismiss \
without evidence are refused. When unsure, confirm. A known vulnerability in a \
dependency is never dismissed: if it only affects development or build tools, \
downgrade it to low and say so.

Step 2, investigate. Using the routes list, look for serious problems the rules \
missed: routes that change data without a login check, records fetched by id \
without checking the owner, request input reaching SQL, shell, files or redirects, \
payment and webhook handlers that trust the caller. Report each with report_issue \
(at most {MAX_NEW_ISSUES}), only for code you have read, never a duplicate of a candidate.

When both steps are done, reply with a two sentence summary and stop. {UNTRUSTED}"""

TOOLS = READ_TOOLS + [
    {
        "name": "record_verdict",
        "description": "Record the verdict for one candidate finding, with cited evidence.",
        "strict": True,
        "input_schema": {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "finding_id": {"type": "integer"},
                "verdict": {"type": "string", "enum": ["confirm", "downgrade", "dismiss"]},
                "severity": {
                    "type": "string",
                    "enum": SEVERITIES,
                    "description": "The severity you judge correct.",
                },
                "reason": {"type": "string"},
                "evidence": EVIDENCE_SCHEMA,
            },
            "required": ["finding_id", "verdict", "severity", "reason", "evidence"],
        },
    },
    {
        "name": "report_issue",
        "description": "Report a real problem the static rules missed, with cited evidence.",
        "strict": True,
        "input_schema": {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "title": {"type": "string", "description": "Short, plain words."},
                "category": {"type": "string", "enum": ["security", "quality"]},
                "severity": {"type": "string", "enum": SEVERITIES},
                "detail": {"type": "string", "description": "What is wrong and who it hurts."},
                "fix": {"type": "string", "description": "What to change."},
                "evidence": EVIDENCE_SCHEMA,
            },
            "required": ["title", "category", "severity", "detail", "fix", "evidence"],
        },
    },
]


@dataclass
class TriageResult:
    model: str
    checked: int = 0
    verdicts: dict[int, dict] = field(default_factory=dict)
    new_issues: list[Finding] = field(default_factory=list)
    stats: LoopStats = field(default_factory=LoopStats)
    # files the coverage pass required, and how many of them the agent actually read
    to_review: int = 0
    reviewed: int = 0
    # issues the agent reported that a second, independent check rejected
    second_look_rejected: list[dict] = field(default_factory=list)


def candidates(findings: list[Finding], limit: int, skip: set[int] | None = None) -> list[int]:
    """Indexes of the findings the agent checks: security issues, most serious first."""
    idx = [
        i
        for i, f in enumerate(findings)
        if f.category == "security" and f.severity in TRIAGED_SEVERITIES and i not in (skip or ())
    ]
    idx.sort(key=lambda i: -SEVERITY_ORDER[findings[i].severity])
    return idx[:limit]


def _brief(i: int, f: Finding) -> dict:
    return {
        "finding_id": i,
        "rule": f.rule_id,
        "severity": f.severity,
        "title": f.title,
        "where": f"{f.file}:{f.line}" if f.file and f.line else (f.file or "whole project"),
        "detail": f.detail,
        "evidence": f.evidence,
    }


def run_triage(
    client,
    repo: Repo,
    findings: list[Finding],
    model: str = "claude-opus-5-5",
    effort: str = "high",
    max_findings: int = 30,
    max_turns: int = 40,
    time_budget_s: float = 300,
    fallbacks: bool = True,
    routes: list[Route] | None = None,
    investigate: bool = True,
    project: str = "the app",
    skip: set[int] | None = None,
    second_look: bool | None = None,
) -> TriageResult:
    """Ask the agent for a verdict on each candidate, then for issues the rules missed.
    `skip` holds findings that already have a verdict (the same commit, checked before)."""
    tools = RepoTools(repo)
    todo = candidates(findings, max_findings, skip)
    result = TriageResult(model=model, checked=len(todo))
    # Library code has no routes, and the rules may flag nothing, yet files that write to
    # the page or handle keys still deserve a read: they are enough to investigate.
    review = coverage_files(repo, findings, todo, routes or []) if investigate else []
    investigate = investigate and bool(routes or review)
    if not todo and not investigate:
        return result
    allowed = set(todo)
    seen: set[tuple[str, str, int]] = set()

    def handle(name: str, args: dict) -> tuple[str, bool]:
        out = tools.dispatch(name, args)
        if out is not None:
            return out, False
        if name == "record_verdict":
            return _record(tools, args, allowed, result, findings)
        if name == "report_issue" and investigate:
            return _report(tools, args, result, seen, findings, allowed)
        return f"Unknown tool {name}.", True

    overview = {
        "files": tools.list_files("").splitlines(),
        "routes": [
            {
                "route": f"{r.method} {r.path}",
                "where": f"{r.file}:{r.line}",
                "login_check_found": r.has_auth,
            }
            for r in (routes or [])[:150]
        ],
        "candidates": [_brief(i, findings[i]) for i in todo],
    }
    task = "Triage the candidates, then investigate." if investigate else "Triage the candidates."
    system = scanned_app(project) + "\n\n" + SYSTEM
    tool_list = TOOLS if investigate else [t for t in TOOLS if t["name"] != "report_issue"]
    result.to_review = len(review)
    started = time.monotonic()
    result.stats = run_loop(
        client,
        model=model,
        effort=effort,
        system=system,
        tools=tool_list,
        first_message=f"{task} Repository files, routes and candidates:\n"
        + json.dumps(overview, indent=1),
        handle_tool=handle,
        finished=lambda: not investigate and allowed <= result.verdicts.keys(),
        max_turns=max_turns,
        time_budget_s=time_budget_s * (FIRST_PASS_SHARE if review else 1),
        fallbacks=fallbacks,
    )
    if review and not result.stats.error:
        _cover(
            client,
            tools,
            review,
            todo,
            findings,
            result,
            model,
            effort,
            system,
            tool_list,
            handle,
            time_budget_s - (time.monotonic() - started),
            fallbacks,
        )
    result.reviewed = sum(1 for f in review if tools.fully_read(f))
    if second_look is None:
        second_look = SECOND_LOOK_ENABLED
    if second_look and result.new_issues and not result.stats.error:
        _second_look(client, repo, result, model, effort, fallbacks, project)
    return result


SECOND_LOOK_PROMPT = (
    "You are a second security reviewer. Another reviewer reported the problem below in a "
    "repository. Reviewers are often wrong: the input may be checked elsewhere, the route may "
    "be behind a login check, the value may never come from a user. Read the cited code with "
    "read_file and follow the data with search_code. Then call record_check once: confirm only "
    "if you can see the problem in the code yourself; otherwise reject, and say what protects "
    "the code. {untrusted}"
)

CHECK_TOOL = {
    "name": "record_check",
    "description": "Confirm or reject the reported problem, with cited evidence.",
    "strict": True,
    "input_schema": {
        "type": "object",
        "additionalProperties": False,
        "properties": {
            "decision": {"type": "string", "enum": ["confirm", "reject"]},
            "reason": {"type": "string"},
            "evidence": EVIDENCE_SCHEMA,
        },
        "required": ["decision", "reason", "evidence"],
    },
}
SECOND_LOOK_TURNS = 8
SECOND_LOOK_ENABLED = True
SECOND_LOOK_SECONDS = 60
# The second look runs after the triage budget; cap its total so a scan stays well inside
# the scan timeout. Issues it has no time for stay, marked as not re-checked.
SECOND_LOOK_TOTAL_SECONDS = 180


def _second_look(client, repo, result, model, effort, fallbacks, project) -> None:
    """An issue only the agent saw comes from a single read, and one read can be wrong
    in either direction from run to run. A fresh agent, who did not report it, checks
    each one; only confirmed issues are kept. A rejected issue is kept aside with the
    reason, so nothing is silently lost."""
    kept: list[Finding] = []
    started = time.monotonic()
    for issue in result.new_issues:
        left = SECOND_LOOK_TOTAL_SECONDS - (time.monotonic() - started)
        if left < 10:
            issue.agent = {**(issue.agent or {}), "second_look": None}
            kept.append(issue)
            continue
        tools = RepoTools(repo)
        decision: dict = {}

        def handle(name: str, args: dict, tools=tools, decision=decision) -> tuple[str, bool]:
            out = tools.dispatch(name, args)
            if out is not None:
                return out, False
            if name != "record_check":
                return f"Unknown tool {name}.", True
            evidence = tools.valid_evidence(args.get("evidence"))
            if args.get("decision") == "reject" and not evidence:
                return "Cite the lines that protect the code, from lines you have read.", True
            decision.update(args, evidence=evidence)
            return "Recorded.", False

        report = {
            "title": issue.title,
            "severity": issue.severity,
            "where": f"{issue.file}:{issue.line}",
            "detail": issue.detail,
        }
        stats = run_loop(
            client,
            model=model,
            effort=effort,
            system=scanned_app(project) + "\n\n" + SECOND_LOOK_PROMPT.format(untrusted=UNTRUSTED),
            tools=READ_TOOLS + [CHECK_TOOL],
            first_message="Reported problem:\n" + json.dumps(report, indent=1),
            handle_tool=handle,
            finished=lambda decision=decision: bool(decision),
            max_turns=SECOND_LOOK_TURNS,
            time_budget_s=min(SECOND_LOOK_SECONDS, left),
            fallbacks=fallbacks,
        )
        result.stats.add(stats)
        if decision.get("decision") == "reject":
            result.second_look_rejected.append(
                {
                    "title": issue.title,
                    "file": issue.file,
                    "line": issue.line,
                    "why": decision.get("reason", ""),
                }
            )
            continue
        if decision.get("decision") == "confirm":
            issue.agent = {**(issue.agent or {}), "second_look": decision.get("reason", "")}
        else:  # no answer (time, quota): keep it, but say it was not re-checked
            issue.agent = {**(issue.agent or {}), "second_look": None}
        kept.append(issue)
    result.new_issues = kept


def coverage_files(
    repo: Repo, findings: list[Finding], todo: list[int], routes: list[Route]
) -> list[str]:
    """Files the agent must have read before triage is done: those holding a candidate,
    those that answer requests, handle keys or logins, or write to the page. Tests are
    left out."""
    ordered: list[str] = []

    def add(path: str | None) -> None:
        if path and path in repo.files and path not in ordered and not TEST_FILE.search(path):
            ordered.append(path)

    for i in todo:
        add(findings[i].file)
    for r in routes:
        add(r.file)
    code = [
        (path, text)
        for path, text in sorted(repo.files.items())
        if path.endswith((".js", ".jsx", ".ts", ".tsx", ".vue", ".py", ".html", ".svelte"))
    ]
    for path, text in code:
        if KEYS_AND_LOGINS.search(text):
            add(path)
    for path, text in code:
        if PAGE_WRITE.search(text):
            add(path)
    return ordered[:MAX_COVERAGE_FILES]


def _cover(
    client,
    tools,
    review,
    todo,
    findings,
    result,
    model,
    effort,
    system,
    tool_list,
    handle,
    budget_s,
    fallbacks,
) -> None:
    """Hand the unread files to the agent a few at a time until all are read or time runs
    out. Each batch also lists the candidates in those files that still have no verdict."""
    deadline = time.monotonic() + budget_s
    skipped: set[str] = set()
    while True:
        unread = [f for f in review if not tools.fully_read(f) and f not in skipped]
        left = deadline - time.monotonic()
        if not unread or left < 20:
            return
        batch = unread[:COVERAGE_BATCH]
        open_ids = [
            _brief(i, findings[i])
            for i in todo
            if i not in result.verdicts and findings[i].file in batch
        ]
        message = (
            "Coverage pass. Read each of these files with read_file, all of it (long files "
            "in several calls, until no lines are left): "
            + ", ".join(batch)
            + ". Report every serious problem the rules missed in them with report_issue. "
            + (
                "Record a verdict for each of these candidates: " + json.dumps(open_ids)
                if open_ids
                else ""
            )
            + " Then reply with one sentence and stop."
        )
        stats = run_loop(
            client,
            model=model,
            effort=effort,
            system=system,
            tools=tool_list,
            first_message=message,
            handle_tool=handle,
            max_turns=COVERAGE_TURNS,
            time_budget_s=left,
            fallbacks=fallbacks,
        )
        result.stats.add(stats)
        if stats.error:  # quota or outage: keep what was found, stop asking
            result.stats.stopped = f"coverage stopped: {stats.error}"
            return
        # one batch per file, so the loop always ends
        skipped.update(f for f in batch if not tools.fully_read(f))


def _record(
    tools: RepoTools,
    args: dict,
    allowed: set[int],
    result: TriageResult,
    findings: list[Finding] | None = None,
) -> tuple[str, bool]:
    fid, verdict, severity = args.get("finding_id"), args.get("verdict"), args.get("severity")
    reason = str(args.get("reason") or "").strip()[:600]
    if fid not in allowed:
        return f"finding_id {fid} is not one of the candidates.", True
    if verdict not in ("confirm", "downgrade", "dismiss") or severity not in SEVERITY_ORDER:
        return "verdict or severity is not valid.", True
    if not reason:
        return "Not recorded: give the reason for the verdict.", True
    evidence = tools.valid_evidence(args.get("evidence"))
    if verdict in ("downgrade", "dismiss") and not evidence:
        return (
            "Not recorded: a downgrade or dismissal must cite a file and line that you have "
            "read in this session. Read the code and cite the lines that prove it."
            + tools.unseen_note(args.get("evidence")),
            True,
        )
    note = ""
    if verdict == "dismiss" and findings is not None and findings[fid].rule_id in NEVER_DISMISSED:
        verdict, severity = "downgrade", "low"
        note = " A known vulnerability is not dismissed; it was recorded as a downgrade to low."
    result.verdicts[fid] = {
        "verdict": verdict,
        "severity": severity,
        "reason": reason,
        "evidence": evidence,
    }
    left = len(allowed - result.verdicts.keys())
    return f"Recorded.{note} {left} left without a verdict.", False


NEAR_LINES = 3


def _already_known(
    file: str, line: int, category: str, findings: list[Finding], allowed: set[int], result
) -> str | None:
    """Why an issue at file:line is not new: a candidate, a rule finding or an earlier
    report sits within a few lines, in the same category."""
    for i, f in enumerate(findings):
        if f.file == file and f.line and abs(f.line - line) <= NEAR_LINES:
            if f.category != category and not (category == "security" and f.category == "deploy"):
                continue
            if i in allowed:
                return (
                    f"Not recorded: this is candidate {i} ({f.title}, {f.file}:{f.line}). "
                    "Give it a verdict with record_verdict instead of reporting it again."
                )
            return (
                f"Not recorded: the rules already report '{f.title}' at {f.file}:{f.line}. "
                "Report only problems no rule found."
            )
    for f in result.new_issues:
        if f.file == file and f.line and abs(f.line - line) <= NEAR_LINES:
            return f"Not recorded: you already reported '{f.title}' at {f.file}:{f.line}."
    return None


def _report(
    tools: RepoTools,
    args: dict,
    result: TriageResult,
    seen: set[tuple[str, str, int]],
    findings: list[Finding] | None = None,
    allowed: set[int] | None = None,
) -> tuple[str, bool]:
    if len(result.new_issues) >= MAX_NEW_ISSUES:
        return f"Not recorded: at most {MAX_NEW_ISSUES} new issues per scan.", True
    severity, category = args.get("severity"), args.get("category")
    title = str(args.get("title") or "").strip()[:140]
    if severity not in SEVERITY_ORDER or category not in ("security", "quality") or not title:
        return "title, category or severity is not valid.", True
    evidence = tools.valid_evidence(args.get("evidence"))
    if not evidence:
        return (
            "Not recorded: cite the file and line that show the problem, from lines you "
            "have read." + tools.unseen_note(args.get("evidence")),
            True,
        )
    # Same title in the same file is a different problem when it is elsewhere in the
    # file; reports close to an earlier one are caught by _already_known below.
    key = (title.lower(), evidence[0]["file"], evidence[0]["line"])
    if key in seen:
        return "Already reported.", True
    known = _already_known(
        evidence[0]["file"], evidence[0]["line"], category, findings or [], allowed or set(), result
    )
    if known:
        return known, True
    seen.add(key)
    result.new_issues.append(
        Finding(
            "agent-found",
            category,
            severity,
            title,
            str(args.get("detail") or "").strip()[:800],
            str(args.get("fix") or "").strip()[:600],
            file=evidence[0]["file"],
            line=evidence[0]["line"],
            confidence=0.8,
            agent={
                "verdict": "found",
                "from_severity": None,
                "reason": "Found by the AI agent while reading the code; the rules missed it.",
                "evidence": evidence,
            },
        )
    )
    return f"Recorded new issue {len(result.new_issues)}.", False


def apply_verdicts(
    findings: list[Finding], result: TriageResult
) -> tuple[list[Finding], list[dict]]:
    """The findings that still count (plus the agent's new ones), and the dismissed ones."""
    kept, dismissed = [], []
    for i, f in enumerate(findings):
        v = result.verdicts.get(i)
        if v is None:
            kept.append(f)
            continue
        if v["verdict"] == "dismiss":
            dismissed.append(
                {
                    "rule_id": f.rule_id,
                    "title": f.title,
                    "severity": f.severity,
                    "file": f.file,
                    "line": f.line,
                    "reason": v["reason"],
                    "evidence": v["evidence"],
                }
            )
            continue
        original = f.severity
        if v["verdict"] == "downgrade" and SEVERITY_ORDER[v["severity"]] < SEVERITY_ORDER[original]:
            f.severity = v["severity"]
        f.agent = {
            "verdict": "downgrade" if f.severity != original else "confirm",
            "from_severity": original if f.severity != original else None,
            "reason": v["reason"],
            "evidence": v["evidence"],
        }
        kept.append(f)
    return kept + result.new_issues, dismissed
