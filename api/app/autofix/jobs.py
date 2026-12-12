"""Fix jobs: the AI agent writes fixes in the background, one finding (or one group of
alike findings) per job, so no issue is left out for lack of time in the scan.

- After a scan, the most important findings are queued automatically (fix now, then
  fix soon, by priority: severity x feature importance x confidence), up to a per-scan
  budget of AI runs.
- "Generate fix" on any finding queues it ahead of the automatic jobs, outside the scan's
  budget but within a daily limit per person, since every run costs model calls.
- A fix already written for the same finding at the same commit (in any earlier scan)
  is reused without calling the model.
- Alike findings (same rule, same file) are fixed in one AI run, and when every one of
  them passes, they become one patch.

Every fix still comes from agent/fixes.run_fixes, so it passes the same code check,
masked-line protection, behaviour check and re-scan, and carries the same tradeoffs
and approval key, before it is written into the report.
"""

import logging
import threading
from dataclasses import fields
from datetime import UTC, datetime, timedelta
from uuid import UUID

from sqlalchemy import func, insert, select, text, update
from sqlalchemy.dialects.postgresql import insert as pg_insert

from app.agent import tradeoffs
from app.agent.fixes import apply_edits, env_template_problems, unified_diff, verify
from app.agent.patchcheck import behaviour_problems, check_patch
from app.analysis.model import Finding
from app.analysis.repo import Repo
from app.config import get_settings
from app.db import session_for
from app.models import AgentDecision, AuditEvent, FixJob, Project, Scan

log = logging.getLogger("shipgate.fixjobs")

FIX_BUCKETS = ("fix_now", "fix_soon")
FINDING_FIELDS = {f.name for f in fields(Finding)}
RISKS = ("low", "medium", "high")
KIND_TO_KEY = {
    "breaks": "might_break",
    "behaviour": "behaviour_changes",
    "config": "config_needed",
    "migration": "migration_steps",
}


# --- what to queue -----------------------------------------------------------------


def fixable(f: dict) -> bool:
    """The AI agent can only change code it can point at."""
    return bool(f.get("file")) and f.get("severity") != "info"


def fixed_fingerprints(report: dict) -> set[str]:
    out = set()
    for fix in report.get("fixes") or []:
        out.add(fix["fingerprint"])
        out.update(fix.get("covers") or [])
    return out


def group_of(report: dict, index: int, limit: int) -> list[int]:
    """The finding and up to limit-1 alike ones (same rule, same file) not fixed yet."""
    findings = report["findings"]
    lead = findings[index]
    done = fixed_fingerprints(report)
    members = [index]
    for i, f in enumerate(findings):
        if len(members) >= limit:
            break
        if (
            i != index
            and f["rule_id"] == lead["rule_id"]
            and f.get("file") == lead.get("file")
            and fixable(f)
            and f["fingerprint"] not in done
            and f["rule_id"] not in ("complex-function", "agent-found")
        ):
            members.append(i)
    if lead["rule_id"] in ("complex-function", "agent-found"):
        return [index]  # each one is its own problem, never "alike"
    return members


def plan_auto(report: dict, budget: int, group_max: int) -> tuple[list[tuple[str, float]], int]:
    """(fingerprint, priority) of the jobs to queue after a scan, and how many fixable
    findings were left beyond the budget (each can still be fixed on request)."""
    findings = report.get("findings") or []
    done = fixed_fingerprints(report)
    covered: set[int] = set()
    jobs: list[tuple[str, float]] = []
    left = 0
    for p in report.get("priorities") or []:  # already sorted most important first
        i = p["finding"]
        if p["bucket"] not in FIX_BUCKETS or i in covered or i >= len(findings):
            continue
        f = findings[i]
        if not fixable(f) or f["fingerprint"] in done:
            continue
        if len(jobs) >= budget:
            left += 1
            continue
        members = group_of(report, i, group_max)
        covered.update(members)
        jobs.append((f["fingerprint"], float(p.get("priority") or 0)))
    return jobs, left


def queue_after_scan(db, scan_id: UUID, team_id: UUID, actor: UUID, report: dict) -> dict:
    """Queue the automatic fix jobs of a finished scan; returns the report's fix_queue note."""
    s = get_settings()
    jobs, left = plan_auto(report, s.fix_budget_per_scan, s.fix_group_max)
    if jobs:
        db.execute(
            pg_insert(FixJob)
            .values(
                [
                    {
                        "team_id": team_id,
                        "scan_id": scan_id,
                        "fingerprint": fp,
                        "kind": "auto",
                        "priority": prio,
                        "created_by": actor,
                    }
                    for fp, prio in jobs
                ]
            )
            .on_conflict_do_nothing(index_elements=["scan_id", "fingerprint"])
        )
    return {"queued": len(jobs), "budget": s.fix_budget_per_scan, "beyond_budget": left}


class FixLimitReached(Exception):
    """This person has started as many fixes today as the deployment allows."""


def _count_request(db, team_id: UUID, fingerprint: str, actor: UUID) -> None:
    """Record one requested run in the audit log, or refuse it at the daily limit. Asking
    again after a failure is a new run, so requests are counted, not jobs."""
    today = db.scalar(
        select(func.count())
        .select_from(AuditEvent)
        .where(
            AuditEvent.user_id == actor,
            AuditEvent.action == "fix.request",
            AuditEvent.created_at > datetime.now(UTC) - timedelta(days=1),
        )
    )
    if today >= get_settings().fix_requests_per_user_per_day:
        raise FixLimitReached
    db.execute(
        insert(AuditEvent).values(
            team_id=team_id, user_id=actor, action="fix.request", detail=fingerprint
        )
    )


def request_fix(db, scan: Scan, fingerprint: str, actor: UUID) -> FixJob:
    """Queue a fix a person asked for, ahead of the automatic ones. Idempotent.
    Raises FixLimitReached when it would start one run too many."""
    job = db.scalar(
        select(FixJob).where(FixJob.scan_id == scan.id, FixJob.fingerprint == fingerprint)
    )
    if job is None:
        _count_request(db, scan.team_id, fingerprint, actor)
        job = FixJob(
            team_id=scan.team_id,
            scan_id=scan.id,
            fingerprint=fingerprint,
            kind="on_demand",
            priority=1e6,
            created_by=actor,
        )
        db.add(job)
    elif job.status in ("failed", "skipped") or (job.status == "queued" and job.kind == "auto"):
        _count_request(db, scan.team_id, fingerprint, actor)
        job.status, job.kind, job.note, job.attempts = "queued", "on_demand", None, 0
        job.created_by, job.finished_at = actor, None
    db.flush()
    return job


# --- running a job -----------------------------------------------------------------

_repo_lock = threading.Lock()
_repo_cache: dict[tuple[str, str], Repo] = {}  # the last few snapshots: jobs come in runs


def _repo_at(url: str, sha: str, fetch) -> Repo:
    key = (url, sha)
    with _repo_lock:
        if key in _repo_cache:
            return _repo_cache[key]
    repo, _ = fetch(url, sha, get_settings().github_token)
    with _repo_lock:
        while len(_repo_cache) >= 3:
            _repo_cache.pop(next(iter(_repo_cache)))
        _repo_cache[key] = repo
    return repo


def to_finding(d: dict) -> Finding:
    return Finding(**{k: v for k, v in d.items() if k in FINDING_FIELDS})


def _cached(db, project_id, sha: str | None, scan_id: UUID, wanted: set[str]) -> list[dict]:
    """Fixes written before for these findings at this same commit, newest scan first."""
    if not sha:
        return []
    rows = db.execute(
        select(Scan.report, Scan.finished_at)
        .where(
            Scan.project_id == project_id,
            Scan.commit_sha == sha,
            Scan.status == "done",
            Scan.id != scan_id,
        )
        .order_by(Scan.finished_at.desc())
        .limit(20)
    ).all()
    for report, finished in rows:
        for fix in (report or {}).get("fixes") or []:
            fps = {fix["fingerprint"], *(fix.get("covers") or [])}
            if fps & wanted and fix.get("verified") is not False and fix.get("approval_key"):
                when = finished.strftime("%Y-%m-%d %H:%M UTC") if finished else "earlier"
                return [{**fix, "applied": None, "cached_from": when}]
    return []


def _record(index: int, f: dict, fix: dict, kind: str) -> dict:
    return {
        "finding": index,
        "fingerprint": f["fingerprint"],
        "title": f["title"],
        "severity": f["severity"],
        "file": f.get("file"),
        "line": f.get("line"),
        **fix,
        "source": "agent",
        "job": kind,
    }


def _proposal_from(t: dict) -> dict:
    """The agent's part of built tradeoffs, back in propose_fix form (to merge several)."""
    out = {k: [] for k in KIND_TO_KEY.values()}
    perf = []
    for item in t.get("items") or []:
        if item.get("by") != "agent":
            continue
        if item["kind"] == "performance":
            perf.append(item["text"])
        elif item["kind"] in KIND_TO_KEY:
            out[KIND_TO_KEY[item["kind"]]].append(item["text"])
    out["performance"] = " ".join(perf)
    out["risk"] = t.get("risk") if t.get("risk_by") == "agent" else None
    out["effort"] = t.get("effort") or ""
    return out


def merge_group(repo: Repo, members: list[tuple[Finding, dict]]) -> dict | None:
    """One patch for alike issues, when all of them pass together; None otherwise."""
    edits = [e for _, rec in members for e in rec.get("edits") or []]
    changed, error = apply_edits(repo, edits)
    if error:
        return None
    changed = {p: t for p, t in changed.items() if t != repo.files[p]}
    if not changed:
        return None
    if (
        check_patch(repo, changed)
        + behaviour_problems(repo, changed)
        + env_template_problems(repo, changed)
    ):
        return None
    for f, _ in members:
        ok, _note = verify(repo, changed, f)
        if ok is not True:
            return None
    lead_f, lead = members[0]
    proposals = [_proposal_from(rec.get("tradeoffs") or {}) for _, rec in members]
    merged = {k: sorted({x for p in proposals for x in p[k]}) for k in KIND_TO_KEY.values()}
    risks = [p["risk"] for p in proposals if p["risk"] in RISKS]
    merged.update(
        risk=max(risks, key=RISKS.index) if risks else None,
        effort=lead.get("tradeoffs", {}).get("effort", ""),
        performance=" ".join(sorted({p["performance"] for p in proposals if p["performance"]})),
    )
    follow_up = next((rec.get("follow_up") for _, rec in members if rec.get("follow_up")), None)
    n = len(members)
    note = (
        f"Re-scan passed for all {n} places: the issues are gone and nothing new and serious "
        "appeared. Every call the old code made still gets the same values. The code was "
        "checked, not run."
    )
    fix = {
        **lead,
        "title": f"{lead['title']} ({n} places)",
        "summary": " ".join(dict.fromkeys(rec.get("summary") or "" for _, rec in members))[:1500],
        "diff": unified_diff(repo, changed),
        "files": sorted(changed),
        "verified": True,
        "check": note,
        "history": [note],
        "follow_up": follow_up,
        "edits": edits,
        "tradeoffs": tradeoffs.build(repo.files, changed, merged, follow_up, True),
        "covers": [rec["fingerprint"] for _, rec in members],
        "lines": [rec.get("line") for _, rec in members],
    }
    fix["approval_key"] = tradeoffs.approval_key(fix)
    return fix


def _write(
    actor: UUID,
    scan_id: UUID,
    records: list[dict],
    rejected: list[dict],
    stats=None,
    model: str | None = None,
    repo: Repo | None = None,
) -> None:
    """Add fixes to the report under a row lock, so jobs finishing together never lose one."""
    with session_for(actor) as db:
        scan = db.scalar(select(Scan).where(Scan.id == scan_id).with_for_update())
        if scan is None or not scan.report:
            return
        report = dict(scan.report)
        fixes = list(report.get("fixes") or [])
        have = fixed_fingerprints(report)
        new = [r for r in records if not ({r["fingerprint"], *(r.get("covers") or [])} & have)]
        fixes += new
        order = {p["finding"]: n for n, p in enumerate(report.get("priorities") or [])}
        fixes.sort(key=lambda x: order.get(x.get("finding"), 999))
        agent = dict(report.get("agent") or {})
        if rejected:
            agent["fixes_rejected"] = (agent.get("fixes_rejected") or []) + rejected
        agent["fixes_written"] = len(fixes)
        agent["fixes_verified"] = sum(1 for x in fixes if x.get("verified") is True)
        if stats is not None:
            agent["turns"] = agent.get("turns", 0) + stats.turns
            agent["input_tokens"] = agent.get("input_tokens", 0) + stats.input_tokens
            agent["output_tokens"] = agent.get("output_tokens", 0) + stats.output_tokens
            agent["seconds"] = round(agent.get("seconds", 0) + stats.seconds, 1)
        engine = dict(report.get("engine") or {})
        if fixes:
            engine["fixes"] = "agent"
        scan.report = {**report, "fixes": fixes, "agent": agent, "engine": engine}
        fresh = [r for r in new if not r.get("cached_from")]
        if fresh and repo is not None:
            _log_decisions(db, scan, fresh, model or agent.get("model"), repo)


def _log_decisions(db, scan: Scan, records: list[dict], model: str | None, repo: Repo) -> None:
    """The fine-tuning set keeps fix decisions made after the scan too."""
    from app.agent.decisions import collect

    try:
        rows = collect({"agent": {"ran": True, "model": model}, "fixes": records}, repo)
        if not rows:
            return
        with db.begin_nested():
            db.execute(
                pg_insert(AgentDecision)
                .values([{**r, "team_id": scan.team_id, "scan_id": scan.id} for r in rows])
                .on_conflict_do_nothing(index_elements=["scan_id", "stage", "item"])
            )
    except Exception:
        log.exception("could not store fix decisions of scan %s", scan.id)


def _finish(actor: UUID, job_id: int, status: str, note: str | None = None) -> None:
    with session_for(actor) as db:
        db.execute(
            update(FixJob)
            .where(FixJob.id == job_id)
            .values(
                status=status, note=(note or None) and note[:500], finished_at=datetime.now(UTC)
            )
        )


def _skip_rest(actor: UUID, scan_id: UUID, why: str) -> None:
    """The model is out of quota: the automatic jobs of this scan stop; requests can retry."""
    with session_for(actor) as db:
        db.execute(
            update(FixJob)
            .where(FixJob.scan_id == scan_id, FixJob.status == "queued", FixJob.kind == "auto")
            .values(status="skipped", note=why[:500], finished_at=datetime.now(UTC))
        )


def run_job(
    job_id: int, scan_id: UUID, fingerprint: str, kind: str, actor: UUID, fetch=None, runner=None
) -> None:
    """Write the fix for one finding (and its alike findings) and add it to the report."""
    from app.agent.features import failure_reason
    from app.agent.fixes import run_fixes
    from app.agent.runner import make_runner
    from app.scans.github import FetchError, fetch_repo

    settings = get_settings()
    with session_for(actor) as db:
        scan = db.get(Scan, scan_id)
        project = db.get(Project, scan.project_id) if scan else None
        if scan is None or project is None or not scan.report:
            _finish(actor, job_id, "failed", "The scan is gone.")
            return
        report = scan.report
        index = next(
            (
                i
                for i, f in enumerate(report.get("findings") or [])
                if f["fingerprint"] == fingerprint
            ),
            None,
        )
        if index is None:
            _finish(actor, job_id, "failed", "This finding is not in the scan's report.")
            return
        if fingerprint in fixed_fingerprints(report):
            _finish(actor, job_id, "done", "Already fixed.")
            return
        members = group_of(report, index, settings.fix_group_max)
        cached = _cached(db, project.id, scan.commit_sha, scan.id, {fingerprint})
        sha, url, name = scan.commit_sha, project.repo_url, project.name

    if cached:
        rec = {**cached[0], "finding": index}
        _write(actor, scan_id, [rec], [])
        _finish(
            actor,
            job_id,
            "done",
            f"Reused the fix written for this commit on {rec['cached_from']}.",
        )
        return
    if not sha:
        _finish(
            actor,
            job_id,
            "failed",
            "The scanned commit is unknown, so the code cannot be read again.",
        )
        return
    agent = (runner or make_runner)(settings, project=name)
    if agent is None:
        _finish(actor, job_id, "failed", "The AI agent is off: no model API key is set.")
        return
    try:
        repo = _repo_at(url, sha, fetch or fetch_repo)
    except FetchError as exc:
        _finish(actor, job_id, "failed", f"Could not read the code again: {exc}")
        return

    findings = [to_finding(report["findings"][i]) for i in members]
    result = run_fixes(
        agent.client,
        repo,
        findings,
        list(range(len(findings))),
        model=agent.model,
        effort=agent.effort,
        time_budget_s=settings.fix_time_budget_seconds,
        fallbacks=agent.fallbacks,
        project=agent.project,
        limit=len(findings),
    )
    records = [
        _record(members[k], report["findings"][members[k]], fix, kind)
        for k, fix in sorted(result.fixes.items())
        if fix.get("verified") is not False
    ]
    if len(records) > 1 and len(records) == len(members):
        merged = merge_group(repo, [(findings[k], r) for k, r in enumerate(records)])
        if merged:
            records = [merged]
    rejected = [
        {
            "title": findings[k].title,
            "why": why,
            "history": result.history.get(k, []),
        }
        for k, why in result.rejected.items()
        if k == 0  # alike findings that failed can be asked for on their own
    ]
    _write(actor, scan_id, records, rejected, result.stats, agent.model, repo)
    lead_fixed = any(fingerprint in {r["fingerprint"], *(r.get("covers") or [])} for r in records)
    if lead_fixed:
        more = len({fp for r in records for fp in (r.get("covers") or [r["fingerprint"]])}) - 1
        _finish(
            actor,
            job_id,
            "done",
            f"Also fixed {more} alike issue{'s' if more != 1 else ''}." if more > 0 else None,
        )
        return
    why = result.rejected.get(0) or failure_reason(result, "fixes")
    _finish(actor, job_id, "failed", why)
    if result.stats.error and "quota" in result.stats.error.lower():
        _skip_rest(
            actor,
            scan_id,
            f"Not tried: {result.stats.error}. Press Generate fix to try again later.",
        )


def claim_and_run_one() -> bool:
    with session_for(None) as db:
        row = db.execute(text("SELECT * FROM sg.claim_next_fix_job()")).first()
    if row is None or row.job_id is None:
        return False
    try:
        run_job(row.job_id, row.scan_id, row.fingerprint, row.kind, row.actor)
    except Exception:
        log.exception("fix job %s failed", row.job_id)
        _finish(row.actor, row.job_id, "failed", "Internal error while writing the fix.")
    return True


def requeue_stale() -> None:
    with session_for(None) as db:
        db.execute(
            text("SELECT sg.requeue_stale_fix_jobs(:m)"),
            {"m": get_settings().fix_job_timeout_minutes},
        )
