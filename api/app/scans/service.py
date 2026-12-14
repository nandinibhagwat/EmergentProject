"""Runs one scan end to end and stores the report."""

import logging
from datetime import UTC, datetime
from uuid import UUID

import httpx
from sqlalchemy import select, update
from sqlalchemy.dialects.postgresql import insert as pg_insert

from app.agent.runner import make_runner
from app.analysis.live import run_live_checks
from app.analysis.repo import RepoTooLargeError
from app.analysis.report import build_report, compare, gate_verdict
from app.autofix.jobs import queue_after_scan
from app.config import get_settings
from app.db import session_for
from app.models import AgentDecision, Project, Scan
from app.scans.github import FetchError, fetch_repo

log = logging.getLogger("shipgate.scan")


class ScanCancelled(Exception):
    """Someone pressed Stop scan."""


def _stopped(scan_id: UUID, actor: UUID) -> bool:
    with session_for(actor) as db:
        return db.scalar(select(Scan.status).where(Scan.id == scan_id)) == "cancelled"


def _stage(scan_id: UUID, actor: UUID, stage: str) -> None:
    """Show progress, and end the scan here if it was stopped."""
    with session_for(actor) as db:
        moved = db.execute(
            update(Scan).where(Scan.id == scan_id, Scan.status == "running").values(stage=stage)
        ).rowcount
    if not moved and _stopped(scan_id, actor):
        raise ScanCancelled


class _StoppableClient:
    """Wraps the AI client so a stopped scan makes no more model calls: each call first
    checks the scan, and the agent loop ends on the error like any provider failure."""

    def __init__(self, client, stopped):
        self._client, self._stopped = client, stopped
        self.beta = self
        self.messages = self

    def create(self, **kw):
        if self._stopped():
            raise ScanCancelled("scan stopped")
        return self._client.beta.messages.create(**kw)

    def __getattr__(self, name):
        return getattr(self._client, name)


def run_scan(
    scan_id: UUID,
    actor: UUID,
    fetch=fetch_repo,
    osv_transport=None,
    live_transport=None,
    live_async_transport=None,
    url_check=None,
) -> None:
    settings = get_settings()
    with session_for(actor) as db:
        scan = db.get(Scan, scan_id)
        project = db.get(Project, scan.project_id) if scan else None
        if scan is None or project is None:
            log.warning("scan %s not visible to its creator; failing it", scan_id)
            return
        repo_url, ref = project.repo_url, scan.git_ref
        preview = project.preview_url if project.preview_verified_at else None
        policy = project.gate_policy or {}
        project_id = project.id
        project_name = project.name

    try:
        _stage(scan_id, actor, "downloading")
        repo, sha = fetch(repo_url, ref, settings.github_token)

        _stage(scan_id, actor, "analysing")
        osv_client = httpx.Client(transport=osv_transport) if settings.osv_enabled else None
        live_runner = None
        if preview and settings.live_checks_enabled:
            kwargs = {"transport": live_transport, "async_transport": live_async_transport}
            if url_check:
                kwargs["url_check"] = url_check

            def live_runner(routes, tables):
                _stage(scan_id, actor, "live checks")
                return run_live_checks(preview, routes, repo, tables, **kwargs)

        agent = make_runner(
            settings, on_stage=lambda name: _stage(scan_id, actor, name), project=project_name
        )
        if agent is not None:
            agent.client = _StoppableClient(agent.client, lambda: _stopped(scan_id, actor))
        earlier = _earlier_same_commit(actor, project_id, scan_id, sha) if agent else None
        try:
            report = build_report(
                repo,
                osv_client=osv_client,
                live_runner=live_runner,
                agent=agent,
                earlier=earlier,
                fixes_in_scan=not settings.fix_queue_enabled,
            )
        finally:
            if osv_client:
                osv_client.close()

        _stage(scan_id, actor, "comparing")
        with session_for(actor) as db:
            previous = db.scalar(
                select(Scan.report)
                .where(Scan.project_id == project_id, Scan.status == "done", Scan.id != scan_id)
                .order_by(Scan.finished_at.desc())
                .limit(1)
            )
            diff = compare(previous, report)
            verdict = gate_verdict(report, diff, policy)
            report["verdict"] = verdict
            if db.scalar(select(Scan.status).where(Scan.id == scan_id)) != "running":
                raise ScanCancelled  # stopped while the report was being built
            if agent is not None and settings.fix_queue_enabled:
                report["fix_queue"] = queue_after_scan(
                    db, scan_id, db.get(Scan, scan_id).team_id, actor, report
                )
            decisions = _decisions(report, repo)
            s = report["scores"]
            finished = db.execute(
                update(Scan)
                .where(Scan.id == scan_id, Scan.status == "running")
                .values(
                    status="done",
                    stage=None,
                    finished_at=datetime.now(UTC),
                    commit_sha=sha,
                    overall=s["overall"],
                    grade=s["grade"],
                    security=s["security"],
                    quality=s["quality"],
                    deploy=s["deploy"],
                    verdict=verdict["verdict"],
                    report=report,
                    diff=diff,
                )
            ).rowcount
            if not finished:  # stopped at the last moment: raising rolls back the fix jobs too
                raise ScanCancelled
            _store_decisions(db, scan_id, decisions)
    except ScanCancelled:
        log.info("scan %s stopped", scan_id)
    except (FetchError, RepoTooLargeError) as exc:
        _fail(scan_id, actor, str(exc))
    except Exception:
        log.exception("scan %s failed", scan_id)
        _fail(scan_id, actor, "Internal error while scanning")


def _earlier_same_commit(actor: UUID, project_id, scan_id: UUID, sha: str | None) -> dict | None:
    """The last finished scan of this commit whose AI agent ran: its verdicts are reused, so
    identical code gets the same grade, and stand in when the agent cannot run now."""
    if not sha:
        return None
    with session_for(actor) as db:
        rows = db.execute(
            select(Scan.report, Scan.finished_at)
            .where(
                Scan.project_id == project_id,
                Scan.status == "done",
                Scan.commit_sha == sha,
                Scan.id != scan_id,
            )
            .order_by(Scan.finished_at.desc())
            .limit(10)
        ).all()
    for report, finished in rows:
        agent = (report or {}).get("agent") or {}
        # The scan where the agent did the work, not one that reused or kept its verdicts.
        if agent.get("ran") and not agent.get("carried") and not agent.get("reused"):
            return {"report": report, "when": finished.strftime("%Y-%m-%d %H:%M UTC")}
    return None


def _decisions(report: dict, repo) -> list[dict]:
    """The scan's agent decisions; noted in the report so the page can show the count."""
    from app.agent.decisions import collect

    try:
        rows = collect(report, repo)
    except Exception:
        log.exception("could not collect the agent decisions")
        return []
    if rows:
        report["agent"]["decisions_logged"] = len(rows)
    return rows


def _store_decisions(db, scan_id: UUID, rows: list[dict]) -> None:
    """Keep every agent decision for the fine-tuning set. A failure here never fails the scan."""
    if not rows:
        return
    try:
        team_id = db.scalar(select(Scan.team_id).where(Scan.id == scan_id))
        with db.begin_nested():
            db.execute(
                pg_insert(AgentDecision)
                .values([{**r, "team_id": team_id, "scan_id": scan_id} for r in rows])
                .on_conflict_do_nothing(index_elements=["scan_id", "stage", "item"])
            )
    except Exception:
        log.exception("could not store the agent decisions of scan %s", scan_id)


def _fail(scan_id: UUID, actor: UUID, message: str) -> None:
    with session_for(actor) as db:
        db.execute(
            update(Scan)
            .where(Scan.id == scan_id, Scan.status.in_(("queued", "running")))
            .values(status="failed", stage=None, error=message[:500], finished_at=datetime.now(UTC))
        )
