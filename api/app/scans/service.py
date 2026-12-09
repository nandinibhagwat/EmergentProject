"""Runs one scan end to end and stores the report."""

import logging
from datetime import UTC, datetime
from uuid import UUID

import httpx
from sqlalchemy import select, update

from app.agent.triage import make_runner
from app.analysis.live import run_live_checks
from app.analysis.repo import RepoTooLargeError
from app.analysis.report import build_report, compare, gate_verdict
from app.config import get_settings
from app.db import session_for
from app.models import Project, Scan
from app.scans.github import FetchError, fetch_repo

log = logging.getLogger("shipgate.scan")


def _stage(scan_id: UUID, actor: UUID, stage: str) -> None:
    with session_for(actor) as db:
        db.execute(update(Scan).where(Scan.id == scan_id).values(stage=stage))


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

        agent = make_runner(settings)
        triage = None
        if agent is not None:

            def triage(repo_, findings):
                _stage(scan_id, actor, "AI agent checking findings")
                return agent(repo_, findings)

        try:
            report = build_report(
                repo, osv_client=osv_client, live_runner=live_runner, triage=triage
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
            s = report["scores"]
            db.execute(
                update(Scan)
                .where(Scan.id == scan_id)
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
            )
    except (FetchError, RepoTooLargeError) as exc:
        _fail(scan_id, actor, str(exc))
    except Exception:
        log.exception("scan %s failed", scan_id)
        _fail(scan_id, actor, "Internal error while scanning")


def _fail(scan_id: UUID, actor: UUID, message: str) -> None:
    with session_for(actor) as db:
        db.execute(
            update(Scan)
            .where(Scan.id == scan_id)
            .values(status="failed", stage=None, error=message[:500], finished_at=datetime.now(UTC))
        )
