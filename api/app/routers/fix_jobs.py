"""Generate fix: ask the AI agent for a fix to any finding, and follow the fix queue."""

from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.agent.runner import provider
from app.autofix.jobs import FixLimitReached, fixable, fixed_fingerprints, request_fix
from app.config import get_settings
from app.deps import user_db
from app.models import FixJob, Project, Scan
from app.scans.pr_checks import FINAL, ChecksError, pr_tests

router = APIRouter(prefix="/api", tags=["fixes"])


def _job_out(j: FixJob) -> dict:
    return {
        "fingerprint": j.fingerprint,
        "kind": j.kind,
        "status": j.status,
        "note": j.note,
        "created_at": j.created_at.isoformat() if j.created_at else None,
        "finished_at": j.finished_at.isoformat() if j.finished_at else None,
    }


@router.post("/scans/{scan_id}/findings/{fingerprint}/fix", status_code=status.HTTP_202_ACCEPTED)
def generate_fix(
    scan_id: UUID, fingerprint: str, request: Request, db: Session = Depends(user_db)
) -> dict:
    scan = db.get(Scan, scan_id)  # row-level security: only the user's teams
    if scan is None or scan.status != "done" or not scan.report:
        raise HTTPException(status.HTTP_404_NOT_FOUND, detail="Scan not found")
    finding = next(
        (f for f in scan.report.get("findings") or [] if f["fingerprint"] == fingerprint), None
    )
    if finding is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, detail="Finding not found")
    if fingerprint in fixed_fingerprints(scan.report):
        raise HTTPException(status.HTTP_409_CONFLICT, detail="This finding already has a fix.")
    if not fixable(finding):
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            detail="This finding does not point at a file, so there is no code to change.",
        )
    if provider(get_settings()) is None:
        raise HTTPException(
            status.HTTP_409_CONFLICT, detail="The AI agent is off: no model API key is set."
        )
    try:
        job = request_fix(db, scan, fingerprint, request.state.user.id)
    except FixLimitReached:
        raise HTTPException(
            status.HTTP_429_TOO_MANY_REQUESTS,
            detail="You have reached today's limit for generated fixes. Try again tomorrow.",
        ) from None
    return _job_out(job)


@router.get("/scans/{scan_id}/fix-jobs")
def list_fix_jobs(scan_id: UUID, db: Session = Depends(user_db)) -> list[dict]:
    if db.get(Scan, scan_id) is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, detail="Scan not found")
    jobs = db.scalars(
        select(FixJob).where(FixJob.scan_id == scan_id).order_by(FixJob.created_at)
    ).all()
    return [_job_out(j) for j in jobs]


@router.get("/scans/{scan_id}/fixes/{fingerprint}/tests")
def fix_pr_tests(scan_id: UUID, fingerprint: str, db: Session = Depends(user_db)) -> dict:
    """Your repository's own CI on the pull request Fix it opened for this fix.

    A final result (passed, failed, no CI) for the PR's current commit is kept in the
    report, so GitHub is asked again only while the checks are running or after a push."""
    scan = db.get(Scan, scan_id)
    if scan is None or not scan.report:
        raise HTTPException(status.HTTP_404_NOT_FOUND, detail="Scan not found")
    fixes = list(scan.report.get("fixes") or [])
    n = next((i for i, f in enumerate(fixes) if f.get("fingerprint") == fingerprint), None)
    if n is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, detail="Fix not found")
    applied = fixes[n].get("applied")
    if not applied:
        raise HTTPException(status.HTTP_409_CONFLICT, detail="No pull request was opened yet.")
    project = db.get(Project, scan.project_id)
    try:
        result = pr_tests(project.repo_url, applied["number"], get_settings().github_token)
    except ChecksError as exc:
        kept = applied.get("tests")
        if kept:
            return {**kept, "stale": str(exc)}
        return {"state": "unknown", "checks": [], "error": str(exc)}
    if result["state"] in FINAL and applied.get("tests") != result:
        fixes[n] = {**fixes[n], "applied": {**applied, "tests": result}}
        scan.report = {**scan.report, "fixes": fixes}
    return result
