"""Fix it: apply an AI-written fix as a pull request, only after a person approves it."""

import logging
from datetime import UTC, datetime
from typing import Literal
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, ConfigDict, Field, SecretStr
from sqlalchemy import insert
from sqlalchemy.orm import Session

from app.config import get_settings
from app.deps import user_db
from app.models import AuditEvent, Project, Scan
from app.scans.fix_pr import ApplyError, open_fix_pr

log = logging.getLogger(__name__)
router = APIRouter(prefix="/api", tags=["fixes"])


class FixApproval(BaseModel):
    model_config = ConfigDict(extra="forbid")

    # The person ticked "I have read these tradeoffs" and pressed Approve.
    approved: Literal[True]
    # The key shown with the fix: it names the exact diff and tradeoffs that were shown.
    approval_key: str = Field(min_length=8, max_length=64)
    # Their own GitHub token, used for this request only and never stored.
    github_token: SecretStr = Field(min_length=20, max_length=255)


def _not_offered(why: str) -> HTTPException:
    return HTTPException(status.HTTP_409_CONFLICT, detail=why)


def applicable(fix: dict) -> str | None:
    """Why Fix it is not offered for this fix, or None when it is.

    The same gate as the report: the change passed the code checks and the masked-line
    protection (otherwise it would not be in the report at all), and the re-scan proved
    the issue gone."""
    if fix.get("verified") is not True:
        return "Fix it is only offered for fixes a re-scan proved."
    if not fix.get("edits") or not fix.get("approval_key"):
        return "This fix was written before Fix it existed. Scan again to apply it."
    return None


@router.post("/scans/{scan_id}/fixes/{fingerprint}/apply")
def apply_fix(
    scan_id: UUID,
    fingerprint: str,
    body: FixApproval,
    request: Request,
    db: Session = Depends(user_db),
) -> dict:
    scan = db.get(Scan, scan_id)  # row-level security: only the user's teams
    if scan is None or not scan.report:
        raise HTTPException(status.HTTP_404_NOT_FOUND, detail="Scan not found")
    fixes = list(scan.report.get("fixes") or [])
    n = next((i for i, f in enumerate(fixes) if f.get("fingerprint") == fingerprint), None)
    if n is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, detail="Fix not found")
    fix = fixes[n]
    if fix.get("applied"):
        raise _not_offered(f"Already applied: {fix['applied']['url']}")
    why = applicable(fix)
    if why:
        raise _not_offered(why)
    if body.approval_key != fix["approval_key"]:
        raise _not_offered("The fix changed since you reviewed it. Reload and review it again.")
    if not scan.commit_sha:
        raise _not_offered("The scanned commit is unknown, so the fix cannot be placed safely.")
    project = db.get(Project, scan.project_id)
    if project is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, detail="Project not found")

    scan_url = f"{get_settings().base_url.rstrip('/')}/scans/{scan.id}"
    try:
        pr = open_fix_pr(
            repo_url=project.repo_url,
            commit_sha=scan.commit_sha,
            git_ref=scan.git_ref,
            fix=fix,
            token=body.github_token.get_secret_value(),
            scan_url=scan_url,
        )
    except ApplyError as exc:
        raise HTTPException(exc.status, detail=str(exc)) from exc

    applied = {
        **pr,
        "at": datetime.now(UTC).isoformat(timespec="seconds"),
        "risk": (fix.get("tradeoffs") or {}).get("risk"),
    }
    fixes[n] = {**fix, "applied": applied}
    scan.report = {**scan.report, "fixes": fixes}
    db.execute(
        insert(AuditEvent).values(
            team_id=scan.team_id,
            user_id=request.state.user.id,
            action="fix.applied",
            detail=f"{project.name}: {fix['title']} -> {pr['url']}"[:300],
        )
    )
    db.flush()
    log.info("fix applied as a pull request: scan=%s pr=%s", scan.id, pr["url"])
    return applied
