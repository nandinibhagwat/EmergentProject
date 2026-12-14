"""Scans, preview-URL verification, gate policy, CI tokens, the CI endpoint and importance labels."""

import hashlib
import json
import random
import secrets
from datetime import UTC, datetime, timedelta
from uuid import UUID

from fastapi import APIRouter, Depends, Header, HTTPException, Request, status
from fastapi.responses import PlainTextResponse
from sqlalchemy import func, insert, select, text, update
from sqlalchemy.orm import Session

from app.analysis.live import VERIFY_PATH, verify_ownership
from app.config import get_settings
from app.db import session_for
from app.deps import user_db
from app.models import AgentDecision, AuditEvent, ImportanceLabel, Project, ProjectToken, Scan
from app.routers.projects import PROJECT_NOT_FOUND
from app.routers.teams import FORBIDDEN, NOT_FOUND, my_role
from app.schemas import (
    CIScanCreate,
    DecisionVerdict,
    GatePolicy,
    LabelCreate,
    ProjectOut,
    ProjectUpdate,
    ScanCreate,
    ScanDetail,
    ScanOut,
    TokenCreate,
    TokenCreated,
    TokenOut,
)

router = APIRouter(prefix="/api", tags=["scans"])

SCAN_NOT_FOUND = HTTPException(status.HTTP_404_NOT_FOUND, detail="Scan not found")
MAX_SCANS_PER_TEAM_PER_DAY = 60


def _project(db: Session, project_id: UUID) -> Project:
    project = db.get(Project, project_id)
    if project is None:
        raise PROJECT_NOT_FOUND
    return project


def _require_admin(db: Session, team_id: UUID) -> None:
    if my_role(db, team_id) not in ("owner", "admin"):
        raise FORBIDDEN


def _queue_scan(
    db: Session, project: Project, user_id: UUID, trigger: str, git_ref: str | None
) -> Scan:
    active = db.scalar(
        select(func.count())
        .select_from(Scan)
        .where(Scan.project_id == project.id, Scan.status.in_(("queued", "running")))
    )
    if active and trigger == "manual":
        raise HTTPException(
            status.HTTP_409_CONFLICT, detail="A scan of this project is already running"
        )
    today = db.scalar(
        select(func.count())
        .select_from(Scan)
        .where(
            Scan.team_id == project.team_id, Scan.created_at > datetime.now(UTC) - timedelta(days=1)
        )
    )
    if today >= MAX_SCANS_PER_TEAM_PER_DAY:
        raise HTTPException(
            status.HTTP_429_TOO_MANY_REQUESTS, detail="Daily scan limit reached for this team"
        )
    scan = Scan(
        project_id=project.id,
        team_id=project.team_id,
        created_by=user_id,
        trigger=trigger,
        git_ref=git_ref,
    )
    db.add(scan)
    db.flush()
    db.refresh(scan)
    return scan


# --- project settings -------------------------------------------------------------


@router.patch("/projects/{project_id}", response_model=ProjectOut)
def update_project(
    project_id: UUID, body: ProjectUpdate, request: Request, db: Session = Depends(user_db)
) -> Project:
    project = _project(db, project_id)
    if body.preview_url != project.preview_url:
        project.preview_url = body.preview_url
        project.preview_verified_at = None  # a new URL must be verified again
    db.flush()
    db.execute(
        insert(AuditEvent).values(
            team_id=project.team_id,
            user_id=request.state.user.id,
            action="project.update",
            detail=project.name,
        )
    )
    db.refresh(project)
    return project


@router.post("/projects/{project_id}/verify-preview", response_model=ProjectOut)
def verify_preview(project_id: UUID, db: Session = Depends(user_db)) -> Project:
    project = _project(db, project_id)
    if not project.preview_url:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, detail="Add a preview URL first")
    if not verify_ownership(project.preview_url, project.verify_token):
        raise HTTPException(
            status.HTTP_400_BAD_REQUEST,
            detail=f"Could not find the token at {project.preview_url.rstrip('/')}{VERIFY_PATH}",
        )
    project.preview_verified_at = datetime.now(UTC)
    db.flush()
    db.refresh(project)
    return project


@router.put("/projects/{project_id}/gate-policy", response_model=ProjectOut)
def set_gate_policy(project_id: UUID, body: GatePolicy, db: Session = Depends(user_db)) -> Project:
    project = _project(db, project_id)
    _require_admin(db, project.team_id)
    project.gate_policy = body.model_dump()
    db.flush()
    db.refresh(project)
    return project


# --- scans ------------------------------------------------------------------------


@router.post(
    "/projects/{project_id}/scans", response_model=ScanOut, status_code=status.HTTP_202_ACCEPTED
)
def start_scan(
    project_id: UUID,
    request: Request,
    body: ScanCreate | None = None,
    db: Session = Depends(user_db),
) -> Scan:
    project = _project(db, project_id)
    return _queue_scan(db, project, request.state.user.id, "manual", body.git_ref if body else None)


@router.get("/projects/{project_id}/scans", response_model=list[ScanOut])
def list_scans(project_id: UUID, db: Session = Depends(user_db)) -> list[Scan]:
    _project(db, project_id)
    cols = [c for c in Scan.__table__.c if c.name not in ("report", "diff")]
    rows = db.execute(
        select(*cols)
        .where(Scan.project_id == project_id)
        .order_by(Scan.created_at.desc())
        .limit(50)
    ).all()
    return [ScanOut.model_validate(r._mapping) for r in rows]


@router.get("/scans/{scan_id}", response_model=ScanDetail)
def get_scan(scan_id: UUID, db: Session = Depends(user_db)) -> Scan:
    scan = db.get(Scan, scan_id)
    if scan is None:
        raise SCAN_NOT_FOUND
    return scan


@router.post("/scans/{scan_id}/cancel", response_model=ScanDetail)
def cancel_scan(scan_id: UUID, request: Request, db: Session = Depends(user_db)) -> Scan:
    """Stop a scan that is waiting or running. The worker notices at its next step and
    stops its AI calls; a stopped scan gets no grade and never counts as the latest one."""
    scan = db.get(Scan, scan_id)  # row-level security: only the user's teams
    if scan is None:
        raise SCAN_NOT_FOUND
    stopped = db.execute(
        update(Scan)
        .where(Scan.id == scan_id, Scan.status.in_(("queued", "running")))
        .values(
            status="cancelled",
            stage=None,
            error=f"Stopped by {request.state.user.email}"[:500],
            finished_at=datetime.now(UTC),
        )
    ).rowcount
    if not stopped:
        raise HTTPException(status.HTTP_409_CONFLICT, detail="This scan has already finished.")
    db.execute(
        insert(AuditEvent).values(
            team_id=scan.team_id,
            user_id=request.state.user.id,
            action="scan.cancel",
            detail=str(scan_id),
        )
    )
    db.refresh(scan)
    return scan


@router.get("/scans/{scan_id}/tests.spec.ts", response_class=PlainTextResponse)
def generated_tests(scan_id: UUID, db: Session = Depends(user_db)) -> str:
    """Playwright smoke tests generated from the scan's feature map."""
    from app.analysis.testgen import playwright_suite

    scan = db.get(Scan, scan_id)
    if scan is None or not scan.report:
        raise SCAN_NOT_FOUND
    project = db.get(Project, scan.project_id)
    return playwright_suite(scan.report, project.preview_url if project else None)


@router.get("/scans/{scan_id}/report.md", response_class=PlainTextResponse)
def report_md(scan_id: UUID, db: Session = Depends(user_db)) -> PlainTextResponse:
    """The report as Markdown, for tickets, PRs and offline reading."""
    from app.analysis.markdown import report_markdown

    scan = db.get(Scan, scan_id)
    if scan is None or not scan.report:
        raise SCAN_NOT_FOUND
    project = db.get(Project, scan.project_id)
    body = report_markdown(
        scan.report,
        project.name if project else "project",
        {
            "finished_at": scan.finished_at.strftime("%Y-%m-%d %H:%M UTC")
            if scan.finished_at
            else None,
            "commit_sha": scan.commit_sha,
            "git_ref": scan.git_ref,
        },
    )
    return PlainTextResponse(body, media_type="text/markdown; charset=utf-8")


# --- importance labels (pairwise judgements used to train the importance model) ---


MAX_LABEL_FEATURES = 8  # the most important 8 features give at most 28 pairs per scan


def _label_features(scan: Scan) -> list[dict]:
    feats = sorted(scan.report.get("features", []), key=lambda f: -f["importance"])
    return feats[:MAX_LABEL_FEATURES]


@router.get("/scans/{scan_id}/label-pair")
def label_pair(
    scan_id: UUID, request: Request, skip: str = "", db: Session = Depends(user_db)
) -> dict:
    """The next feature pair this user has not judged yet, least-asked features first.

    `skip` lists pairs to leave out for now, as "a|b,c|d".
    """
    scan = db.get(Scan, scan_id)
    if scan is None or not scan.report:
        raise SCAN_NOT_FOUND
    feats = _label_features(scan)
    if len(feats) < 2:
        raise HTTPException(
            status.HTTP_400_BAD_REQUEST, detail="This scan has fewer than two features"
        )
    rows = db.execute(
        select(ImportanceLabel.feature_a, ImportanceLabel.feature_b).where(
            ImportanceLabel.scan_id == scan.id, ImportanceLabel.user_id == request.state.user.id
        )
    ).all()
    answered = {frozenset(r) for r in rows}
    skipped = {frozenset(p.split("|")) for p in skip.split(",")[:50] if p.count("|") == 1}
    keys = [f["key"] for f in feats]
    pairs = [frozenset((a, b)) for i, a in enumerate(keys) for b in keys[i + 1 :]]
    total = len(pairs)
    done = sum(1 for p in pairs if p in answered)
    open_pairs = [p for p in pairs if p not in answered and p not in skipped]
    if not open_pairs:
        return {"done": True, "answered": done, "total": total, "skipped": len(skipped)}
    seen = {k: sum(1 for p in answered if k in p) for k in keys}
    least = min(sum(seen[k] for k in p) for p in open_pairs)
    a, b = sorted(random.choice([p for p in open_pairs if sum(seen[k] for k in p) == least]))  # noqa: S311
    by_key = {f["key"]: f for f in feats}
    pick = lambda f: {k: f[k] for k in ("key", "name", "routes", "tables", "status", "importance")}  # noqa: E731
    return {
        "done": False,
        "answered": done,
        "total": total,
        "a": pick(by_key[a]),
        "b": pick(by_key[b]),
    }


@router.post("/scans/{scan_id}/labels", status_code=status.HTTP_201_CREATED)
def add_label(
    scan_id: UUID, body: LabelCreate, request: Request, db: Session = Depends(user_db)
) -> dict:
    scan = db.get(Scan, scan_id)
    if scan is None or not scan.report:
        raise SCAN_NOT_FOUND
    feats = {f["key"]: f for f in scan.report.get("features", [])}
    if (
        body.feature_a not in feats
        or body.feature_b not in feats
        or body.winner not in (body.feature_a, body.feature_b)
        or body.feature_a == body.feature_b
    ):
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, detail="Unknown features")
    signals = {k: feats[k]["importance_signals"] for k in (body.feature_a, body.feature_b)}
    # Answering the same pair again replaces the earlier answer.
    db.execute(
        text(
            """
            INSERT INTO importance_labels (team_id, scan_id, feature_a, feature_b, winner, signals, user_id)
            VALUES (:team, :scan, :a, :b, :winner, CAST(:signals AS jsonb), :user)
            ON CONFLICT (scan_id, user_id, least(feature_a, feature_b), greatest(feature_a, feature_b))
            DO UPDATE SET feature_a = EXCLUDED.feature_a, feature_b = EXCLUDED.feature_b,
                          winner = EXCLUDED.winner, signals = EXCLUDED.signals, created_at = now()
            """
        ),
        {
            "team": scan.team_id,
            "scan": scan.id,
            "a": body.feature_a,
            "b": body.feature_b,
            "winner": body.winner,
            "signals": json.dumps(signals),
            "user": request.state.user.id,
        },
    )
    total = db.scalar(
        select(func.count())
        .select_from(ImportanceLabel)
        .where(ImportanceLabel.team_id == scan.team_id)
    )
    return {"labels": total}


@router.get("/teams/{team_id}/labels")
def export_labels(team_id: UUID, db: Session = Depends(user_db)) -> list[dict]:
    if my_role(db, team_id) is None:
        raise NOT_FOUND
    _require_admin(db, team_id)
    rows = db.scalars(
        select(ImportanceLabel)
        .where(ImportanceLabel.team_id == team_id)
        .order_by(ImportanceLabel.id)
    ).all()
    return [
        {"a": r.feature_a, "b": r.feature_b, "winner": r.winner, "signals": r.signals} for r in rows
    ]


# --- agent decisions (the fine-tuning set) ---------------------------------------


def _decision_text(d: AgentDecision) -> tuple[str, str]:
    """A title and a one-line summary of what the agent decided, for the review list."""
    i, o = d.input or {}, d.output or {}
    where = f" ({i['file']}:{i['line']})" if i.get("file") and i.get("line") else ""
    if d.stage == "triage":
        if o.get("verdict") == "found":
            return (
                f"{o.get('title', 'New issue')}{where}",
                f"Found by the agent: {o.get('detail') or ''}",
            )
        verdict = {"confirm": "Confirmed", "downgrade": "Downgraded", "dismiss": "Dismissed"}.get(
            o.get("verdict", ""), o.get("verdict", "")
        )
        sev = (
            f" to {o['severity']}" if o.get("verdict") == "downgrade" and o.get("severity") else ""
        )
        return f"{i.get('title', d.item)}{where}", f"{verdict}{sev}: {o.get('reason') or ''}"
    if d.stage == "importance":
        return f"Importance of {i.get('name', d.item)}", (
            f"{round(o.get('score') or 0)} / 100. {o.get('reason') or ''}"
        )
    if d.stage == "link":
        pct = round(100 * (o.get("probability") or 0))
        return f"{i.get('source')} breaks {i.get('target')}", f"{pct}%: {o.get('reason') or ''}"
    state = {True: "proven", False: "re-scan still flags it", None: "applied"}.get(
        o.get("verified")
    )
    return f"Fix: {i.get('title', d.item)}{where}", f"{o.get('summary') or ''} ({state})"


def _decision_out(d: AgentDecision) -> dict:
    title, summary = _decision_text(d)
    return {
        "id": d.id,
        "stage": d.stage,
        "item": d.item,
        "title": title[:200],
        "summary": summary[:600],
        "model": d.model,
        "prompt_hash": d.prompt_hash,
        "user_verdict": d.user_verdict,
        "user_note": d.user_note,
    }


@router.get("/scans/{scan_id}/decisions")
def list_decisions(scan_id: UUID, db: Session = Depends(user_db)) -> list[dict]:
    """The AI agent's decisions in this scan, with the team's verdict on each."""
    if db.get(Scan, scan_id) is None:
        raise SCAN_NOT_FOUND
    rows = db.scalars(
        select(AgentDecision).where(AgentDecision.scan_id == scan_id).order_by(AgentDecision.id)
    ).all()
    return [_decision_out(d) for d in rows]


@router.put("/scans/{scan_id}/decisions/{decision_id}")
def judge_decision(
    scan_id: UUID,
    decision_id: int,
    body: DecisionVerdict,
    request: Request,
    db: Session = Depends(user_db),
) -> dict:
    """Mark one agent decision as right (accept) or wrong (reject); null clears the mark."""
    d = db.get(AgentDecision, decision_id)
    if d is None or d.scan_id != scan_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, detail="Decision not found")
    d.user_verdict = body.verdict
    d.user_note = (body.note or "").strip() or None if body.verdict else None
    d.user_id = request.state.user.id if body.verdict else None
    d.judged_at = datetime.now(UTC) if body.verdict else None
    db.flush()
    return _decision_out(d)


@router.get("/teams/{team_id}/decisions.jsonl", response_class=PlainTextResponse)
def export_decisions(
    team_id: UUID, judged_only: bool = True, db: Session = Depends(user_db)
) -> PlainTextResponse:
    """The team's agent decisions as JSON lines: what the agent saw, what it decided,
    and the team's verdict. Secrets in the code were masked before they were stored."""
    if my_role(db, team_id) is None:
        raise NOT_FOUND
    _require_admin(db, team_id)
    query = select(AgentDecision).where(AgentDecision.team_id == team_id)
    if judged_only:
        query = query.where(AgentDecision.user_verdict.is_not(None))
    rows = db.scalars(query.order_by(AgentDecision.id).limit(20000)).all()
    lines = [
        json.dumps(
            {
                "scan_id": str(d.scan_id),
                "stage": d.stage,
                "item": d.item,
                "model": d.model,
                "prompt_hash": d.prompt_hash,
                "input": d.input,
                "output": d.output,
                "user_verdict": d.user_verdict,
                "user_note": d.user_note,
            },
            ensure_ascii=False,
        )
        for d in rows
    ]
    return PlainTextResponse(
        "\n".join(lines) + ("\n" if lines else ""), media_type="application/x-ndjson"
    )


# --- CI tokens -------------------------------------------------------------------


def _hash_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


@router.get("/projects/{project_id}/tokens", response_model=list[TokenOut])
def list_tokens(project_id: UUID, db: Session = Depends(user_db)) -> list[ProjectToken]:
    project = _project(db, project_id)
    _require_admin(db, project.team_id)
    return list(
        db.scalars(
            select(ProjectToken)
            .where(ProjectToken.project_id == project_id)
            .order_by(ProjectToken.created_at)
        )
    )


@router.post(
    "/projects/{project_id}/tokens",
    response_model=TokenCreated,
    status_code=status.HTTP_201_CREATED,
)
def create_token(
    project_id: UUID, body: TokenCreate, request: Request, db: Session = Depends(user_db)
) -> dict:
    project = _project(db, project_id)
    _require_admin(db, project.team_id)
    token = "sg_" + secrets.token_urlsafe(32)
    row = ProjectToken(
        project_id=project.id,
        team_id=project.team_id,
        name=body.name.strip(),
        token_hash=_hash_token(token),
        prefix=token[:10],
        created_by=request.state.user.id,
    )
    db.add(row)
    db.flush()
    db.refresh(row)
    db.execute(
        insert(AuditEvent).values(
            team_id=project.team_id,
            user_id=request.state.user.id,
            action="token.create",
            detail=f"{project.name}: {row.name}",
        )
    )
    return {**TokenOut.model_validate(row).model_dump(), "token": token}


@router.delete("/projects/{project_id}/tokens/{token_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_token(project_id: UUID, token_id: UUID, db: Session = Depends(user_db)) -> None:
    project = _project(db, project_id)
    _require_admin(db, project.team_id)
    row = db.get(ProjectToken, token_id)
    if row is None or row.project_id != project.id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, detail="Token not found")
    db.delete(row)


# --- CI endpoint (Bearer token, no cookies) -----------------------------------------

ci = APIRouter(prefix="/api/ci", tags=["ci"])
_BAD_TOKEN = HTTPException(
    status.HTTP_401_UNAUTHORIZED,
    detail="Invalid project token",
    headers={"WWW-Authenticate": "Bearer"},
)


def _ci_identity(authorization: str = Header(default="")) -> tuple[UUID, UUID]:
    scheme, _, token = authorization.partition(" ")
    if scheme.lower() != "bearer" or not token.startswith("sg_") or len(token) > 100:
        raise _BAD_TOKEN
    with session_for(None) as db:
        row = db.execute(
            text("SELECT * FROM sg.resolve_project_token(:h)"), {"h": _hash_token(token)}
        ).first()
    if row is None:
        raise _BAD_TOKEN
    return row.project_id, row.actor


def _ci_view(scan: Scan) -> dict:
    report = scan.report or {}
    verdict = report.get("verdict") or {}
    base = get_settings().base_url.rstrip("/")
    return {
        "id": str(scan.id),
        "status": scan.status,
        "stage": scan.stage,
        "error": scan.error,
        "verdict": scan.verdict,
        "reasons": verdict.get("reasons", []),
        "grade": scan.grade,
        "overall": scan.overall,
        "security": scan.security,
        "quality": scan.quality,
        "deploy": scan.deploy,
        "commit_sha": scan.commit_sha,
        "counts": (report.get("scores") or {}).get("counts"),
        "url": f"{base}/scans/{scan.id}",
    }


@ci.post("/scans", status_code=status.HTTP_202_ACCEPTED)
def ci_start_scan(
    body: CIScanCreate | None = None, identity: tuple[UUID, UUID] = Depends(_ci_identity)
) -> dict:
    project_id, actor = identity
    with session_for(actor) as db:
        project = db.get(Project, project_id)
        if project is None:
            raise _BAD_TOKEN
        scan = _queue_scan(db, project, actor, "ci", body.git_ref if body else None)
        return _ci_view(scan)


@ci.get("/scans/{scan_id}")
def ci_get_scan(scan_id: UUID, identity: tuple[UUID, UUID] = Depends(_ci_identity)) -> dict:
    project_id, actor = identity
    with session_for(actor) as db:
        scan = db.get(Scan, scan_id)
        if scan is None or scan.project_id != project_id:
            raise SCAN_NOT_FOUND
        return _ci_view(scan)
