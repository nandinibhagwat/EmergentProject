"""Projects: a repo (and optional preview URL) that Shipgate will scan."""

from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import delete, insert, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.deps import user_db
from app.models import AuditEvent, Project, Scan
from app.routers.teams import FORBIDDEN, NOT_FOUND, my_role
from app.schemas import ProjectCreate, ProjectListItem, ProjectOut

router = APIRouter(prefix="/api", tags=["projects"])

PROJECT_NOT_FOUND = HTTPException(status.HTTP_404_NOT_FOUND, detail="Project not found")


@router.get("/teams/{team_id}/projects", response_model=list[ProjectListItem])
def list_projects(team_id: UUID, db: Session = Depends(user_db)) -> list[dict]:
    if my_role(db, team_id) is None:
        raise NOT_FOUND
    projects = db.scalars(
        select(Project).where(Project.team_id == team_id).order_by(Project.created_at)
    ).all()
    latest = (
        select(Scan)
        .where(Scan.team_id == team_id, Scan.status != "cancelled")
        .distinct(Scan.project_id)
        .order_by(Scan.project_id, Scan.created_at.desc())
    )
    by_project = {s.project_id: s for s in db.scalars(latest)}
    out = []
    for p in projects:
        item = ProjectOut.model_validate(p).model_dump()
        s = by_project.get(p.id)
        item["latest_scan"] = (
            None
            if s is None
            else {
                "id": s.id,
                "status": s.status,
                "grade": s.grade,
                "overall": s.overall,
                "verdict": s.verdict,
                "finished_at": s.finished_at,
            }
        )
        out.append(item)
    return out


@router.post(
    "/teams/{team_id}/projects", response_model=ProjectOut, status_code=status.HTTP_201_CREATED
)
def create_project(
    team_id: UUID, body: ProjectCreate, request: Request, db: Session = Depends(user_db)
) -> Project:
    if my_role(db, team_id) is None:
        raise NOT_FOUND
    user_id = request.state.user.id
    try:
        with db.begin_nested():
            project = Project(team_id=team_id, created_by=user_id, **body.model_dump())
            db.add(project)
            db.flush()
    except IntegrityError:
        raise HTTPException(
            status.HTTP_409_CONFLICT, detail="This team already has a project with that name"
        ) from None
    db.execute(
        insert(AuditEvent).values(
            team_id=team_id, user_id=user_id, action="project.create", detail=body.name
        )
    )
    db.refresh(project)
    return project


@router.get("/projects/{project_id}", response_model=ProjectOut)
def get_project(project_id: UUID, db: Session = Depends(user_db)) -> Project:
    # No team filter needed for safety: RLS hides projects of other teams.
    project = db.get(Project, project_id)
    if project is None:
        raise PROJECT_NOT_FOUND
    return project


@router.delete("/projects/{project_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_project(project_id: UUID, request: Request, db: Session = Depends(user_db)) -> None:
    project = db.get(Project, project_id)
    if project is None:
        raise PROJECT_NOT_FOUND
    if my_role(db, project.team_id) not in ("owner", "admin"):
        raise FORBIDDEN
    db.execute(delete(Project).where(Project.id == project_id))
    db.execute(
        insert(AuditEvent).values(
            team_id=project.team_id,
            user_id=request.state.user.id,
            action="project.delete",
            detail=project.name,
        )
    )
