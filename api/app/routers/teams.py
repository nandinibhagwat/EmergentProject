"""Teams and their members. Visibility is enforced by row-level security."""

from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import delete, insert, select, text
from sqlalchemy.exc import IntegrityError, ProgrammingError
from sqlalchemy.orm import Session

from app.deps import user_db
from app.models import AuditEvent, Membership, Team
from app.schemas import MemberAdd, MemberOut, TeamCreate, TeamOut

router = APIRouter(prefix="/api/teams", tags=["teams"])

NOT_FOUND = HTTPException(status.HTTP_404_NOT_FOUND, detail="Team not found")
FORBIDDEN = HTTPException(status.HTTP_403_FORBIDDEN, detail="You need to be a team owner or admin")


def my_role(db: Session, team_id: UUID) -> str | None:
    return db.scalar(text("SELECT sg.my_role(:t)"), {"t": team_id})


@router.get("", response_model=list[TeamOut])
def list_teams(request: Request, db: Session = Depends(user_db)) -> list[TeamOut]:
    rows = db.execute(
        select(Team.id, Team.name, Membership.role)
        .join(Membership, Membership.team_id == Team.id)
        .where(Membership.user_id == request.state.user.id)
        .order_by(Team.created_at)
    ).all()
    return [TeamOut(id=r.id, name=r.name, role=r.role) for r in rows]


@router.post("", response_model=TeamOut, status_code=status.HTTP_201_CREATED)
def create_team(body: TeamCreate, db: Session = Depends(user_db)) -> TeamOut:
    team_id = db.scalar(text("SELECT sg.create_team(:name)"), {"name": body.name})
    return TeamOut(id=team_id, name=body.name, role="owner")


@router.get("/{team_id}/members", response_model=list[MemberOut])
def list_members(team_id: UUID, db: Session = Depends(user_db)) -> list[MemberOut]:
    if my_role(db, team_id) is None:
        raise NOT_FOUND
    rows = db.execute(text("SELECT * FROM sg.team_members(:t)"), {"t": team_id}).all()
    return [MemberOut(user_id=r.user_id, email=r.email, role=r.role) for r in rows]


@router.post("/{team_id}/members", response_model=MemberOut, status_code=status.HTTP_201_CREATED)
def add_member(
    team_id: UUID, body: MemberAdd, request: Request, db: Session = Depends(user_db)
) -> MemberOut:
    role = my_role(db, team_id)
    if role is None:
        raise NOT_FOUND
    if role not in ("owner", "admin"):
        raise FORBIDDEN
    try:
        with db.begin_nested():
            user_id = db.scalar(
                text("SELECT sg.find_user_for_team(:t, :e)"), {"t": team_id, "e": str(body.email)}
            )
            if user_id is None:
                raise HTTPException(status.HTTP_404_NOT_FOUND, detail="No user with that email")
            db.execute(insert(Membership).values(team_id=team_id, user_id=user_id, role=body.role))
    except IntegrityError:
        raise HTTPException(status.HTTP_409_CONFLICT, detail="Already a member") from None
    except ProgrammingError:
        raise FORBIDDEN from None
    db.execute(
        insert(AuditEvent).values(
            team_id=team_id,
            user_id=request.state.user.id,
            action="team.member_add",
            detail=f"{user_id} as {body.role}",
        )
    )
    return MemberOut(user_id=user_id, email=str(body.email), role=body.role)


@router.delete("/{team_id}/members/{user_id}", status_code=status.HTTP_204_NO_CONTENT)
def remove_member(
    team_id: UUID, user_id: UUID, request: Request, db: Session = Depends(user_db)
) -> None:
    role = my_role(db, team_id)
    if role is None:
        raise NOT_FOUND
    if role not in ("owner", "admin"):
        raise FORBIDDEN
    result = db.execute(
        delete(Membership).where(Membership.team_id == team_id, Membership.user_id == user_id)
    )
    if result.rowcount == 0:  # not a member, or an owner (owners cannot be removed)
        raise HTTPException(status.HTTP_404_NOT_FOUND, detail="Member not found or is the owner")
    db.execute(
        insert(AuditEvent).values(
            team_id=team_id,
            user_id=request.state.user.id,
            action="team.member_remove",
            detail=str(user_id),
        )
    )
