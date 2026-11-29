from datetime import UTC, datetime
from typing import Annotated

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.api.access import get_visible_case
from app.api.deps import AuthContext, CurrentAuth, DbSession, require_role
from app.api.errors import err
from app.api.views import case_view, evidence_view
from app.repository import audit
from app.repository.models import Case, CaseMember, Evidence, User
router = APIRouter(prefix="/cases", tags=["cases"])


class CaseCreate(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    title: str = Field(min_length=1, max_length=120)
    description: str | None = Field(default=None, max_length=1000)


def _next_case_number(db: Session) -> str:
    prefix = f"CT-{datetime.now(UTC).year}-"
    last = db.scalar(
        select(func.max(Case.case_number)).where(Case.case_number.like(f"{prefix}%"))
    )
    number = int(last.rsplit("-", 1)[1]) + 1 if last else 1
    return f"{prefix}{number:04d}"


@router.post("", status_code=201)
def create_case(
    body: CaseCreate,
    request: Request,
    ctx: Annotated[AuthContext, Depends(require_role("analyst"))],
    db: DbSession,
):
    user_id, role = ctx.user.id, ctx.user.role
    for _ in range(3):  # retry if two requests picked the same number
        case = Case(
            case_number=_next_case_number(db),
            title=body.title,
            description=body.description,
            created_by=user_id,
        )
        db.add(case)
        try:
            db.flush()
            break
        except IntegrityError:
            db.rollback()
    else:
        raise err("INTERNAL_ERROR")

    db.add(CaseMember(case_id=case.id, user_id=user_id))
    audit.log_request(
        db, request,
        actor_id=user_id, actor_role=role,
        event_type="CASE_CREATED", outcome="SUCCESS",
        target_type="case", target_id=case.id,
        details={"case_number": case.case_number},
    )
    db.commit()
    return {"case": case_view(case, role)}


@router.get("")
def list_cases(ctx: CurrentAuth, db: DbSession):
    stmt = select(Case).order_by(Case.case_number.desc())
    if ctx.user.role != "admin":
        stmt = stmt.join(CaseMember, CaseMember.case_id == Case.id).where(
            CaseMember.user_id == ctx.user.id
        )
    return {"cases": [case_view(c, ctx.user.role) for c in db.scalars(stmt)]}


@router.get("/{case_id}")
def get_case(case_id: str, request: Request, ctx: CurrentAuth, db: DbSession):
    case = get_visible_case(request, db, ctx, case_id)
    evidence = db.scalars(
        select(Evidence)
        .where(Evidence.case_id == case.id)
        .order_by(Evidence.registered_at)
    ).all()
    result = {
        "case": case_view(case, ctx.user.role),
        "evidence": [evidence_view(e, ctx.user.role) for e in evidence],
    }
    if ctx.user.role != "viewer":  # viewers never see usernames
        members = db.execute(
            select(User.id, User.username, User.role)
            .join(CaseMember, CaseMember.user_id == User.id)
            .where(CaseMember.case_id == case.id, User.is_active.is_(True))
            .order_by(User.username)
        ).all()
        result["members"] = [
            {"id": m.id, "username": m.username, "role": m.role} for m in members
        ]
    return result