"""Case membership routes (A). Rules live in app/services/members.py.

Order of checks, as everywhere: session (401) -> role (403, before any lookup)
-> case lookup and membership (404) -> "manages this case?" (403).
"""

from typing import Annotated

from fastapi import APIRouter, Depends, Request, Response
from pydantic import BaseModel, ConfigDict, Field

from app.api.access import get_visible_case
from app.api.deps import AuthContext, DbSession, require_role
from app.api.errors import err
from app.repository import audit
from app.services import members as member_service

router = APIRouter(prefix="/cases", tags=["case members"])

Manager = Annotated[AuthContext, Depends(require_role("admin", "analyst"))]


class MemberAdd(BaseModel):
    model_config = ConfigDict(extra="forbid")

    user_id: str = Field(min_length=1, max_length=64)


@router.post("/{case_id}/members", status_code=201)
def add_case_member(case_id: str, body: MemberAdd, request: Request, response: Response,
                    ctx: Manager, db: DbSession):
    case = get_visible_case(request, db, ctx, case_id)
    member, created = member_service.add_member(request, db, ctx.user, case, body.user_id)
    if not created:
        response.status_code = 200  # already a member: nothing changed, nothing appended
    return {"member": member, "created": created}


@router.delete("/{case_id}/members/{user_id}")
def remove_case_member(case_id: str, user_id: str, request: Request, ctx: Manager, db: DbSession):
    case = get_visible_case(request, db, ctx, case_id)
    member_service.remove_member(request, db, ctx.user, case, user_id)
    return {"removed": True}


@router.get("/{case_id}/members/candidates")
def member_candidates(case_id: str, request: Request, ctx: Manager, db: DbSession):
    """Who could be added. Only for someone who manages the case."""
    case = get_visible_case(request, db, ctx, case_id)
    if not member_service.manages(ctx.user, case):
        # Only listing was attempted, so this is ACCESS_DENIED, not CASE_MEMBER_CHANGED.
        audit.log_request(
            db, request,
            actor_id=ctx.user.id, actor_role=ctx.user.role,
            event_type="ACCESS_DENIED", outcome="DENIED",
            target_type="case", target_id=case.id,
            details={"reason": "NOT_CASE_MANAGER", "path": request.url.path},
            commit=True,
        )
        raise err("FORBIDDEN")
    return {"candidates": member_service.candidates(db, case)}
