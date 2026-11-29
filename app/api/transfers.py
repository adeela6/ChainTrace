from typing import Annotated

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel, ConfigDict, Field

from app.api.access import get_visible_evidence, get_visible_transfer_evidence
from app.api.deps import AuthContext, DbSession, require_role
from app.api.ratelimit import enforce_rate_limit
from app.api.views import evidence_view
from app.services.transfers import accept_transfer, create_transfer, reauthenticate

router = APIRouter(tags=["transfers"])


class TransferCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    to_user_id: str = Field(min_length=1, max_length=64)
    reason: str = Field(min_length=1, max_length=1000)
    password: str = Field(min_length=1, max_length=1024)


class AcceptRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    password: str = Field(min_length=1, max_length=1024)


def _limit(request: Request, db, ctx: AuthContext) -> None:
    enforce_rate_limit(  # 10/min per user, shared by transfer and accept
        request, db,
        scope="transfer", key=(ctx.user.id,),
        spec=request.app.state.settings.RATE_LIMIT_TRANSFER,
        actor_id=ctx.user.id, actor_role=ctx.user.role,
    )


@router.post("/evidence/{evidence_id}/transfers", status_code=201)
def create_transfer_route(
    evidence_id: str,
    body: TransferCreate,
    request: Request,
    ctx: Annotated[AuthContext, Depends(require_role("analyst"))],
    db: DbSession,
):
    _limit(request, db, ctx)
    evidence = get_visible_evidence(request, db, ctx, evidence_id)
    reauthenticate(
        request, db, ctx.user, body.password,
        target_type="evidence", target_id=evidence.id,
    )
    transfer = create_transfer(
        request=request, db=db, user=ctx.user, evidence=evidence,
        to_user_id=body.to_user_id, reason=body.reason,
        master_key=request.app.state.settings.CHAINTRACE_MASTER_KEY,
    )
    return {"transfer": transfer}


@router.post("/transfers/{transfer_id}/accept", status_code=201)
def accept_transfer_route(
    transfer_id: str,
    body: AcceptRequest,
    request: Request,
    ctx: Annotated[AuthContext, Depends(require_role("analyst"))],
    db: DbSession,
):
    _limit(request, db, ctx)
    evidence = get_visible_transfer_evidence(request, db, ctx, transfer_id)
    reauthenticate(
        request, db, ctx.user, body.password,
        target_type="evidence", target_id=evidence.id,
    )
    transfer = accept_transfer(
        request=request, db=db, user=ctx.user, evidence=evidence,
        transfer_id=transfer_id,
        master_key=request.app.state.settings.CHAINTRACE_MASTER_KEY,
    )
    return {"transfer": transfer, "evidence": evidence_view(evidence, ctx.user.role)}