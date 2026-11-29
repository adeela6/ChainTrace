import json
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, Query, Request
from sqlalchemy import func, select

from app.api.access import get_visible_case, get_visible_evidence
from app.api.deps import AuthContext, DbSession, require_role
from app.repository.models import VerificationResult
from app.services.verification import run_verification

router = APIRouter(tags=["verification"])

Verifier = Annotated[AuthContext, Depends(require_role("admin", "analyst"))]


@router.post("/verify/chain")
def verify_whole_chain(request: Request, ctx: Verifier, db: DbSession):
    return run_verification(request, db, ctx.user, scope="chain")


@router.post("/verify/case/{case_id}")
def verify_case(case_id: str, request: Request, ctx: Verifier, db: DbSession):
    case = get_visible_case(request, db, ctx, case_id)  # 404 for non-members
    return run_verification(request, db, ctx.user, scope="case", target_id=case.id)


@router.post("/verify/evidence/{evidence_id}")
def verify_evidence(evidence_id: str, request: Request, ctx: Verifier, db: DbSession):
    evidence = get_visible_evidence(request, db, ctx, evidence_id)
    return run_verification(request, db, ctx.user, scope="evidence", target_id=evidence.id)


@router.get(
    "/verifications", dependencies=[Depends(require_role("admin", "analyst"))]
)
def list_verifications(
    db: DbSession,
    scope: Annotated[Literal["chain", "case", "evidence"] | None, Query()] = None,
    status: Annotated[Literal["PASS", "FAIL"] | None, Query()] = None,
    target_id: Annotated[str | None, Query(max_length=64)] = None,
    limit: Annotated[int, Query(ge=1, le=100)] = 25,
    offset: Annotated[int, Query(ge=0)] = 0,
):
    stmt = select(VerificationResult)
    if scope:
        stmt = stmt.where(VerificationResult.scope == scope)
    if status:
        stmt = stmt.where(VerificationResult.status == status)
    if target_id:
        stmt = stmt.where(VerificationResult.target_id == target_id)
    total = db.scalar(select(func.count()).select_from(stmt.subquery()))
    rows = db.scalars(
        stmt.order_by(VerificationResult.run_at.desc(), VerificationResult.id.desc())
        .limit(limit)
        .offset(offset)
    )
    return {
        "verifications": [
            {
                "id": r.id,
                "scope": r.scope,
                "target_id": r.target_id,
                "status": r.status,
                "run_by": r.run_by,
                "run_at": r.run_at,
                "result": json.loads(r.result_json),
            }
            for r in rows
        ],
        "total": total,
        "limit": limit,
        "offset": offset,
    }