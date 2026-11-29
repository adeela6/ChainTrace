from uuid import UUID

from fastapi import Request
from sqlalchemy.orm import Session

from app.api.deps import AuthContext
from app.api.errors import err
from app.repository import audit, ledger
from app.repository.models import Case, CaseMember, Evidence


def get_visible_case(
    request: Request, db: Session, ctx: AuthContext, raw_id: str
) -> Case:
    """Admins see every case. Everyone else must be a member. Anything else is
    NOT_FOUND, identical for fake IDs and hidden cases, and is audited."""
    case = None
    try:
        case = db.get(Case, str(UUID(raw_id)))
    except ValueError:
        pass  # not a UUID: treated exactly like a missing case

    if case is not None and (
        ctx.user.role == "admin" or db.get(CaseMember, (case.id, ctx.user.id))
    ):
        return case

    audit.log_request(
        db, request,
        actor_id=ctx.user.id, actor_role=ctx.user.role,
        event_type="ACCESS_DENIED", outcome="DENIED",
        target_type="case", target_id=case.id if case else None,
        details={"reason": "NOT_FOUND"},
        commit=True,
    )
    raise err("NOT_FOUND")



def _deny_not_found(request, db, ctx, target_type: str, target_id: str | None):
    audit.log_request(
        db, request,
        actor_id=ctx.user.id, actor_role=ctx.user.role,
        event_type="ACCESS_DENIED", outcome="DENIED",
        target_type=target_type, target_id=target_id,
        details={"reason": "NOT_FOUND"},
        commit=True,
    )
    return err("NOT_FOUND")


def get_visible_evidence(
    request: Request, db: Session, ctx: AuthContext, raw_id: str
) -> Evidence:
    evidence = None
    try:
        evidence = db.get(Evidence, str(UUID(raw_id)))
    except ValueError:
        pass
    if evidence is None:
        raise _deny_not_found(request, db, ctx, "evidence", None)
    get_visible_case(request, db, ctx, evidence.case_id)  # 404 if not a member
    return evidence


def get_visible_transfer_evidence(
    request: Request, db: Session, ctx: AuthContext, raw_id: str
) -> Evidence:
    """Finds the evidence a transfer belongs to. Unknown transfer, bad UUID and
    'not a member of that case' all give the same 404."""
    block = None
    try:
        block = ledger.find_transfer_block(db, str(UUID(raw_id)))
    except ValueError:
        pass
    evidence = db.get(Evidence, block["evidence_id"]) if block else None
    if evidence is None:
        raise _deny_not_found(request, db, ctx, "transfer", None)
    get_visible_case(request, db, ctx, evidence.case_id)
    return evidence