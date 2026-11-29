from uuid import UUID

from fastapi import Request
from sqlalchemy.orm import Session

from app.api.deps import AuthContext
from app.api.errors import err
from app.repository import audit
from app.repository.models import Case, CaseMember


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