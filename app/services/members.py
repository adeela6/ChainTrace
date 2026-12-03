"""Case membership: who can see a case, and who can receive its evidence.

Rules (docs/completion-audit.md, agreed Nov 30 2026):
- An admin, or the analyst who created the case, manages its members.
- Only active analysts and viewers can be added; admins are never members.
- Nobody can be removed if that would strand evidence: the case creator, the
  current custodian of any evidence in the case, or the receiver of a pending
  transfer of that evidence.
Failures use one generic message each, so a reply never says which rule failed.
"""

from uuid import UUID

from fastapi import Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.errors import AppError, err
from app.engine import custody
from app.repository import audit, ledger
from app.repository.models import Case, CaseMember, Evidence, User

MEMBER_ROLES = frozenset({"analyst", "viewer"})
CANT_ADD = "This user can't be added to the case."
CANT_REMOVE = "This member can't be removed from the case."


def _parse_id(raw: str) -> str | None:
    try:
        return str(UUID(str(raw)))
    except ValueError:
        return None


def _log(request, db, actor: User, case: Case, user_id, action: str, outcome: str, error_code=None):
    details = {"case_id": case.id, "user_id": user_id, "action": action}
    if error_code:
        details["error_code"] = error_code
    audit.log_request(
        db, request,
        actor_id=actor.id, actor_role=actor.role,
        event_type=audit.CASE_MEMBER_CHANGED,
        outcome=outcome,
        target_type="case", target_id=case.id,
        details=details,
        commit=outcome != "SUCCESS",
    )


def _reject(request, db, actor, case, user_id, action, code: str, message: str | None = None) -> AppError:
    db.rollback()
    outcome = "DENIED" if code == "FORBIDDEN" else "FAILURE"
    _log(request, db, actor, case, user_id, action, outcome, error_code=code)
    return err(code, message)


def manages(actor: User, case: Case) -> bool:
    """Admins manage every case; analysts only the cases they created."""
    return actor.role == "admin" or case.created_by == actor.id


def require_manager(request: Request, db: Session, actor: User, case: Case, user_id, action: str) -> None:
    if manages(actor, case):
        return
    raise _reject(request, db, actor, case, user_id, action, "FORBIDDEN")


def member_view(user: User) -> dict:
    return {"id": user.id, "username": user.username, "role": user.role}


def add_member(request: Request, db: Session, actor: User, case: Case, raw_user_id: str) -> tuple[dict, bool]:
    """Returns (member, created). Adding someone who is already a member changes nothing."""
    user_id = _parse_id(raw_user_id)
    require_manager(request, db, actor, case, user_id, "added")

    user = db.get(User, user_id) if user_id else None
    if user is None or not user.is_active or user.role not in MEMBER_ROLES:
        raise _reject(request, db, actor, case, user_id, "added", "VALIDATION_ERROR", CANT_ADD)

    if db.get(CaseMember, (case.id, user.id)):
        return member_view(user), False

    db.add(CaseMember(case_id=case.id, user_id=user.id))
    _log(request, db, actor, case, user.id, "added", "SUCCESS")
    db.commit()
    return member_view(user), True


def _holds_evidence(db: Session, case: Case, user_id: str) -> bool:
    """Custodian of any evidence in the case, or the receiver of a pending transfer."""
    for evidence in db.scalars(select(Evidence).where(Evidence.case_id == case.id)):
        if evidence.current_custodian_id == user_id:
            return True
        state = custody.custody_state(ledger.get_evidence_blocks(db, evidence.id), evidence.id) or {}
        pending = state.get("pending")
        if state.get("custodian") == user_id or (pending and pending.get("to_user_id") == user_id):
            return True
    return False


def remove_member(request: Request, db: Session, actor: User, case: Case, raw_user_id: str) -> None:
    user_id = _parse_id(raw_user_id)
    require_manager(request, db, actor, case, user_id, "removed")

    membership = db.get(CaseMember, (case.id, user_id)) if user_id else None
    if membership is None:
        raise _reject(request, db, actor, case, user_id, "removed", "NOT_FOUND")
    if user_id == case.created_by or _holds_evidence(db, case, user_id):
        raise _reject(request, db, actor, case, user_id, "removed", "VALIDATION_ERROR", CANT_REMOVE)

    db.delete(membership)
    _log(request, db, actor, case, user_id, "removed", "SUCCESS")
    db.commit()


def candidates(db: Session, case: Case) -> list[dict]:
    """Active analysts and viewers who aren't members yet (for the add-member picker)."""
    members = select(CaseMember.user_id).where(CaseMember.case_id == case.id)
    users = db.scalars(
        select(User)
        .where(User.is_active.is_(True), User.role.in_(MEMBER_ROLES), User.id.not_in(members))
        .order_by(User.username)
    )
    return [member_view(u) for u in users]
