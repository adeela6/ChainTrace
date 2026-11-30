import logging
from pathlib import Path

from fastapi import Request
from sqlalchemy.orm import Session

from app.api.security import verify_password
from app.core.errors import ERROR_CODES, AppError, err
from app.engine import custody
from app.engine.blocks import ACCEPT, TRANSFER, build_block
from app.engine.exceptions import CustodyError, EngineError, KeyManagementError
from app.engine.hashing import hash_file
from app.engine.keys import decrypt_private_key
from app.repository import audit, ledger
from app.repository.models import CaseMember, Evidence, User, new_id

logger = logging.getLogger("chaintrace")

DENIED_CODES = {"NOT_CUSTODIAN", "NOT_RECEIVER"}


def _reject(
    request: Request, db: Session, *, actor_id, actor_role, target_type, target_id, code
) -> AppError:
   
    db.rollback()
    audit.log_request(
        db, request,
        actor_id=actor_id, actor_role=actor_role,
        event_type="TRANSFER_REJECTED",
        outcome="DENIED" if code in DENIED_CODES else "FAILURE",
        target_type=target_type, target_id=target_id,
        details={"error_code": code},
        commit=True,
    )
    if code in ERROR_CODES:
        return err(code)
    logger.error("Engine code %s is not in the API error table", code)
    return err("INTERNAL_ERROR")


def reauthenticate(
    request: Request, db: Session, user: User, password: str, *, target_type: str, target_id: str
) -> None:
    
    settings = request.app.state.settings
    limiter = request.app.state.limiter
    actor_id, actor_role = user.id, user.role
    ip = request.client.host if request.client else "unknown"
    key = ("login", ip, user.username.lower())  # same key login uses

    if not limiter.under_limit(key, settings.RATE_LIMIT_LOGIN):
        audit.log_request(
            db, request,
            actor_id=actor_id, actor_role=actor_role,
            event_type="RATE_LIMITED", outcome="DENIED",
            details={"scope": "login"}, commit=True,
        )
        raise err("RATE_LIMITED")

    if verify_password(user.password_hash, password):
        return

    limiter.allow(key, settings.RATE_LIMIT_LOGIN)  # records the failed attempt
    raise _reject(
        request, db, actor_id=actor_id, actor_role=actor_role,
        target_type=target_type, target_id=target_id, code="REAUTH_FAILED",
    )


def _sign_and_append(
    db: Session, *, user: User, evidence: Evidence, event_type: str, payload: dict, master_key: str
) -> dict:
    if not user.encrypted_private_key or not user.public_key:
        raise KeyManagementError("User has no signing key")
    private_key = decrypt_private_key(user.encrypted_private_key, master_key)
    block = build_block(
        ledger.get_last_block(db),
        event_type=event_type,
        case_id=evidence.case_id,
        evidence_id=evidence.id,
        actor_id=user.id,
        payload=payload,
        private_key=private_key,
    )
    ledger.append_block(db, block, signer_public_key_b64=user.public_key)
    return block


def _valid_recipient(db: Session, case_id: str, to_user_id: str) -> bool:
    """Active analyst who is a member of the case (not-the-sender is B's rule)."""
    recipient = db.get(User, to_user_id)
    return bool(
        recipient
        and recipient.is_active
        and recipient.role == "analyst"
        and db.get(CaseMember, (case_id, recipient.id))
    )


def create_transfer(
    *, request: Request, db: Session, user: User, evidence: Evidence,
    to_user_id: str, reason: str, master_key: str,
) -> dict:
    actor_id, actor_role, evidence_id = user.id, user.role, evidence.id

    def reject(code: str) -> AppError:
        return _reject(
            request, db, actor_id=actor_id, actor_role=actor_role,
            target_type="evidence", target_id=evidence_id, code=code,
        )

    try:
        ledger.take_write_lock(db, evidence_id)
        state = custody.custody_state(ledger.get_evidence_blocks(db, evidence_id), evidence_id)
        transfer_id = new_id()
        custody.check_transfer(
            state, actor_id, transfer_id, actor_id, to_user_id, evidence.sha256
        )
        if not _valid_recipient(db, evidence.case_id, to_user_id):
            raise CustodyError("INVALID_RECIPIENT", "invalid recipient")
        block = _sign_and_append(
            db, user=user, evidence=evidence, event_type=TRANSFER, master_key=master_key,
            payload={
                "transfer_id": transfer_id,
                "from_user_id": actor_id,
                "to_user_id": to_user_id,
                "evidence_sha256": evidence.sha256,
                "reason": reason,
            },
        )
        audit.log_request(
            db, request,
            actor_id=actor_id, actor_role=actor_role,
            event_type="TRANSFER_CREATED", outcome="SUCCESS",
            target_type="evidence", target_id=evidence_id,
            details={"transfer_id": transfer_id, "block_index": block["index"]},
        )
        db.commit()
    except EngineError as exc:
        raise reject(exc.code) from None
    except KeyManagementError:
        logger.exception("Could not sign TRANSFER block")
        raise reject("INTERNAL_ERROR") from None

    return {
        "id": transfer_id,
        "evidence_id": evidence_id,
        "to_user_id": to_user_id,
        "status": "PENDING",
        "block_index": block["index"],
    }


def accept_transfer(
    *, request: Request, db: Session, user: User, evidence: Evidence,
    transfer_id: str, master_key: str,
) -> dict:
    actor_id, actor_role, evidence_id = user.id, user.role, evidence.id
    storage_dir = request.app.state.settings.STORAGE_DIR

    def reject(code: str) -> AppError:
        return _reject(
            request, db, actor_id=actor_id, actor_role=actor_role,
            target_type="evidence", target_id=evidence_id, code=code,
        )

    try:
        ledger.take_write_lock(db, evidence_id)
        state = custody.custody_state(ledger.get_evidence_blocks(db, evidence_id), evidence_id)

        # The receiver "confirms the hash they got": we re-hash the stored file now.
        # Only done once the transfer is pending and addressed to this user.
        pending = (state or {}).get("pending")
        current_hash = None
        if pending and pending["transfer_id"] == transfer_id and pending["to_user_id"] == actor_id:
            try:
                current_hash = hash_file(Path(storage_dir) / evidence.stored_filename)
            except FileNotFoundError:
                raise CustodyError("HASH_MISMATCH", "stored file is missing") from None

        custody.check_accept(state, actor_id, transfer_id, current_hash)
        block = _sign_and_append(
            db, user=user, evidence=evidence, event_type=ACCEPT, master_key=master_key,
            payload={"transfer_id": transfer_id, "evidence_sha256": current_hash},
        )
        # Custody moves only now that the ACCEPT block exists (rule 5).
        evidence.current_custodian_id = custody.apply_block(state, block)["custodian"]
        audit.log_request(
            db, request,
            actor_id=actor_id, actor_role=actor_role,
            event_type="TRANSFER_ACCEPTED", outcome="SUCCESS",
            target_type="evidence", target_id=evidence_id,
            details={"transfer_id": transfer_id, "block_index": block["index"]},
        )
        db.commit()
    except EngineError as exc:
        raise reject(exc.code) from None
    except KeyManagementError:
        logger.exception("Could not sign ACCEPT block")
        raise reject("INTERNAL_ERROR") from None

    return {
        "id": transfer_id,
        "evidence_id": evidence_id,
        "status": "ACCEPTED",
        "block_index": block["index"],
    }