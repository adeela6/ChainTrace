import json
from pathlib import Path

from fastapi import Request
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.engine.verify import verify_chain
from app.repository import audit, ledger
from app.repository.models import Block, Evidence, User, VerificationResult


def _anchor_head(db: Session) -> dict | None:
    """The LONGEST chain head ever recorded (oldest run wins a tie). Using the longest, not
    the latest, means a failed run after truncation cannot lower the bar and hide it."""
    head_index = func.json_extract(VerificationResult.result_json, "$.head_index")
    row = db.scalar(
        select(VerificationResult)
        .where(head_index.is_not(None))
        .order_by(head_index.desc(), VerificationResult.run_at.asc())
        .limit(1)
    )
    if row is None:
        return None  # the very first verification passes CHAIN_HEAD_CONSISTENT
    data = json.loads(row.result_json)
    return {"head_index": data["head_index"], "head_hash": data["head_hash"]}


def run_verification(
    request: Request, db: Session, user: User, *, scope: str, target_id: str | None = None
) -> dict:
    """Runs B's verifier over the whole chain, stores the result and audits it."""
    settings = request.app.state.settings
    actor_id, actor_role = user.id, user.role
    storage = Path(settings.STORAGE_DIR)

    stmt = select(Evidence)
    if scope == "case":
        stmt = stmt.where(Evidence.case_id == target_id)
    elif scope == "evidence":
        stmt = stmt.where(Evidence.id == target_id)
    evidence = db.scalars(stmt).all()
    # Link, index and hash checks always cover the whole chain; signature and custody
    # checks cover only the evidence in scope (None = everything).
    evidence_ids = None if scope == "chain" else [e.id for e in evidence]

    blocks = [ledger.row_to_block(r) for r in db.scalars(select(Block).order_by(Block.index))]
    # Every user's public key, including deactivated ones: old blocks must still verify.
    public_keys = {u.id: u.public_key for u in db.scalars(select(User)) if u.public_key}
    files = {e.id: storage / e.stored_filename for e in evidence}

    result = verify_chain(
        blocks, public_keys, files,
        evidence_ids=evidence_ids, last_head=_anchor_head(db),
        scope=scope, target_id=target_id, run_by=actor_id,
    )
    head = result.get("head") or {}
    result["head_index"] = head.get("head_index")  # top-level too, as the test plan expects
    result["head_hash"] = head.get("head_hash")

    db.add(
        VerificationResult(
            id=result["verification_id"],
            scope=scope,
            target_id=target_id,
            status=result["status"],
            result_json=json.dumps(result, ensure_ascii=False),
            run_by=actor_id,
            run_at=result["run_at"],
        )
    )
    audit.log_request(
        db, request,
        actor_id=actor_id, actor_role=actor_role,
        event_type="VERIFICATION_RUN",
        outcome="SUCCESS" if result["status"] == "PASS" else "FAILURE",
        target_type=scope, target_id=target_id,
        details={
            "scope": scope,
            "status": result["status"],
            "verification_id": result["verification_id"],
            "blocks_checked": result["blocks_checked"],
            "duration_ms": result["duration_ms"],
            "head_index": result["head_index"],
            "head_hash": result["head_hash"],
            "first_failure": result["first_failure"],
        },
    )
    db.commit()
    return result