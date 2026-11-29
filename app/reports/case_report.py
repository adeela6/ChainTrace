"""Builds the case report: one dict that the JSON and PDF exports both use.

The report holds what an investigator needs to show a case's evidence was
handled properly: the case, each evidence item with its SHA-256, the custody
history from the ledger, and the chain head at export time (test plan
section 12, decision 4). Keeping a copy of that head off the server is what
lets a later verification prove nothing was removed from the chain.

It never includes secrets: no passwords, keys, sessions or file contents.
"""

import json

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.repository.ledger import get_last_block
from app.repository.models import (
    Block,
    Case,
    Evidence,
    User,
    VerificationResult,
    utc_now,
)

REPORT_VERSION = 1

# Plain-English names for ledger events.
EVENT_NAMES = {
    "REGISTER": "Registered",
    "TRANSFER": "Transfer started",
    "ACCEPT": "Transfer accepted",
}


def build_case_report(db: Session, case: Case, exported_by: User) -> dict:
    usernames = _UsernameLookup(db)
    head = get_last_block(db)

    evidence = db.scalars(
        select(Evidence)
        .where(Evidence.case_id == case.id)
        .order_by(Evidence.registered_at)
    ).all()

    return {
        "report_version": REPORT_VERSION,
        "generated_at": utc_now(),
        "generated_by": exported_by.username,
        "chain_head": {
            "head_index": head["index"],
            "head_hash": head["block_hash"],
        },
        "case": {
            "id": case.id,
            "case_number": case.case_number,
            "title": case.title,
            "description": case.description,
            "created_by": usernames.get(case.created_by),
            "created_at": case.created_at,
        },
        "evidence": [_evidence_entry(db, item, usernames) for item in evidence],
        "last_verification": _last_verification(db, case.id),
    }


def _evidence_entry(db: Session, item: Evidence, usernames: "_UsernameLookup") -> dict:
    blocks = db.scalars(
        select(Block).where(Block.evidence_id == item.id).order_by(Block.index)
    ).all()
    return {
        "id": item.id,
        "original_filename": item.original_filename,
        "mime_type": item.mime_type,
        "size_bytes": item.size_bytes,
        "sha256": item.sha256,
        "registered_by": usernames.get(item.registered_by),
        "registered_at": item.registered_at,
        "current_custodian": usernames.get(item.current_custodian_id),
        "custody_history": [_history_entry(block, usernames) for block in blocks],
    }


def _history_entry(block: Block, usernames: "_UsernameLookup") -> dict:
    payload = json.loads(block.payload_json)
    entry = {
        "block_index": block.index,
        "timestamp": block.timestamp,
        "event": block.event_type,
        "event_name": EVENT_NAMES.get(block.event_type, block.event_type),
        "actor": usernames.get(block.actor_id),
        "block_hash": block.block_hash,
    }
    if block.event_type == "TRANSFER":
        entry["from"] = usernames.get(payload.get("from_user_id"))
        entry["to"] = usernames.get(payload.get("to_user_id"))
        entry["reason"] = payload.get("reason")
    return entry


def _last_verification(db: Session, case_id: str) -> dict | None:
    """The newest verification of this case, or None if it was never verified."""
    row = db.scalar(
        select(VerificationResult)
        .where(
            VerificationResult.scope == "case",
            VerificationResult.target_id == case_id,
        )
        .order_by(VerificationResult.run_at.desc())
        .limit(1)
    )
    if row is None:
        return None
    result = json.loads(row.result_json)
    return {
        "status": row.status,
        "run_at": row.run_at,
        "head_index": result.get("head_index"),
        "head_hash": result.get("head_hash"),
    }


class _UsernameLookup:
    """Turns user ids into usernames, asking the database once per user."""

    def __init__(self, db: Session):
        self._db = db
        self._names: dict[str, str] = {}

    def get(self, user_id: str | None) -> str | None:
        if user_id is None:
            return None
        if user_id not in self._names:
            user = self._db.get(User, user_id)
            self._names[user_id] = user.username if user else "unknown user"
        return self._names[user_id]
