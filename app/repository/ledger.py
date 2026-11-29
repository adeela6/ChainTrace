import json

from sqlalchemy import func, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.engine.blocks import create_genesis_block, validate_new_block
from app.engine.hashing import canonical_json
from app.repository.models import Block, Evidence


def block_to_row(block: dict) -> Block:
    return Block(
        index=block["index"],
        block_id=block["block_id"],
        timestamp=block["timestamp"],
        case_id=block["case_id"],
        evidence_id=block["evidence_id"],
        event_type=block["event_type"],
        actor_id=block["actor_id"],
        key_fingerprint=block["key_fingerprint"],
        payload_json=canonical_json(block["payload"]).decode("utf-8"),
        prev_hash=block["prev_hash"],
        signature=block["signature"],
        block_hash=block["block_hash"],
    )


def row_to_block(row: Block) -> dict:
    return {
        "index": row.index,
        "block_id": row.block_id,
        "timestamp": row.timestamp,
        "case_id": row.case_id,
        "evidence_id": row.evidence_id,
        "event_type": row.event_type,
        "actor_id": row.actor_id,
        "key_fingerprint": row.key_fingerprint,
        "payload": json.loads(row.payload_json),
        "prev_hash": row.prev_hash,
        "signature": row.signature,
        "block_hash": row.block_hash,
    }


def get_last_block(db: Session) -> dict | None:
    row = db.scalar(select(Block).order_by(Block.index.desc()).limit(1))
    return row_to_block(row) if row else None


def append_block(db: Session, block: dict, signer_public_key_b64: str | None = None) -> None:
     
    validate_new_block(get_last_block(db), block, signer_public_key_b64)
    db.add(block_to_row(block))
    db.flush()


def ensure_genesis(db: Session) -> None:
    if get_last_block(db) is not None:
        return
    try:
        append_block(db, create_genesis_block())
        db.commit()
    except IntegrityError:  # another process created it first
        db.rollback()



def get_evidence_blocks(db: Session, evidence_id: str) -> list[dict]:
    rows = db.scalars(
        select(Block).where(Block.evidence_id == evidence_id).order_by(Block.index)
    )
    return [row_to_block(r) for r in rows]


def find_transfer_block(db: Session, transfer_id: str) -> dict | None:
    row = db.scalar(
        select(Block).where(
            Block.event_type == "TRANSFER",
            func.json_extract(Block.payload_json, "$.transfer_id") == transfer_id,
        )
    )
    return row_to_block(row) if row else None


def take_write_lock(db: Session, evidence_id: str) -> None:
    """Call BEFORE reading the custody state. A no-op UPDATE takes SQLite's write
    lock, so nobody else can append between our read and our insert."""
    db.execute(
        update(Evidence)
        .where(Evidence.id == evidence_id)
        .values(current_custodian_id=Evidence.current_custodian_id)
        .execution_options(synchronize_session=False)
    )


def current_head(db: Session) -> dict | None:
    """The chain head recorded in exports and verification results."""
    last = get_last_block(db)
    if last is None:
        return None
    return {"head_index": last["index"], "head_hash": last["block_hash"]}
