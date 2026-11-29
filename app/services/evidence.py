import codecs
import logging
import os
import re
from pathlib import Path
from uuid import uuid4

from fastapi import Request
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.api.errors import err
from app.engine.blocks import REGISTER, build_block
from app.engine.exceptions import BlockError, KeyManagementError
from app.engine.hashing import hash_file
from app.engine.keys import decrypt_private_key
from app.repository import audit, ledger
from app.repository.models import Evidence, User, new_id

logger = logging.getLogger("chaintrace")
CHUNK = 64 * 1024

FILE_TYPES = {
    "txt": ("text/plain", "text"),
    "log": ("text/plain", "text"),
    "csv": ("text/csv", "text"),
    "json": ("application/json", "text"),
    "pdf": ("application/pdf", "pdf"),
    "png": ("image/png", "png"),
    "jpg": ("image/jpeg", "jpg"),
    "zip": ("application/zip", "zip"),
}
SIGNATURES = {
    "pdf": (b"%PDF-",),
    "png": (b"\x89PNG\r\n\x1a\n",),
    "jpg": (b"\xff\xd8\xff",),
    "zip": (b"PK\x03\x04", b"PK\x05\x06"),
}





def append_register_block(
    db: Session, *, user: User, evidence: Evidence, master_key: str
) -> int:
     
    if not user.encrypted_private_key or not user.public_key:
        raise KeyManagementError("User has no signing key")
    private_key = decrypt_private_key(user.encrypted_private_key, master_key)
    block = build_block(
        ledger.get_last_block(db),
        event_type=REGISTER,
        case_id=evidence.case_id,
        evidence_id=evidence.id,
        actor_id=user.id,
        payload={
            "evidence_sha256": evidence.sha256,
            "size_bytes": evidence.size_bytes,
            "mime_type": evidence.mime_type,
            "original_filename": evidence.original_filename,
        },
        private_key=private_key,
    )
    ledger.append_block(db, block, signer_public_key_b64=user.public_key)
    return block["index"]


# File checks
_UNSAFE_NAME_CHARS = re.compile(r"[\x00-\x1f\x7f/\\]")


def sanitize_filename(raw: str | None) -> str:
    """For display only. The name is NEVER used in a storage path."""
    name = _UNSAFE_NAME_CHARS.sub("", raw or "").strip() or "unnamed"
    if len(name) > 255:
        ext = Path(name).suffix[:20]
        name = name[: 255 - len(ext)] + ext
    return name


def get_extension(name: str) -> str:
    return Path(name).suffix.lower().lstrip(".")


def content_matches(path: Path, ext: str) -> bool:
    """Magic bytes for binary types; valid UTF-8 without NUL bytes for text types."""
    kind = FILE_TYPES[ext][1]
    with open(path, "rb") as f:
        if kind in SIGNATURES:
            return f.read(16).startswith(SIGNATURES[kind])
        decoder = codecs.getincrementaldecoder("utf-8")()
        try:
            while chunk := f.read(CHUNK):
                if b"\x00" in chunk:
                    return False
                decoder.decode(chunk)
            decoder.decode(b"", final=True)
        except UnicodeDecodeError:
            return False
    return True


# The upload pipeline (FR-1)
def register_evidence(
    *,
    request: Request,
    db: Session,
    user: User,
    case_id: str,
    src,  # file-like object holding the uploaded bytes
    raw_filename: str | None,
    max_bytes: int,
    allowed_types: set[str],
) -> Evidence:
    actor_id, actor_role = user.id, user.role

    def reject(code: str, reason: str):
        db.rollback()
        audit.log_request(
            db, request,
            actor_id=actor_id, actor_role=actor_role,
            event_type="UPLOAD_REJECTED", outcome="FAILURE",
            target_type="case", target_id=case_id,
            details={"error_code": code, "reason": reason},
            commit=True,
        )
        return err(code)

    name = sanitize_filename(raw_filename)
    ext = get_extension(name)
    if ext not in (allowed_types & FILE_TYPES.keys()):
        raise reject("INVALID_FILE_TYPE", "extension_not_allowed")

    storage_dir = Path(request.app.state.settings.STORAGE_DIR)
    storage_dir.mkdir(parents=True, exist_ok=True)
    tmp_path = storage_dir / f".upload-{uuid4().hex}.tmp"

    try:
        size = 0
        with open(tmp_path, "wb") as out:
            while chunk := src.read(CHUNK):
                size += len(chunk)
                if size > max_bytes:
                    raise reject("FILE_TOO_LARGE", "over_size_limit")
                out.write(chunk)

        if size == 0:
            raise reject("VALIDATION_ERROR", "empty_file")
        if not content_matches(tmp_path, ext):
            raise reject("INVALID_FILE_TYPE", "content_does_not_match_extension")

        sha256 = hash_file(tmp_path)

        if db.scalar(
            select(Evidence.id).where(
                Evidence.case_id == case_id, Evidence.sha256 == sha256
            )
        ):
            raise reject("DUPLICATE_EVIDENCE", "same_hash_in_this_case")
        # Same file in ANOTHER case is allowed, silently. Only the admin sees the flag.
        duplicate_elsewhere = (
            db.scalar(
                select(Evidence.id)
                .where(Evidence.sha256 == sha256, Evidence.case_id != case_id)
                .limit(1)
            )
            is not None
        )

        evidence_id = new_id()
        evidence = Evidence(
            id=evidence_id,
            case_id=case_id,
            original_filename=name,
            stored_filename=f"{evidence_id}.bin",
            mime_type=FILE_TYPES[ext][0],
            size_bytes=size,
            sha256=sha256,
            registered_by=actor_id,
            current_custodian_id=actor_id,
        )
        db.add(evidence)
        try:
            db.flush()
        except IntegrityError:
            raise reject("DUPLICATE_EVIDENCE", "same_hash_in_this_case") from None

        try:
            block_index = append_register_block(
                db, user=user, evidence=evidence,
                master_key=request.app.state.settings.CHAINTRACE_MASTER_KEY,
            )
        except (BlockError, KeyManagementError) as exc:
            # Signing our own block failing is a server problem, never the client's.
            logger.exception("REGISTER block append failed")
            raise reject(
                "INTERNAL_ERROR", f"block_append_failed:{getattr(exc, 'code', 'KEY')}"
            ) from None
        audit.log_request(
            db, request,
            actor_id=actor_id, actor_role=actor_role,
            event_type="EVIDENCE_REGISTERED", outcome="SUCCESS",
            target_type="evidence", target_id=evidence_id,
            details={
                "case_id": case_id,
                "size_bytes": size,
                "duplicate_of_other_case": duplicate_elsewhere,
                "block_index": block_index,
            },
        )

        final_path = storage_dir / evidence.stored_filename
        os.replace(tmp_path, final_path)
        committed = False
        try:
            db.commit()
            committed = True
        finally:
            if not committed:  
                final_path.unlink(missing_ok=True)
        return evidence
    finally:
        tmp_path.unlink(missing_ok=True)