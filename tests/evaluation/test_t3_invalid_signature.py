"""T3 Invalid signature: a block signed with the wrong key, and a stored signature with one byte flipped.

The API always signs with the logged-in user's own key, so a forged signature can
only reach the ledger through the append path itself. (a) tries that path with a
block signed by bilal but claiming to be from ahmed; (b) edits a stored block.
"""

import base64
import json
import sqlite3
import uuid

import pytest
from sqlalchemy import select

from app.api.errors import ERROR_CODES
from app.engine.blocks import TRANSFER, build_block, compute_block_hash
from app.engine.exceptions import BlockError
from app.repository import ledger
from app.repository.models import Evidence, User
from app.repository.triggers import BLOCKS_NO_UPDATE
from tests.helpers import assert_verification_result, drop_triggers

CHAT = "chat_export.json"  # ahmed is the custodian, no transfer pending


@pytest.mark.evaluation_case(
    id="T3",
    input="(a) TRANSFER claiming to be ahmed's but signed with bilal's key, sent to the append path",
    expected="Rejected with INVALID_SIGNATURE (HTTP 422); nothing appended",
)
def test_t3a_block_signed_with_another_users_key_is_rejected(seeded):
    before = seeded.block_count()
    with seeded.app.state.session_factory() as db:
        ahmed = db.scalar(select(User).where(User.username == "ahmed"))
        item = db.get(Evidence, seeded.evidence_id(CHAT))
        forged = build_block(
            ledger.get_last_block(db),
            event_type=TRANSFER,
            case_id=item.case_id,
            evidence_id=item.id,
            actor_id=ahmed.id,
            payload={
                "transfer_id": str(uuid.uuid4()),
                "from_user_id": ahmed.id,
                "to_user_id": seeded.user_id("sara"),
                "evidence_sha256": item.sha256,
                "reason": "Forged transfer",
            },
            private_key=seeded.private_key("bilal"),
        )
        with pytest.raises(BlockError) as info:
            ledger.append_block(db, forged, signer_public_key_b64=ahmed.public_key)
        db.rollback()

    assert info.value.code == "INVALID_SIGNATURE"
    assert ERROR_CODES["INVALID_SIGNATURE"][0] == 422  # what the API returns for this engine code
    assert seeded.block_count() == before
    assert_verification_result(seeded.verify(), "PASS")


@pytest.mark.evaluation_case(
    id="T3",
    input="(b) Stored block 6 (an ACCEPT) gets one signature byte flipped; block_hash recomputed to match",
    expected="FAIL, first_failure = SIGNATURE_VALID at block 6",
)
def test_t3b_flipped_signature_byte_is_found(seeded):
    with sqlite3.connect(seeded.db_path) as connection:
        connection.row_factory = sqlite3.Row
        row = connection.execute('SELECT * FROM blocks WHERE "index" = 6').fetchone()
    assert row["event_type"] == "ACCEPT"

    raw = bytearray(base64.b64decode(row["signature"]))
    raw[0] ^= 0x01
    block = dict(row)
    block["payload"] = json.loads(block.pop("payload_json"))
    block["signature"] = base64.b64encode(bytes(raw)).decode("ascii")
    # A careful attacker also fixes block_hash, so only the signature check can catch it.
    block["block_hash"] = compute_block_hash(block)

    drop_triggers(seeded.db_path, [BLOCKS_NO_UPDATE])
    seeded.raw_sql(
        'UPDATE blocks SET signature = ?, block_hash = ? WHERE "index" = 6',
        params=(block["signature"], block["block_hash"]),
    )

    result = seeded.verify()
    assert_verification_result(result, "FAIL", first_failure=("SIGNATURE_VALID", 6))
    # The changed hash also breaks the next block's link.
    assert ("PREV_HASH_LINK", 7) in {(c["check"], c["block_index"]) for c in result["checks"]}
