"""T5 Chain validation (50+ clean blocks, then a middle block deleted) and T5b truncation."""

import uuid

import pytest
from sqlalchemy import select

from app.engine.blocks import TRANSFER, build_block
from app.repository import ledger
from app.repository.models import Evidence, User
from app.repository.triggers import BLOCKS_NO_DELETE
from tests.helpers import assert_verification_result, drop_triggers

CHAT = "chat_export.json"  # case "server": ahmed (custodian) and sara are members
MIN_BLOCKS = 50


def grow_chain_to(seeded, n_blocks: int) -> None:
    """Hand chat_export.json back and forth between ahmed and sara through the API."""
    holder, other = "ahmed", "sara"
    while seeded.block_count() < n_blocks:
        r = seeded.transfer(holder, CHAT, other, reason="Routine handover")
        assert r.status_code == 201, r.text
        assert seeded.accept(other, r.json()["transfer"]["id"]).status_code == 201
        holder, other = other, holder


@pytest.mark.evaluation_case(
    id="T5",
    input="Clean chain of 50+ blocks built through the API; then block 30 deleted",
    expected="PASS with empty checks; then FAIL, first_failure = PREV_HASH_LINK at block 31 (INDEX_SEQUENTIAL also listed)",
)
def test_t5_clean_long_chain_passes_and_deleted_block_is_found(seeded_with):
    # Many transfers in a few seconds: lift the rate limit for this test only (limits are tested in tests/api).
    seeded = seeded_with(RATE_LIMIT_TRANSFER="1000/minute")
    grow_chain_to(seeded, MIN_BLOCKS + 2)

    clean = seeded.verify()
    assert_verification_result(clean, "PASS")
    assert clean["blocks_checked"] >= MIN_BLOCKS

    drop_triggers(seeded.db_path, [BLOCKS_NO_DELETE])
    seeded.raw_sql('DELETE FROM blocks WHERE "index" = 30')

    result = seeded.verify()
    assert_verification_result(result, "FAIL", first_failure=("PREV_HASH_LINK", 31))
    assert ("INDEX_SEQUENTIAL", 31) in {(c["check"], c["block_index"]) for c in result["checks"]}


@pytest.mark.evaluation_case(
    id="T5b",
    input="Clean chain verified (head recorded at block 9); then the newest 3 blocks deleted",
    expected="FAIL, first_failure = CHAIN_HEAD_CONSISTENT at block 9",
)
def test_t5b_deleting_the_newest_blocks_is_found(seeded):
    first = seeded.verify()
    assert_verification_result(first, "PASS")
    head = first["head_index"]
    assert head == seeded.state["head_index"] == 9

    drop_triggers(seeded.db_path, [BLOCKS_NO_DELETE])
    seeded.raw_sql('DELETE FROM blocks WHERE "index" > ?', params=(head - 3,))

    # The shortened chain is perfectly linked; only the recorded head catches it, every time.
    for _ in range(2):
        result = seeded.verify()
        assert_verification_result(result, "FAIL", first_failure=("CHAIN_HEAD_CONSISTENT", head))
        assert {c["check"] for c in result["checks"]} == {"CHAIN_HEAD_CONSISTENT"}


@pytest.mark.evaluation_case(
    id="T5b",
    input="Clean chain verified; head block 9 replaced by a different, correctly signed and linked block",
    expected="FAIL, first_failure = CHAIN_HEAD_CONSISTENT at block 9",
)
def test_t5b_replaced_head_block_is_found(seeded):
    first = seeded.verify()
    head = first["head_index"]

    drop_triggers(seeded.db_path, [BLOCKS_NO_DELETE])
    seeded.raw_sql('DELETE FROM blocks WHERE "index" = ?', params=(head,))

    # Append a look-alike block 9: valid link, valid signature by the real custodian.
    with seeded.app.state.session_factory() as db:
        ahmed = db.scalar(select(User).where(User.username == "ahmed"))
        item = db.get(Evidence, seeded.evidence_id("server_access.log"))
        block = build_block(
            ledger.get_last_block(db),
            event_type=TRANSFER,
            case_id=item.case_id,
            evidence_id=item.id,
            actor_id=ahmed.id,
            payload={
                "transfer_id": str(uuid.uuid4()),
                "from_user_id": ahmed.id,
                "to_user_id": seeded.user_id("bilal"),
                "evidence_sha256": item.sha256,
                "reason": "Rewritten history",
            },
            private_key=seeded.private_key("ahmed"),
        )
        ledger.append_block(db, block, signer_public_key_b64=ahmed.public_key)
        db.commit()
    assert block["index"] == head

    result = seeded.verify()
    assert_verification_result(result, "FAIL", first_failure=("CHAIN_HEAD_CONSISTENT", head))
    assert {c["check"] for c in result["checks"]} == {"CHAIN_HEAD_CONSISTENT"}
