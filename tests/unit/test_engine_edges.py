"""Engine edge cases that had no unit test yet (found with coverage on tests/unit).

Payload validation, a malformed registered key, GENESIS in the wrong place,
evidence without a REGISTER block, a changed head block, and the custody
helpers on unusual input. Tests only: no engine code was changed.
"""

import base64
import copy

import pytest

from app.engine.blocks import (
    ACCEPT,
    GENESIS,
    REGISTER,
    TRANSFER,
    compute_block_hash,
    create_genesis_block,
    validate_new_block,
    validate_payload,
)
from app.engine.custody import apply_block, check_block
from app.engine.exceptions import BlockError, CustodyError
from app.engine.verify import verify_chain
from fixtures.engine_fixtures import build_demo_scenario

SHA = "a" * 64
REGISTER_OK = {"evidence_sha256": SHA, "size_bytes": 10, "mime_type": "text/plain", "original_filename": "a.txt"}
TRANSFER_OK = {"transfer_id": "t1", "from_user_id": "u1", "to_user_id": "u2", "evidence_sha256": SHA, "reason": "r"}


@pytest.fixture
def scenario(tmp_path):
    return build_demo_scenario(tmp_path)


def failed(result):
    return [(c["check"], c["block_index"]) for c in result["checks"]]


# ---------- payload validation ----------

@pytest.mark.parametrize(
    ("event_type", "payload"),
    [
        (REGISTER, ["not", "a", "dict"]),
        (REGISTER, {**REGISTER_OK, "mime_type": 42}),
        (REGISTER, {**REGISTER_OK, "mime_type": ""}),
        (REGISTER, {**REGISTER_OK, "original_filename": "x" * 256}),
        (REGISTER, {**REGISTER_OK, "original_filename": ""}),
        (TRANSFER, {**TRANSFER_OK, "transfer_id": ""}),
        (TRANSFER, {**TRANSFER_OK, "to_user_id": None}),
        (ACCEPT, {"transfer_id": "", "evidence_sha256": SHA}),
    ],
    ids=["payload-not-object", "mime-not-text", "mime-empty", "filename-256", "filename-empty",
         "transfer-id-empty", "recipient-missing", "accept-transfer-id-empty"],
)
def test_invalid_payloads_are_rejected(event_type, payload):
    with pytest.raises(BlockError) as info:
        validate_payload(event_type, payload)
    assert info.value.code == "VALIDATION_ERROR"


def test_boundary_payloads_are_accepted():
    validate_payload(REGISTER, {**REGISTER_OK, "original_filename": "x" * 255})
    validate_payload(TRANSFER, {**TRANSFER_OK, "reason": "r" * 1000})


# ---------- appending ----------

def test_append_with_a_malformed_registered_key_is_an_invalid_signature(scenario):
    blocks = scenario["blocks"]
    signer_id = blocks[-1]["actor_id"]  # any properly signed block will do
    good_key = scenario["public_keys"][signer_id]
    validate_new_block(blocks[-2], blocks[-1], good_key)  # sanity: valid with the right key

    with pytest.raises(BlockError) as info:
        validate_new_block(blocks[-2], blocks[-1], "not base64 at all!")
    assert info.value.code == "INVALID_SIGNATURE"


def test_a_second_genesis_cannot_be_appended(scenario):
    blocks = scenario["blocks"]
    genesis = create_genesis_block()
    genesis.update(index=len(blocks), prev_hash=blocks[-1]["block_hash"])
    genesis["block_hash"] = compute_block_hash(genesis)
    with pytest.raises(BlockError) as info:
        validate_new_block(blocks[-1], genesis)
    assert info.value.code == "VALIDATION_ERROR"


# ---------- verification ----------

def test_genesis_in_the_middle_of_a_chain_fails_its_signature_check(scenario):
    blocks = copy.deepcopy(scenario["blocks"])
    fake = create_genesis_block()
    fake.update(index=len(blocks), prev_hash=blocks[-1]["block_hash"])
    fake["block_hash"] = compute_block_hash(fake)
    result = verify_chain(blocks + [fake], scenario["public_keys"], scenario["evidence_files"])
    assert result["first_failure"] == {"check": "SIGNATURE_VALID", "block_index": len(blocks)}
    assert "GENESIS" in result["checks"][0]["reason"]


def test_signed_genesis_at_index_0_fails(scenario):
    blocks = copy.deepcopy(scenario["blocks"])
    assert blocks[0]["event_type"] == GENESIS
    blocks[0]["signature"] = base64.b64encode(b"x" * 64).decode()
    blocks[0]["block_hash"] = compute_block_hash(blocks[0])
    assert ("SIGNATURE_VALID", 0) in failed(verify_chain(blocks, scenario["public_keys"], {}))


def test_malformed_registered_key_is_reported_not_crashed(scenario):
    keys = dict(scenario["public_keys"])
    signer = scenario["blocks"][1]["actor_id"]
    keys[signer] = "####"
    result = verify_chain(scenario["blocks"], keys, {})
    assert result["first_failure"] == {"check": "SIGNATURE_VALID", "block_index": 1}
    assert "malformed" in result["checks"][0]["reason"]


def test_evidence_without_a_register_block_fails_file_hash_match(scenario, tmp_path):
    stray = tmp_path / "stray.bin"
    stray.write_bytes(b"never registered")
    files = {**scenario["evidence_files"], "not-in-the-chain": stray}
    result = verify_chain(scenario["blocks"], scenario["public_keys"], files)
    assert ("FILE_HASH_MATCH", None) in failed(result)
    assert result["status"] == "FAIL"


def test_head_block_replaced_at_the_same_index_is_caught(scenario):
    first = verify_chain(scenario["blocks"], scenario["public_keys"], {})
    recorded = dict(first["head"], head_hash="f" * 64)  # same index, different hash
    result = verify_chain(scenario["blocks"], scenario["public_keys"], {}, last_head=recorded)
    head_index = first["head"]["head_index"]
    assert result["first_failure"] == {"check": "CHAIN_HEAD_CONSISTENT", "block_index": head_index}
    assert result["checks"][0]["actual"] == scenario["blocks"][-1]["block_hash"]


# ---------- custody helpers ----------

def test_blocks_for_unregistered_evidence_leave_no_state():
    assert apply_block(None, {"event_type": TRANSFER, "payload": TRANSFER_OK}) is None


def test_check_block_ignores_genesis_and_rejects_unknown_events():
    check_block(None, {"event_type": GENESIS})  # nothing to check, no error
    with pytest.raises(CustodyError) as info:
        check_block({"custodian": "u1", "pending": None}, {"event_type": "DELETE", "payload": {}})
    assert info.value.code == "VALIDATION_ERROR"
