"""T1 Tampered record: block 5's payload is edited directly in the database."""

import json
import sqlite3

import pytest

from app.repository.triggers import BLOCKS_NO_UPDATE
from tests.helpers import assert_verification_result, drop_triggers


@pytest.mark.evaluation_case(
    id="T1",
    input="Copy of the seeded DB; triggers dropped with plain sqlite3; block 5 payload_json edited",
    expected="FAIL, first_failure = BLOCK_HASH_VALID at block 5",
)
def test_t1_edited_block_is_found_at_block_5(seeded):
    assert_verification_result(seeded.verify(), "PASS")  # clean before tampering

    # The append-only trigger stops a plain UPDATE...
    with pytest.raises(sqlite3.IntegrityError):
        seeded.raw_sql('UPDATE blocks SET payload_json = \'{}\' WHERE "index" = 5')

    # ...so the attacker drops it first (only in this copy), then edits block 5's reason.
    drop_triggers(seeded.db_path, [BLOCKS_NO_UPDATE])
    with sqlite3.connect(seeded.db_path) as connection:
        (raw,) = connection.execute('SELECT payload_json FROM blocks WHERE "index" = 5').fetchone()
    payload = json.loads(raw)
    assert payload["reason"] == "Sent to lab for analysis"  # block 5 is the first TRANSFER
    payload["reason"] = "Edited after the fact"
    seeded.raw_sql(
        'UPDATE blocks SET payload_json = ? WHERE "index" = 5',
        params=(json.dumps(payload, sort_keys=True, separators=(",", ":")),),
    )

    result = seeded.verify()
    assert_verification_result(result, "FAIL", first_failure=("BLOCK_HASH_VALID", 5))
