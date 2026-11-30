"""T4 Duplicate transfer: the same transfer twice, a transfer while one is pending, and a non-custodian."""

import pytest

from tests.helpers import assert_error, assert_verification_result

CHAT = "chat_export.json"   # custodian ahmed, nothing pending
LOG = "server_access.log"   # custodian ahmed, transfer to sara PENDING (seeded)
NOTES = "incident_notes.txt"  # custodian bilal after two handovers


@pytest.mark.evaluation_case(
    id="T4",
    input="(a) Same transfer submitted twice; (b) new transfer while one is pending",
    expected="409 DUPLICATE_TRANSFER; block count unchanged",
)
def test_t4_duplicate_transfers_are_rejected(seeded):
    first = seeded.transfer("ahmed", CHAT, "sara", reason="Double click")
    assert first.status_code == 201
    count = seeded.block_count()

    # (a) the identical request again, e.g. a double-clicked button
    assert_error(seeded.transfer("ahmed", CHAT, "sara", reason="Double click"), "DUPLICATE_TRANSFER")
    # (b) a different transfer of evidence that already has one pending (seeded)
    assert_error(seeded.transfer("ahmed", LOG, "bilal"), "DUPLICATE_TRANSFER")

    assert seeded.block_count() == count
    assert_verification_result(seeded.verify(), "PASS")


@pytest.mark.evaluation_case(
    id="T4",
    input="(c) Transfer by an analyst who isn't the current custodian (sara, after handing notes to bilal)",
    expected="409 NOT_CUSTODIAN; block count unchanged",
)
def test_t4_non_custodian_transfer_is_rejected(seeded):
    count = seeded.block_count()
    assert_error(seeded.transfer("sara", NOTES, "ahmed"), "NOT_CUSTODIAN")
    assert_error(seeded.transfer("ahmed", NOTES, "sara"), "NOT_CUSTODIAN")  # a former custodian too
    assert seeded.block_count() == count
    assert_verification_result(seeded.verify(), "PASS")
