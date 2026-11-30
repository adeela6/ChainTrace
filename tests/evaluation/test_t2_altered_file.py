"""T2 Altered file: one byte of a stored evidence file is changed on disk."""

import pytest

from tests.helpers import assert_verification_result

# server_access.log is REGISTERed at block 2 (see scripts/seed_demo_data.py).
LOG = "server_access.log"
LOG_REGISTER_BLOCK = 2


@pytest.mark.evaluation_case(
    id="T2",
    input="One byte of storage/evidence/<id>.bin flipped for server_access.log",
    expected="FAIL, FILE_HASH_MATCH for that evidence; other evidence and the other case still PASS",
)
def test_t2_altered_file_is_found_and_only_that_file(seeded):
    path = seeded.evidence_path(LOG)
    data = bytearray(path.read_bytes())
    data[0] ^= 0x01
    path.write_bytes(bytes(data))

    evidence = seeded.verify("evidence", seeded.evidence_id(LOG))
    assert_verification_result(evidence, "FAIL", first_failure=("FILE_HASH_MATCH", LOG_REGISTER_BLOCK))
    (failure,) = evidence["checks"]
    assert failure["actual"] != failure["expected"]  # names both the registered and the current hash

    # Whole chain and the file's own case fail; nothing else is blamed.
    chain = seeded.verify()
    assert_verification_result(chain, "FAIL", first_failure=("FILE_HASH_MATCH", LOG_REGISTER_BLOCK))
    assert {c["check"] for c in chain["checks"]} == {"FILE_HASH_MATCH"}
    assert_verification_result(seeded.verify("case", seeded.case_id("laptop")), "FAIL")

    # Untouched evidence, and the other case, still pass.
    assert_verification_result(seeded.verify("evidence", seeded.evidence_id("incident_notes.txt")), "PASS")
    assert_verification_result(seeded.verify("case", seeded.case_id("server")), "PASS")
