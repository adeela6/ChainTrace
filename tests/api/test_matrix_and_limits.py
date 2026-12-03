"""Test plan section 4 (permission matrix), API-XFER-04 (transfer rate limit) and the
section 6 boundaries that weren't covered yet (exact upload size limit, transfer reason).

Starts from the seeded demo state (tests/seeded.py). Columns of the matrix:
  admin            admin, on the "server" case
  analyst_member   ahmed, member (and creator) of "server"
  analyst_out      bilal, analyst, NOT a member of "server"
  viewer_member    vera, member of "laptop"
  viewer_out       vera, on "server", where she isn't a member
"""

import json

import pytest

from tests.helpers import ERROR_CODES, assert_error
from tests.seeded import API

COLUMNS = {
    "admin": ("admin", "server", "chat_export.json"),
    "analyst_member": ("ahmed", "server", "chat_export.json"),
    "analyst_out": ("bilal", "server", "chat_export.json"),
    "viewer_member": ("vera", "laptop", "incident_notes.txt"),
    "viewer_out": ("vera", "server", "chat_export.json"),
}

# route -> expected status per column, in COLUMNS order
MATRIX = {
    ("GET", "/cases/{case}"): (200, 200, 404, 200, 404),
    ("GET", "/evidence/{evidence}"): (200, 200, 404, 200, 404),
    ("POST", "/cases"): (403, 201, 201, 403, 403),
    ("POST", "/cases/{case}/evidence"): (403, 201, 404, 403, 403),
    ("POST", "/verify/chain"): (200, 200, 200, 403, 403),
    ("POST", "/verify/case/{case}"): (200, 200, 404, 403, 403),
    ("POST", "/verify/evidence/{evidence}"): (200, 200, 404, 403, 403),
    ("GET", "/verifications"): (200, 200, 200, 403, 403),
    ("GET", "/cases/{case}/export"): (200, 200, 404, 403, 403),
    ("GET", "/admin/audit"): (200, 403, 403, 403, 403),
    ("GET", "/admin/audit/export"): (200, 403, 403, 403, 403),
    ("GET", "/admin/users"): (200, 403, 403, 403, 403),
    ("GET", "/admin/config"): (200, 403, 403, 403, 403),
}


def call(seeded, column: str, method: str, template: str, n: int):
    user, case, file_name = COLUMNS[column]
    client, headers = seeded.login(user)
    path = API + template.format(case=seeded.case_id(case), evidence=seeded.evidence_id(file_name))
    kwargs = {"headers": headers}
    if template == "/cases":
        kwargs["json"] = {"title": f"Matrix case {n}"}
    elif template.endswith("/evidence"):
        kwargs["files"] = {"file": (f"matrix-{n}.txt", f"matrix upload {column} {n}".encode())}
    return client.request(method, path, **kwargs)


@pytest.mark.parametrize(("method", "template"), list(MATRIX), ids=[f"{m} {t}" for m, t in MATRIX])
def test_permission_matrix(seeded, method, template):
    for n, (column, expected) in enumerate(zip(COLUMNS, MATRIX[(method, template)], strict=True)):
        r = call(seeded, column, method, template, n)
        assert r.status_code == expected, f"{column}: expected {expected}, got {r.status_code} {r.text[:200]}"
        if expected >= 400:
            code = {403: "FORBIDDEN", 404: "NOT_FOUND"}[expected]
            assert_error(r, code)


def test_transfer_rate_limit_is_10_per_minute_per_user(seeded):  # API-XFER-04
    """Every transfer or accept request counts, accepted or rejected."""
    statuses = [seeded.transfer("ahmed", "chat_export.json", "sara").status_code for _ in range(11)]
    assert statuses[0] == 201
    assert statuses[1:10] == [ERROR_CODES["DUPLICATE_TRANSFER"]] * 9  # one is already pending
    assert statuses[10] == 429
    assert_error(seeded.transfer("ahmed", "cctv_frame.png", "sara"), "RATE_LIMITED")

    # The limit is per user: sara can still accept.
    pending = seeded.state["transfers"]["log_to_sara_pending"]
    assert seeded.accept("sara", pending).status_code == 201

    admin, _ = seeded.login("admin")
    events = admin.get(f"{API}/admin/audit", params={"event_type": "RATE_LIMITED"}).json()["events"]
    assert any(e["details"] == {"scope": "transfer"} and e["actor_id"] == seeded.user_id("ahmed") for e in events)


def test_upload_size_limit_boundary(seeded):  # section 6: exactly 25 MB accepted, 25 MB + 1 byte rejected
    ahmed, ha = seeded.login("ahmed")
    url = f"{API}/cases/{seeded.case_id('laptop')}/evidence"
    limit = 25 * 1024 * 1024

    r = ahmed.post(url, headers=ha, files={"file": ("exact.txt", b"a" * limit)})
    assert r.status_code == 201, r.text
    assert r.json()["evidence"]["size_bytes"] == limit

    assert_error(ahmed.post(url, headers=ha, files={"file": ("over.txt", b"b" * (limit + 1))}), "FILE_TOO_LARGE")


def test_transfer_reason_length_boundary(seeded):  # section 6: 1000 characters accepted, 1001 rejected
    blocks = seeded.block_count()
    assert_error(seeded.transfer("ahmed", "chat_export.json", "sara", reason="r" * 1001), "VALIDATION_ERROR")
    assert seeded.block_count() == blocks
    r = seeded.transfer("ahmed", "chat_export.json", "sara", reason="r" * 1000)
    assert r.status_code == 201
    ahmed, _ = seeded.login("ahmed")
    history = ahmed.get(f"{API}/evidence/{seeded.evidence_id('chat_export.json')}").json()
    assert "r" * 1000 in json.dumps(history)
