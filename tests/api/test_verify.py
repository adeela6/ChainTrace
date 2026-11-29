import json
import sqlite3
from pathlib import Path

import pytest
from cryptography.fernet import Fernet
from fastapi.testclient import TestClient
from sqlalchemy import select

from app.api.security import hash_password
from app.config import Settings
from app.engine.keys import new_user_keys
from app.main import create_app
from app.repository.models import AuditEvent, CaseMember, User, VerificationResult
from app.repository.triggers import BLOCKS_NO_DELETE, BLOCKS_NO_UPDATE

PASSWORD = "correct-horse-battery"
VERIFY = "/api/v1/verify"
HISTORY = "/api/v1/verifications"
RESULT_FIELDS = {
    "verification_id", "scope", "target_id", "status", "engine_version", "run_by", "run_at",
    "duration_ms", "blocks_checked", "checks", "first_failure", "head_index", "head_hash",
}


@pytest.fixture
def app(tmp_path):
    settings = Settings(
        _env_file=None,
        CHAINTRACE_MASTER_KEY=Fernet.generate_key().decode(),
        DATABASE_URL=f"sqlite:///{tmp_path / 'test.db'}",
        STORAGE_DIR=str(tmp_path / "storage" / "evidence"),
    )
    return create_app(settings)


def make_user(app, username, role="analyst"):
    master = app.state.settings.CHAINTRACE_MASTER_KEY
    keys = new_user_keys(master) if role == "analyst" else {}
    with app.state.session_factory() as db:
        db.add(User(username=username, password_hash=hash_password(PASSWORD), role=role, **keys))
        db.commit()


def sign_in(app, username):
    client = TestClient(app)
    r = client.post("/api/v1/auth/login", json={"username": username, "password": PASSWORD})
    assert r.status_code == 200
    return client, {"X-CSRF-Token": r.json()["csrf_token"]}


def new_case(client, headers, title="Case"):
    return client.post("/api/v1/cases", json={"title": title}, headers=headers).json()["case"]["id"]


def add_evidence(client, headers, case_id, content):
    r = client.post(
        f"/api/v1/cases/{case_id}/evidence", files={"file": ("f.txt", content)}, headers=headers
    )
    assert r.status_code == 201
    return r.json()["evidence"]["id"]


def add_member(app, case_id, username):
    with app.state.session_factory() as db:
        user_id = db.scalar(select(User.id).where(User.username == username))
        db.add(CaseMember(case_id=case_id, user_id=user_id))
        db.commit()


def audit_rows(app, event_type):
    with app.state.session_factory() as db:
        return list(db.scalars(select(AuditEvent).where(AuditEvent.event_type == event_type)))


def raw_db(app, *statements):
    """Plain sqlite3 on the DB file, like D's T1: drop the trigger, then tamper."""
    con = sqlite3.connect(app.state.engine.url.database)
    try:
        for sql in statements:
            con.execute(sql)
        con.commit()
    finally:
        con.close()


def flip(app, evidence_id):
    path = Path(app.state.settings.STORAGE_DIR) / f"{evidence_id}.bin"
    path.write_bytes(path.read_bytes() + b"!")


def alice_with_evidence(app, contents=(b"one", b"two")):
    make_user(app, "alice")
    alice, headers = sign_in(app, "alice")
    case_id = new_case(alice, headers)
    ids = [add_evidence(alice, headers, case_id, c) for c in contents]
    return alice, headers, case_id, ids


def test_clean_chain_passes_and_is_recorded(app):
    alice, h, _case, _ids = alice_with_evidence(app)
    r = alice.post(f"{VERIFY}/chain", headers=h)
    assert r.status_code == 200
    result = r.json()
    assert RESULT_FIELDS <= set(result)
    assert result["scope"] == "chain" and result["status"] == "PASS"
    assert result["checks"] == [] and result["first_failure"] is None
    assert result["blocks_checked"] == 3 and result["head_index"] == 2

    with app.state.session_factory() as db:
        stored = db.get(VerificationResult, result["verification_id"])
        assert stored.status == "PASS"
        assert json.loads(stored.result_json)["head_index"] == 2
    (event,) = audit_rows(app, "VERIFICATION_RUN")
    details = json.loads(event.details_json)
    assert details["head_index"] == result["head_index"]
    assert details["head_hash"] == result["head_hash"]
    assert event.outcome == "SUCCESS"


def test_altered_file_fails_its_case_only(app):
    alice, h, case1, (ev1,) = alice_with_evidence(app, (b"one",))
    case2 = new_case(alice, h, "Other")
    ev2 = add_evidence(alice, h, case2, b"two")
    flip(app, ev1)

    result = alice.post(f"{VERIFY}/case/{case1}", headers=h).json()
    assert result["status"] == "FAIL"
    assert result["first_failure"]["check"] == "FILE_HASH_MATCH"
    assert alice.post(f"{VERIFY}/case/{case2}", headers=h).json()["status"] == "PASS"
    assert alice.post(f"{VERIFY}/evidence/{ev1}", headers=h).json()["status"] == "FAIL"
    assert alice.post(f"{VERIFY}/evidence/{ev2}", headers=h).json()["status"] == "PASS"
    assert alice.post(f"{VERIFY}/chain", headers=h).json()["status"] == "FAIL"
    outcomes = {e.outcome for e in audit_rows(app, "VERIFICATION_RUN")}
    assert outcomes == {"SUCCESS", "FAILURE"}


def test_an_edited_block_is_found_at_that_block(app):
    alice, h, _case, _ids = alice_with_evidence(app)
    raw_db(
        app,
        f"DROP TRIGGER {BLOCKS_NO_UPDATE}",
        "UPDATE blocks SET payload_json = '{}' WHERE \"index\" = 1",
    )
    result = alice.post(f"{VERIFY}/chain", headers=h).json()
    assert result["status"] == "FAIL"
    assert result["first_failure"] == {"check": "BLOCK_HASH_VALID", "block_index": 1}


def test_deleting_the_newest_blocks_is_detected(app):
    alice, h, _case, _ids = alice_with_evidence(app, (b"one", b"two", b"three"))
    first = alice.post(f"{VERIFY}/chain", headers=h).json()
    assert first["status"] == "PASS" and first["head_index"] == 3

    raw_db(app, f"DROP TRIGGER {BLOCKS_NO_DELETE}", 'DELETE FROM blocks WHERE "index" > 1')
    for _ in range(2):  # the second run must still fail: a failed run can't lower the anchor
        result = alice.post(f"{VERIFY}/chain", headers=h).json()
        assert result["status"] == "FAIL"
        assert "CHAIN_HEAD_CONSISTENT" in {c["check"] for c in result["checks"]}


def test_verification_permissions(app):
    alice, ha, case_id, (ev_id,) = alice_with_evidence(app, (b"one",))
    make_user(app, "bob")
    make_user(app, "vic", "viewer")
    make_user(app, "root", "admin")
    add_member(app, case_id, "vic")
    bob, hb = sign_in(app, "bob")
    vic, hv = sign_in(app, "vic")
    root, hr = sign_in(app, "root")

    routes = [
        ("post", f"{VERIFY}/chain"),
        ("post", f"{VERIFY}/case/{case_id}"),
        ("post", f"{VERIFY}/evidence/{ev_id}"),
        ("get", HISTORY),
    ]

    def statuses(client, headers=None):
        return [getattr(client, m)(p, headers=headers).status_code for m, p in routes]

    assert statuses(TestClient(app)) == [401] * 4
    assert statuses(vic, hv) == [403] * 4
    assert statuses(bob, hb) == [200, 404, 404, 200]  # analyst outside the case
    assert statuses(root, hr) == [200] * 4
    assert statuses(alice, ha) == [200] * 4
    assert len(audit_rows(app, "ACCESS_DENIED")) == 6


def test_verification_history(app):
    alice, h, case_id, (ev_id,) = alice_with_evidence(app, (b"one",))
    ids = {
        alice.post(f"{VERIFY}/chain", headers=h).json()["verification_id"],
        alice.post(f"{VERIFY}/case/{case_id}", headers=h).json()["verification_id"],
        alice.post(f"{VERIFY}/evidence/{ev_id}", headers=h).json()["verification_id"],
    }
    body = alice.get(HISTORY).json()
    assert body["total"] == 3
    assert {v["id"] for v in body["verifications"]} == ids
    assert all(v["result"]["status"] == "PASS" for v in body["verifications"])

    assert alice.get(HISTORY, params={"scope": "case"}).json()["total"] == 1
    assert alice.get(HISTORY, params={"status": "FAIL"}).json()["total"] == 0
    assert len(alice.get(HISTORY, params={"limit": 2}).json()["verifications"]) == 2
    for bad in ({"scope": "everything"}, {"limit": 101}, {"offset": -1}):
        r = alice.get(HISTORY, params=bad)
        assert r.status_code == 400 and r.json()["error"]["code"] == "VALIDATION_ERROR"