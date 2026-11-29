import os
from uuid import uuid4

import pytest
from cryptography.fernet import Fernet
from fastapi.testclient import TestClient
from sqlalchemy import select

from app.api.security import hash_password
from app.config import Settings
from app.engine.keys import new_user_keys
from app.main import create_app
from app.repository.models import AuditEvent, Block, CaseMember, Evidence, User

PASSWORD = "correct-horse-battery"
BAD = "wrong-password-1"


@pytest.fixture
def app(tmp_path):
    settings = Settings(
        _env_file=None,
        CHAINTRACE_MASTER_KEY=Fernet.generate_key().decode(),
        DATABASE_URL=f"sqlite:///{tmp_path / 'test.db'}",
        STORAGE_DIR=str(tmp_path / "storage" / "evidence"),
    )
    return create_app(settings)


def make_user(app, username, role="analyst", active=True):
    keys = new_user_keys(app.state.settings.CHAINTRACE_MASTER_KEY)
    with app.state.session_factory() as db:
        user = User(
            username=username, password_hash=hash_password(PASSWORD),
            role=role, is_active=active, **keys,
        )
        db.add(user)
        db.commit()
        return user.id


def sign_in(app, username):
    client = TestClient(app)
    r = client.post("/api/v1/auth/login", json={"username": username, "password": PASSWORD})
    assert r.status_code == 200
    return client, {"X-CSRF-Token": r.json()["csrf_token"]}


def add_member(app, case_id, user_id):
    with app.state.session_factory() as db:
        db.add(CaseMember(case_id=case_id, user_id=user_id))
        db.commit()


def setup(app):
    """alice (analyst) owns a case with one evidence file; bob (analyst) is a member."""
    alice_id = make_user(app, "alice")
    bob_id = make_user(app, "bob")
    alice, ha = sign_in(app, "alice")
    case = alice.post("/api/v1/cases", json={"title": "Case"}, headers=ha).json()["case"]
    add_member(app, case["id"], bob_id)
    r = alice.post(
        f"/api/v1/cases/{case['id']}/evidence",
        files={"file": ("a.txt", b"evidence")}, headers=ha,
    )
    assert r.status_code == 201
    return {
        "alice": alice, "ha": ha, "alice_id": alice_id, "bob_id": bob_id,
        "case": case, "ev": r.json()["evidence"],
    }


def transfer(client, headers, evidence_id, to_user_id, password=PASSWORD, reason="Sent to lab"):
    return client.post(
        f"/api/v1/evidence/{evidence_id}/transfers",
        json={"to_user_id": to_user_id, "reason": reason, "password": password},
        headers=headers,
    )


def accept(client, headers, transfer_id, password=PASSWORD):
    return client.post(
        f"/api/v1/transfers/{transfer_id}/accept",
        json={"password": password}, headers=headers,
    )


def blocks(app):
    with app.state.session_factory() as db:
        return list(db.scalars(select(Block).order_by(Block.index)))


def audit_rows(app, event_type):
    with app.state.session_factory() as db:
        return list(db.scalars(select(AuditEvent).where(AuditEvent.event_type == event_type)))


def custodian(app, evidence_id):
    with app.state.session_factory() as db:
        return db.get(Evidence, evidence_id).current_custodian_id


def code(response):
    return response.json()["error"]["code"]


def test_transfer_then_accept_moves_custody(app):
    s = setup(app)
    ev_id = s["ev"]["id"]
    bob, hb = sign_in(app, "bob")

    r = transfer(s["alice"], s["ha"], ev_id, s["bob_id"])
    assert r.status_code == 201
    t = r.json()["transfer"]
    assert t["status"] == "PENDING"
    assert custodian(app, ev_id) == s["alice_id"]  # unchanged until ACCEPT

    r = accept(bob, hb, t["id"])
    assert r.status_code == 201 and r.json()["transfer"]["status"] == "ACCEPTED"
    assert custodian(app, ev_id) == s["bob_id"]

    _genesis, register, transfer_block, accept_block = blocks(app)
    assert [register.event_type, transfer_block.event_type, accept_block.event_type] == [
        "REGISTER", "TRANSFER", "ACCEPT",
    ]
    assert transfer_block.prev_hash == register.block_hash
    assert accept_block.prev_hash == transfer_block.block_hash
    assert len(audit_rows(app, "TRANSFER_CREATED")) == 1
    assert len(audit_rows(app, "TRANSFER_ACCEPTED")) == 1

    # Bob is the custodian now, so he can hand it back (Alice is a case member).
    assert transfer(bob, hb, ev_id, s["alice_id"], reason="Back to you").status_code == 201


def test_duplicate_and_non_custodian_transfers(app):
    s = setup(app)
    bob, hb = sign_in(app, "bob")
    assert transfer(s["alice"], s["ha"], s["ev"]["id"], s["bob_id"]).status_code == 201
    count = len(blocks(app))

    r = transfer(s["alice"], s["ha"], s["ev"]["id"], s["bob_id"])  # one already pending
    assert r.status_code == 409 and code(r) == "DUPLICATE_TRANSFER"
    r = transfer(bob, hb, s["ev"]["id"], s["alice_id"])  # bob is not the custodian
    assert r.status_code == 409 and code(r) == "NOT_CUSTODIAN"
    assert len(blocks(app)) == count  # nothing appended


def test_wrong_password_is_403_and_logs_no_secret(app):
    s = setup(app)
    count = len(blocks(app))
    r = transfer(s["alice"], s["ha"], s["ev"]["id"], s["bob_id"], password=BAD)
    assert r.status_code == 403 and code(r) == "REAUTH_FAILED"
    assert len(blocks(app)) == count
    rows = audit_rows(app, "TRANSFER_REJECTED")
    assert len(rows) == 1 and BAD not in rows[0].details_json
    assert s["alice"].get("/api/v1/auth/me").status_code == 200  # session still alive


def test_wrong_password_counts_toward_the_login_limit(app):
    s = setup(app)
    # setup's login used 1 of the 5 login attempts, so 4 failures fit, then 429.
    statuses = [
        transfer(s["alice"], s["ha"], s["ev"]["id"], s["bob_id"], password=BAD).status_code
        for _ in range(5)
    ]
    assert statuses == [403, 403, 403, 403, 429]
    r = transfer(s["alice"], s["ha"], s["ev"]["id"], s["bob_id"])  # right password
    assert r.status_code == 429 and code(r) == "RATE_LIMITED"


def test_invalid_recipients_all_look_the_same(app):
    s = setup(app)
    viewer_id = make_user(app, "vic", "viewer")
    outsider_id = make_user(app, "carol")                # analyst, not in the case
    inactive_id = make_user(app, "dan", active=False)    # inactive analyst
    add_member(app, s["case"]["id"], viewer_id)
    add_member(app, s["case"]["id"], inactive_id)

    targets = [s["alice_id"], viewer_id, outsider_id, inactive_id, str(uuid4()), "not-a-uuid"]
    responses = [transfer(s["alice"], s["ha"], s["ev"]["id"], t) for t in targets]
    assert all(r.status_code == 422 and code(r) == "INVALID_RECIPIENT" for r in responses)
    assert len({r.json()["error"]["message"] for r in responses}) == 1  # one generic message
    assert len(blocks(app)) == 2  # genesis + register only


def test_accept_rules(app):
    s = setup(app)
    ev_id = s["ev"]["id"]
    carol_id = make_user(app, "carol")
    add_member(app, s["case"]["id"], carol_id)
    make_user(app, "dave")  # analyst, NOT a member
    bob, hb = sign_in(app, "bob")
    carol, hc = sign_in(app, "carol")
    dave, hd = sign_in(app, "dave")
    t = transfer(s["alice"], s["ha"], ev_id, s["bob_id"]).json()["transfer"]

    r = accept(carol, hc, t["id"])  # member, but not the receiver
    assert r.status_code == 409 and code(r) == "NOT_RECEIVER"
    r = accept(dave, hd, t["id"])  # not a case member
    assert r.status_code == 404 and code(r) == "NOT_FOUND"
    assert accept(bob, hb, str(uuid4())).status_code == 404
    assert accept(bob, hb, "not-a-uuid").status_code == 404

    assert accept(bob, hb, t["id"]).status_code == 201
    r = accept(bob, hb, t["id"])  # already accepted
    assert r.status_code == 409 and code(r) == "TRANSFER_NOT_PENDING"


def test_accept_fails_if_the_file_was_altered(app):
    s = setup(app)
    ev_id = s["ev"]["id"]
    bob, hb = sign_in(app, "bob")
    t = transfer(s["alice"], s["ha"], ev_id, s["bob_id"]).json()["transfer"]

    with open(os.path.join(app.state.settings.STORAGE_DIR, f"{ev_id}.bin"), "ab") as f:
        f.write(b"tampered")

    r = accept(bob, hb, t["id"])
    assert r.status_code == 422 and code(r) == "HASH_MISMATCH"
    assert custodian(app, ev_id) == s["alice_id"]
    assert len(blocks(app)) == 3  # genesis, register, transfer: no ACCEPT


def test_only_analysts_can_transfer_or_accept(app):
    s = setup(app)
    make_user(app, "vic", "viewer")
    make_user(app, "root", "admin")
    for name in ("vic", "root"):
        client, headers = sign_in(app, name)
        assert transfer(client, headers, s["ev"]["id"], s["bob_id"]).status_code == 403
        assert accept(client, headers, str(uuid4())).status_code == 403

    r = s["alice"].post(  # no CSRF header
        f"/api/v1/evidence/{s['ev']['id']}/transfers",
        json={"to_user_id": s["bob_id"], "reason": "x", "password": PASSWORD},
    )
    assert r.status_code == 403 and code(r) == "CSRF_FAILED"
    assert transfer(TestClient(app), {}, s["ev"]["id"], s["bob_id"]).status_code == 401


def test_evidence_detail_and_viewer_redaction(app):
    s = setup(app)
    ev_id = s["ev"]["id"]
    t = transfer(s["alice"], s["ha"], ev_id, s["bob_id"]).json()["transfer"]
    viewer_id = make_user(app, "vic", "viewer")
    add_member(app, s["case"]["id"], viewer_id)
    make_user(app, "dave")
    viewer, _ = sign_in(app, "vic")
    dave, _ = sign_in(app, "dave")

    r = viewer.get(f"/api/v1/evidence/{ev_id}")
    assert r.status_code == 200
    for hidden in ("alice", "bob", "Sent to lab", t["id"]):
        assert hidden not in r.text
    assert r.json()["history"][1]["from"] == {"role": "analyst"}

    r = s["alice"].get(f"/api/v1/evidence/{ev_id}")
    assert "Sent to lab" in r.text
    assert r.json()["custody"]["pending_transfer"]["transfer_id"] == t["id"]

    assert dave.get(f"/api/v1/evidence/{ev_id}").status_code == 404  # not a member