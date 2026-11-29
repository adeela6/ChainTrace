import hashlib
import json
import os
import re
from datetime import UTC, datetime

import pytest
from cryptography.fernet import Fernet
from fastapi.testclient import TestClient
from sqlalchemy import func, select

from app.api.security import hash_password
from app.config import Settings
from app.engine.exceptions import BlockError
from app.engine.keys import new_user_keys
from app.main import create_app
from app.repository.models import AuditEvent, Block, CaseMember, Evidence, User

PASSWORD = "correct-horse-battery"
PNG = b"\x89PNG\r\n\x1a\n" + b"fake-image-data"


@pytest.fixture
def app(tmp_path):
    settings = Settings(
        _env_file=None,
        CHAINTRACE_MASTER_KEY=Fernet.generate_key().decode(),
        DATABASE_URL=f"sqlite:///{tmp_path / 'test.db'}",
        STORAGE_DIR=str(tmp_path / "storage" / "evidence"),
        MAX_UPLOAD_MB=1,  # keeps the "too large" test small
    )
    return create_app(settings)


def login_as(app, username, role="analyst", with_keys=True):
    keys = new_user_keys(app.state.settings.CHAINTRACE_MASTER_KEY) if with_keys else {}
    with app.state.session_factory() as db:
        db.add(User(username=username, password_hash=hash_password(PASSWORD), role=role, **keys))
        db.commit()
    client = TestClient(app)
    r = client.post("/api/v1/auth/login", json={"username": username, "password": PASSWORD})
    assert r.status_code == 200
    return client, {"X-CSRF-Token": r.json()["csrf_token"]}


def new_case(client, headers, title="Laptop theft"):
    r = client.post("/api/v1/cases", json={"title": title}, headers=headers)
    assert r.status_code == 201
    return r.json()["case"]


def upload(client, headers, case_id, name="note.txt", content=b"hello evidence"):
    return client.post(
        f"/api/v1/cases/{case_id}/evidence",
        files={"file": (name, content)},
        headers=headers,
    )


def add_member(app, case_id, username):
    with app.state.session_factory() as db:
        user_id = db.scalar(select(User.id).where(User.username == username))
        db.add(CaseMember(case_id=case_id, user_id=user_id))
        db.commit()


def audit_rows(app, event_type):
    with app.state.session_factory() as db:
        return list(
            db.scalars(
                select(AuditEvent)
                .where(AuditEvent.event_type == event_type)
                .order_by(AuditEvent.timestamp)
            )
        )


def storage_files(app):
    return sorted(os.listdir(app.state.settings.STORAGE_DIR))


def code(response):
    return response.json()["error"]["code"]


#  cases
def test_create_case(app):
    c, h = login_as(app, "alice")
    case = new_case(c, h)
    year = datetime.now(UTC).year
    assert re.fullmatch(rf"CT-{year}-0001", case["case_number"])
    assert new_case(c, h, "Second")["case_number"].endswith("-0002")
    assert c.get(f"/api/v1/cases/{case['id']}").status_code == 200  # creator is a member
    assert len(audit_rows(app, "CASE_CREATED")) == 2


def test_only_analysts_create_cases_and_input_is_validated(app):
    viewer, hv = login_as(app, "vic", "viewer")
    admin, hadm = login_as(app, "root", "admin")
    assert viewer.post("/api/v1/cases", json={"title": "x"}, headers=hv).status_code == 403
    assert admin.post("/api/v1/cases", json={"title": "x"}, headers=hadm).status_code == 403

    c, h = login_as(app, "alice")
    for bad in (
        {"title": ""},
        {"title": "a" * 121},
        {"title": "ok", "description": "d" * 1001},
        {"title": "ok", "surprise": 1},
    ):
        r = c.post("/api/v1/cases", json=bad, headers=h)
        assert r.status_code == 400 and code(r) == "VALIDATION_ERROR"


def test_case_visibility(app):
    alice, ha = login_as(app, "alice")
    case = new_case(alice, ha)
    bob, _ = login_as(app, "bob")
    root, _ = login_as(app, "root", "admin")

    assert bob.get("/api/v1/cases").json()["cases"] == []
    r = bob.get(f"/api/v1/cases/{case['id']}")
    assert r.status_code == 404 and code(r) == "NOT_FOUND"
    assert len(audit_rows(app, "ACCESS_DENIED")) == 1
    assert bob.get("/api/v1/cases/not-a-uuid").status_code == 404
    assert len(root.get("/api/v1/cases").json()["cases"]) == 1  # admin sees all


def test_viewer_gets_redacted_data(app):
    alice, ha = login_as(app, "alice")
    case = new_case(alice, ha)
    assert upload(alice, ha, case["id"]).status_code == 201
    viewer, _ = login_as(app, "vic", "viewer")
    add_member(app, case["id"], "vic")

    listed = viewer.get("/api/v1/cases").json()["cases"][0]
    assert set(listed) == {"id", "case_number"}
    detail = viewer.get(f"/api/v1/cases/{case['id']}").json()
    assert set(detail["case"]) == {"id", "case_number"}
    assert set(detail["evidence"][0]) == {"id", "case_id", "sha256"}


#  uploads
def test_upload_success(app):
    c, h = login_as(app, "alice")
    case = new_case(c, h)
    content = b"hello evidence"
    r = upload(c, h, case["id"], content=content)
    assert r.status_code == 201
    ev = r.json()["evidence"]
    assert ev["sha256"] == hashlib.sha256(content).hexdigest()
    assert ev["size_bytes"] == len(content)

    stored = os.path.join(app.state.settings.STORAGE_DIR, f"{ev['id']}.bin")
    with open(stored, "rb") as f:
        assert f.read() == content
    assert storage_files(app) == [f"{ev['id']}.bin"]

    rows = audit_rows(app, "EVIDENCE_REGISTERED")
    assert len(rows) == 1
    assert "hello evidence" not in rows[0].details_json  


def test_filename_cannot_touch_paths(app):
    c, h = login_as(app, "alice")
    case = new_case(c, h)
    r = upload(c, h, case["id"], name="../../etc/passwd.txt")
    assert r.status_code == 201
    ev = r.json()["evidence"]
    assert "/" not in ev["original_filename"] and "\\" not in ev["original_filename"]
    assert storage_files(app) == [f"{ev['id']}.bin"]


@pytest.mark.parametrize(
    "name, content, status, error",
    [
        ("empty.txt", b"", 400, "VALIDATION_ERROR"),
        ("fake.png", b"this is just text", 400, "INVALID_FILE_TYPE"),
        ("run.exe", b"MZ", 400, "INVALID_FILE_TYPE"),
        ("binary.txt", b"abc\x00def", 400, "INVALID_FILE_TYPE"),
        ("big.txt", b"a" * (1024 * 1024 + 1), 413, "FILE_TOO_LARGE"),
    ],
)
def test_upload_rejections(app, name, content, status, error):
    c, h = login_as(app, "alice")
    case = new_case(c, h)
    r = upload(c, h, case["id"], name=name, content=content)
    assert r.status_code == status and code(r) == error
    assert storage_files(app) == []  # nothing left behind
    assert len(audit_rows(app, "UPLOAD_REJECTED")) == 1


def test_real_png_signature_is_accepted(app):
    c, h = login_as(app, "alice")
    case = new_case(c, h)
    assert upload(c, h, case["id"], name="photo.png", content=PNG).status_code == 201


def test_duplicates(app):
    c, h = login_as(app, "alice")
    first = new_case(c, h, "First")
    second = new_case(c, h, "Second")
    assert upload(c, h, first["id"]).status_code == 201

    r = upload(c, h, first["id"])  # same file, same case
    assert r.status_code == 409 and code(r) == "DUPLICATE_EVIDENCE"

    assert upload(c, h, second["id"]).status_code == 201  # other case: allowed silently
    flags = [json.loads(row.details_json)["duplicate_of_other_case"]
             for row in audit_rows(app, "EVIDENCE_REGISTERED")]
    assert flags == [False, True]


def test_upload_permissions(app):
    alice, ha = login_as(app, "alice")
    case = new_case(alice, ha)
    url = f"/api/v1/cases/{case['id']}/evidence"

    r = TestClient(app).post(url, files={"file": ("a.txt", b"x")})
    assert r.status_code == 401
    r = alice.post(url, files={"file": ("a.txt", b"x")})  # no CSRF header
    assert r.status_code == 403 and code(r) == "CSRF_FAILED"

    viewer, hv = login_as(app, "vic", "viewer")
    add_member(app, case["id"], "vic")
    admin, hadm = login_as(app, "root", "admin")
    bob, hb = login_as(app, "bob")  # analyst, but not a member
    assert upload(viewer, hv, case["id"]).status_code == 403
    assert upload(admin, hadm, case["id"]).status_code == 403
    assert upload(bob, hb, case["id"]).status_code == 404


def test_upload_rate_limit(app):
    c, h = login_as(app, "alice")
    case = new_case(c, h)
    for i in range(10):
        assert upload(c, h, case["id"], content=f"file {i}".encode()).status_code == 201
    r = upload(c, h, case["id"], content=b"one too many")
    assert r.status_code == 429 and code(r) == "RATE_LIMITED"

def blocks(app):
    with app.state.session_factory() as db:
        return list(db.scalars(select(Block).order_by(Block.index)))


def test_genesis_block_exists_at_startup(app):
    rows = blocks(app)
    assert len(rows) == 1 and rows[0].event_type == "GENESIS" and rows[0].index == 0


def test_upload_appends_a_linked_register_block(app):
    c, h = login_as(app, "alice")
    case = new_case(c, h)
    ev1 = upload(c, h, case["id"], content=b"one").json()["evidence"]
    ev2 = upload(c, h, case["id"], content=b"two").json()["evidence"]
    genesis, b1, b2 = blocks(app)
    assert (b1.index, b1.event_type, b1.evidence_id) == (1, "REGISTER", ev1["id"])
    assert b1.prev_hash == genesis.block_hash
    assert b2.index == 2 and b2.evidence_id == ev2["id"] and b2.prev_hash == b1.block_hash
    assert json.loads(b1.payload_json)["evidence_sha256"] == ev1["sha256"]
    assert b1.signature and b1.key_fingerprint
    logged = [json.loads(r.details_json)["block_index"] for r in audit_rows(app, "EVIDENCE_REGISTERED")]
    assert logged == [1, 2]


def assert_nothing_left_behind(app, r):
    assert r.status_code == 500 and code(r) == "INTERNAL_ERROR"
    with app.state.session_factory() as db:
        assert db.scalar(select(func.count()).select_from(Evidence)) == 0
    assert len(blocks(app)) == 1  # genesis only
    assert storage_files(app) == []
    assert len(audit_rows(app, "UPLOAD_REJECTED")) == 1


def test_failed_block_append_leaves_nothing_behind(app, monkeypatch):
    def boom(*args, **kwargs):
        raise BlockError("CHAIN_CONFLICT", "simulated")

    monkeypatch.setattr("app.services.evidence.append_register_block", boom)
    c, h = login_as(app, "alice")
    case = new_case(c, h)
    r = upload(c, h, case["id"])
    assert "simulated" not in r.text  # no internals in the response
    assert_nothing_left_behind(app, r)


def test_analyst_without_signing_key_cannot_register(app):
    c, h = login_as(app, "alice", with_keys=False)
    case = new_case(c, h)
    assert_nothing_left_behind(app, upload(c, h, case["id"]))


def test_filename_length_boundary(app):
    c, h = login_as(app, "alice")
    case = new_case(c, h)
    r = upload(c, h, case["id"], name="a" * 251 + ".txt", content=b"one")  # 255 chars
    assert r.status_code == 201
    assert len(r.json()["evidence"]["original_filename"]) == 255
    r = upload(c, h, case["id"], name="a" * 252 + ".txt", content=b"two")  # 256 chars
    assert r.status_code == 400 and code(r) == "VALIDATION_ERROR"
    assert len(audit_rows(app, "UPLOAD_REJECTED")) == 1