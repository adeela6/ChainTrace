"""Case report export: GET /cases/{id}/export (test plan sections 4 and 12, T6)."""

import base64
import json
import uuid

import pytest
from cryptography.fernet import Fernet
from fastapi.testclient import TestClient
from sqlalchemy import select

from app.api.reports import router as reports_router
from app.api.security import hash_password
from app.config import Settings
from app.engine.blocks import TRANSFER, build_block
from app.engine.keys import decrypt_private_key, new_user_keys
from app.main import create_app
from app.repository.ledger import append_block, get_last_block
from app.repository.models import (
    AuditEvent,
    CaseMember,
    Evidence,
    User,
    VerificationResult,
)

PASSWORD = "correct-horse-battery"
FILE = b"hello evidence for the report"


@pytest.fixture
def app(tmp_path):
    settings = Settings(
        _env_file=None,
        CHAINTRACE_MASTER_KEY=Fernet.generate_key().decode(),
        DATABASE_URL=f"sqlite:///{tmp_path / 'test.db'}",
        STORAGE_DIR=str(tmp_path / "storage" / "evidence"),
    )
    app = create_app(settings)
    # Until app/main.py includes this router, the tests add it themselves.
    if not any(getattr(r, "path", "") == "/api/v1/cases/{case_id}/export" for r in app.routes):
        app.include_router(reports_router, prefix="/api/v1")
    return app


def login_as(app, username, role="analyst"):
    keys = new_user_keys(app.state.settings.CHAINTRACE_MASTER_KEY) if role == "analyst" else {}
    with app.state.session_factory() as db:
        db.add(User(username=username, password_hash=hash_password(PASSWORD), role=role, **keys))
        db.commit()
    client = TestClient(app)
    r = client.post("/api/v1/auth/login", json={"username": username, "password": PASSWORD})
    assert r.status_code == 200
    return client, {"X-CSRF-Token": r.json()["csrf_token"]}


def user_id(app, username):
    with app.state.session_factory() as db:
        return db.scalar(select(User.id).where(User.username == username))


def add_member(app, case_id, username):
    with app.state.session_factory() as db:
        db.add(CaseMember(case_id=case_id, user_id=user_id(app, username)))
        db.commit()


def case_with_evidence(client, headers, title="Laptop theft"):
    case = client.post("/api/v1/cases", json={"title": title}, headers=headers).json()["case"]
    r = client.post(
        f"/api/v1/cases/{case['id']}/evidence",
        files={"file": ("note.txt", FILE)},
        headers=headers,
    )
    assert r.status_code == 201
    return case, r.json()["evidence"]


def add_transfer_block(app, evidence_id, from_name, to_name, reason):
    """Appends a signed TRANSFER block, as the (not yet built) transfer route will."""
    with app.state.session_factory() as db:
        sender = db.scalar(select(User).where(User.username == from_name))
        item = db.get(Evidence, evidence_id)
        private_key = decrypt_private_key(
            sender.encrypted_private_key, app.state.settings.CHAINTRACE_MASTER_KEY
        )
        block = build_block(
            get_last_block(db),
            event_type=TRANSFER,
            case_id=item.case_id,
            evidence_id=item.id,
            actor_id=sender.id,
            payload={
                "transfer_id": str(uuid.uuid4()),
                "from_user_id": sender.id,
                "to_user_id": user_id(app, to_name),
                "evidence_sha256": item.sha256,
                "reason": reason,
            },
            private_key=private_key,
        )
        append_block(db, block, sender.public_key)
        db.commit()


def export(client, case_id, fmt=None):
    url = f"/api/v1/cases/{case_id}/export"
    return client.get(url, params={"format": fmt} if fmt else None)


def code(response):
    return response.json()["error"]["code"]


def test_json_report_contents(app):
    alice, ha = login_as(app, "alice")
    login_as(app, "bob")
    case, item = case_with_evidence(alice, ha)
    add_member(app, case["id"], "bob")
    add_transfer_block(app, item["id"], "alice", "bob", "Sent to the forensics lab")

    r = export(alice, case["id"])
    assert r.status_code == 200
    assert r.headers["content-type"] == "application/json"
    assert r.headers["content-disposition"] == (
        f'attachment; filename="{case["case_number"]}-report.json"'
    )
    report = r.json()

    assert report["generated_by"] == "alice"
    assert report["case"]["case_number"] == case["case_number"]
    assert report["case"]["title"] == "Laptop theft"
    assert report["case"]["created_by"] == "alice"
    assert report["last_verification"] is None

    [evidence] = report["evidence"]
    assert evidence["original_filename"] == "note.txt"
    assert evidence["sha256"] == item["sha256"]
    assert evidence["current_custodian"] == "alice"
    register, transfer = evidence["custody_history"]
    assert (register["event"], register["actor"]) == ("REGISTER", "alice")
    assert (transfer["event"], transfer["from"], transfer["to"]) == ("TRANSFER", "alice", "bob")
    assert transfer["reason"] == "Sent to the forensics lab"
    assert transfer["block_index"] > register["block_index"]


def test_report_records_the_chain_head_at_export(app):
    alice, ha = login_as(app, "alice")
    case, _ = case_with_evidence(alice, ha)
    with app.state.session_factory() as db:
        head = get_last_block(db)

    report = export(alice, case["id"]).json()
    assert report["chain_head"] == {"head_index": head["index"], "head_hash": head["block_hash"]}

    # The audit event carries the same head, so the export can be checked later.
    with app.state.session_factory() as db:
        [event] = db.scalars(
            select(AuditEvent).where(AuditEvent.event_type == "REPORT_EXPORTED")
        ).all()
    details = json.loads(event.details_json)
    assert event.outcome == "SUCCESS" and event.target_id == case["id"]
    assert details == {
        "case_number": case["case_number"],
        "format": "json",
        "head_index": head["index"],
        "head_hash": head["block_hash"],
    }


def test_report_includes_the_last_case_verification(app):
    alice, ha = login_as(app, "alice")
    case, _ = case_with_evidence(alice, ha)
    with app.state.session_factory() as db:
        for status, run_at in (("FAIL", "2026-01-01T10:00:00.000Z"), ("PASS", "2026-01-02T10:00:00.000Z")):
            db.add(
                VerificationResult(
                    scope="case",
                    target_id=case["id"],
                    status=status,
                    result_json=json.dumps({"head_index": 1, "head_hash": "a" * 64}),
                    run_by=user_id(app, "alice"),
                    run_at=run_at,
                )
            )
        db.commit()

    last = export(alice, case["id"]).json()["last_verification"]
    assert last == {
        "status": "PASS",
        "run_at": "2026-01-02T10:00:00.000Z",
        "head_index": 1,
        "head_hash": "a" * 64,
    }


def test_pdf_report(app):
    alice, ha = login_as(app, "alice")
    case, _ = case_with_evidence(alice, ha, title="<script>alert(1)</script> & <b>bold</b>")

    r = export(alice, case["id"], "pdf")
    assert r.status_code == 200
    assert r.headers["content-type"] == "application/pdf"
    assert r.headers["content-disposition"].endswith(f'{case["case_number"]}-report.pdf"')
    assert r.content.startswith(b"%PDF-")


def test_wrapped_export_carries_the_same_file(app):
    alice, ha = login_as(app, "alice")
    case, _ = case_with_evidence(alice, ha)

    r = alice.get(f"/api/v1/cases/{case['id']}/export", params={"format": "pdf", "wrapped": "true"})
    assert r.status_code == 200
    assert r.headers["content-type"] == "application/json"
    data = r.json()
    assert data["filename"] == f'{case["case_number"]}-report.pdf'
    assert data["content_type"] == "application/pdf"
    assert base64.b64decode(data["content_base64"]).startswith(b"%PDF-")

    viewer, _ = login_as(app, "vic", "viewer")  # wrapping doesn't bypass the role check
    add_member(app, case["id"], "vic")
    r = viewer.get(f"/api/v1/cases/{case['id']}/export", params={"wrapped": "true"})
    assert r.status_code == 403


def test_who_can_export(app):
    alice, ha = login_as(app, "alice")
    case, _ = case_with_evidence(alice, ha)
    bob, _ = login_as(app, "bob")  # analyst, not a member
    root, _ = login_as(app, "root", "admin")
    vic, _ = login_as(app, "vic", "viewer")
    add_member(app, case["id"], "vic")

    assert export(root, case["id"]).status_code == 200  # admins see every case

    r = export(vic, case["id"])  # viewers never export, even as members
    assert r.status_code == 403 and code(r) == "FORBIDDEN"

    r = export(bob, case["id"])  # same answer as for a case that doesn't exist
    assert r.status_code == 404 and code(r) == "NOT_FOUND"
    assert export(bob, str(uuid.uuid4())).status_code == 404
    assert export(bob, "not-a-uuid").status_code == 404

    assert export(TestClient(app), case["id"]).status_code == 401

    r = export(alice, case["id"], "docx")
    assert r.status_code == 400 and code(r) == "VALIDATION_ERROR"


def test_report_contains_no_secrets(app):
    alice, ha = login_as(app, "alice")
    case, _ = case_with_evidence(alice, ha)
    r = export(alice, case["id"])
    body = r.text

    with app.state.session_factory() as db:
        user = db.scalar(select(User).where(User.username == "alice"))
        secrets = [
            PASSWORD,
            user.password_hash,
            user.encrypted_private_key,
            app.state.settings.CHAINTRACE_MASTER_KEY,
            ha["X-CSRF-Token"],
            alice.cookies.get("chaintrace_session") or "",
            FILE.decode(),
        ]
    for secret in filter(None, secrets):
        assert secret not in body
