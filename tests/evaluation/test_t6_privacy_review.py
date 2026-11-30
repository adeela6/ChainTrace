"""T6 Privacy review: what a viewer sees, and whether any secret reaches a response, export or the audit log."""

import base64
import json

import pytest
from cryptography.hazmat.primitives import serialization
from sqlalchemy import select

from app.api.deps import SESSION_COOKIE
from app.repository.models import User
from scripts.seed_demo_data import CASES
from tests.conftest import TEST_MASTER_KEY
from tests.helpers import assert_error, assert_no_leaks

API = "/api/v1"
NAMES = ("admin", "ahmed", "sara", "bilal", "vera")
REASONS = ("Sent to lab for analysis", "Second review by senior examiner", "Log review")
WRONG_PASSWORD = "not-the-right-password-T6"


def collect_secrets(seeded, clients) -> list[str]:
    """Every secret value that exists in this test run (searched for literally)."""
    secrets = [seeded.state["admin_password"], seeded.state["user_password"], WRONG_PASSWORD, TEST_MASTER_KEY]
    for client, headers in clients:
        secrets.append(headers["X-CSRF-Token"])
        secrets.append(client.cookies.get(SESSION_COOKIE))
    with seeded.app.state.session_factory() as db:
        for user in db.scalars(select(User)):
            secrets.append(user.password_hash)
            if user.encrypted_private_key:
                secrets.append(user.encrypted_private_key)
                raw = seeded.private_key(user.username).private_bytes(
                    serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption()
                )
                secrets += [base64.b64encode(raw).decode(), raw.hex()]
    for name, content in seeded.state["files"].items():
        if not name.endswith(".png"):
            secrets.append(content.decode("utf-8").strip())  # file contents must never be exported
    assert all(secrets), "every secret should have a value in this run"
    return secrets


@pytest.mark.evaluation_case(
    id="T6",
    input="Viewer opens a case and its evidence; admin exports a case report and the audit log",
    expected="Viewer sees no file names, titles, descriptions, reasons or usernames; no secrets anywhere",
)
def test_t6_viewer_redaction_and_no_secrets_anywhere(seeded):
    viewer, viewer_headers = seeded.login("vera")
    admin, admin_headers = seeded.login("admin")
    ahmed, ahmed_headers = seeded.login("ahmed")
    laptop = seeded.case_id("laptop")

    # Produce some failures too, so the audit log has something sensitive to (not) record.
    from fastapi.testclient import TestClient
    r = TestClient(seeded.app).post(f"{API}/auth/login", json={"username": "sara", "password": WRONG_PASSWORD})
    assert_error(r, "INVALID_CREDENTIALS")
    r = ahmed.post(f"{API}/evidence/{seeded.evidence_id('chat_export.json')}/transfers", headers=ahmed_headers,
                   json={"to_user_id": seeded.user_id("sara"), "reason": "x", "password": WRONG_PASSWORD})
    assert_error(r, "REAUTH_FAILED")

    # --- what the viewer sees ---------------------------------------------------
    viewer_texts = []
    for path in (f"{API}/cases", f"{API}/cases/{laptop}",
                 f"{API}/evidence/{seeded.evidence_id('incident_notes.txt')}",
                 f"{API}/evidence/{seeded.evidence_id('server_access.log')}"):
        r = viewer.get(path)
        assert r.status_code == 200, path
        viewer_texts.append(r.text)
    viewer_text = "\n".join(viewer_texts)

    case_spec = CASES["laptop"]
    hidden = [*case_spec["files"], case_spec["title"], case_spec["description"], *REASONS, *NAMES]
    for value in hidden:
        assert value not in viewer_text, f"viewer can see {value!r}"
    # ...but still sees each evidence ID and hash, so integrity can be checked independently.
    viewer_evidence = json.loads(viewer_texts[1])["evidence"]
    assert {e["id"] for e in viewer_evidence} == {seeded.evidence_id(f) for f in case_spec["files"]}
    assert all(len(e["sha256"]) == 64 for e in viewer_evidence)

    # The viewer can't export or read the audit log at all.
    assert_error(viewer.get(f"{API}/cases/{laptop}/export"), "FORBIDDEN")
    assert_error(viewer.get(f"{API}/admin/audit"), "FORBIDDEN")

    # --- exports and the audit log ----------------------------------------------
    outputs = {"viewer pages": viewer_text}
    for key in ("laptop", "server"):
        r = admin.get(f"{API}/cases/{seeded.case_id(key)}/export", params={"format": "json"})
        assert r.status_code == 200
        outputs[f"{key} report"] = r.text
    for path in (f"{API}/admin/audit", f"{API}/admin/audit/export"):
        r = admin.get(path, params={"limit": 500} if path.endswith("audit") else None)
        assert r.status_code == 200, r.text
        outputs[path] = r.text
    outputs["verification result"] = json.dumps(seeded.verify())

    secrets = collect_secrets(seeded, [(viewer, viewer_headers), (admin, admin_headers), (ahmed, ahmed_headers)])
    for where, text in outputs.items():
        try:
            assert_no_leaks(text, secrets)
        except AssertionError as exc:
            raise AssertionError(f"{where}: {exc}") from None

    # LOGIN_FAILED records the typed username and nothing else.
    audit = json.loads(outputs[f"{API}/admin/audit"])
    events = audit.get("events", audit.get("audit_events", []))
    failed = [e for e in events if e["event_type"] == "LOGIN_FAILED"]
    assert failed and all(e["details"] == {"username": "sara"} for e in failed)
