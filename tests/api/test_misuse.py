"""Misuse, ledger-safety and audit-coverage tests from test plan sections 4, 5 and 7.

CSRF-02, INJ-01, LEDGER-01, LEDGER-02, AUD-01/AUD-02 and the "403 looks the same
for real and fake IDs" check. They start from the seeded demo state (tests/seeded.py).
"""

import sqlite3
import threading
import uuid

import pytest
from fastapi.testclient import TestClient

from app.repository.models import UserSession
from tests.helpers import (
    AUDIT_EVENT_TYPES,
    assert_audit_event,
    assert_error,
    assert_verification_result,
)
from tests.seeded import API  # the `seeded` fixture comes from tests/api/conftest.py

SQL_LIKE = "' OR 1=1 --"


def without_request_id(response) -> dict:
    body = response.json()
    body["error"].pop("request_id")
    return body


def test_csrf_token_from_another_session_is_rejected(seeded):  # API-CSRF-02
    ahmed, _ = seeded.login("ahmed")
    _, sara_headers = seeded.login("sara")
    r = ahmed.post(f"{API}/cases", headers=sara_headers, json={"title": "Cross-session"})
    assert_error(r, "CSRF_FAILED")
    titles = [c["title"] for c in ahmed.get(f"{API}/cases").json()["cases"]]
    assert "Cross-session" not in titles


def test_sql_like_input_is_stored_as_plain_text(seeded):  # API-INJ-01
    r = TestClient(seeded.app).post(f"{API}/auth/login", json={"username": SQL_LIKE, "password": SQL_LIKE})
    assert_error(r, "INVALID_CREDENTIALS")

    ahmed, ha = seeded.login("ahmed")
    before = len(ahmed.get(f"{API}/cases").json()["cases"])
    title = f"Title {SQL_LIKE}; DROP TABLE cases; --"
    r = ahmed.post(f"{API}/cases", headers=ha, json={"title": title, "description": SQL_LIKE})
    assert r.status_code == 201
    case_id = r.json()["case"]["id"]
    assert ahmed.get(f"{API}/cases/{case_id}").json()["case"]["title"] == title
    assert len(ahmed.get(f"{API}/cases").json()["cases"]) == before + 1  # exactly one more, nothing else changed

    r = seeded.transfer("ahmed", "chat_export.json", "sara", reason=SQL_LIKE)
    assert r.status_code == 201
    history = ahmed.get(f"{API}/evidence/{seeded.evidence_id('chat_export.json')}").text
    assert SQL_LIKE.replace("'", "\\u0027") in history or SQL_LIKE in history
    assert_verification_result(seeded.verify(), "PASS")


@pytest.mark.parametrize("table", ["blocks", "audit_events", "verification_results"])
def test_append_only_tables_reject_update_and_delete(seeded, table):  # API-LEDGER-01
    seeded.verify()  # make sure verification_results has a row
    for sql in (f"UPDATE {table} SET rowid = rowid", f"DELETE FROM {table}"):
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            seeded.raw_sql(sql)


def test_simultaneous_transfers_never_share_a_block_index(seeded):  # API-LEDGER-02
    """Two sessions of ahmed transfer two different items at the same moment."""
    password = seeded.state["user_password"]
    clients = []
    for _ in range(2):
        client = TestClient(seeded.app)
        r = client.post(f"{API}/auth/login", json={"username": "ahmed", "password": password})
        clients.append((client, {"X-CSRF-Token": r.json()["csrf_token"]}))

    barrier = threading.Barrier(2)
    results = [None, None]

    def send(slot, file_name):
        client, headers = clients[slot]
        barrier.wait()
        results[slot] = client.post(
            f"{API}/evidence/{seeded.evidence_id(file_name)}/transfers", headers=headers,
            json={"to_user_id": seeded.user_id("sara"), "reason": "Race", "password": password},
        )

    threads = [threading.Thread(target=send, args=(0, "chat_export.json")),
               threading.Thread(target=send, args=(1, "cctv_frame.png"))]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=60)

    assert [r.status_code for r in results] == [201, 201], [r.text for r in results]
    indexes = {r.json()["transfer"]["block_index"] for r in results}
    assert indexes == {seeded.state["head_index"] + 1, seeded.state["head_index"] + 2}
    assert_verification_result(seeded.verify(), "PASS")


def test_forbidden_role_gets_the_same_403_for_real_and_fake_ids(seeded):  # section 4, extra check
    viewer, hv = seeded.login("vera")
    real, fake = seeded.case_id("laptop"), str(uuid.uuid4())
    for method, template in (("post", f"{API}/verify/case/{{}}"), ("get", f"{API}/cases/{{}}/export")):
        responses = [getattr(viewer, method)(template.format(i), headers=hv) for i in (real, fake)]
        for r in responses:
            assert_error(r, "FORBIDDEN")
        assert without_request_id(responses[0]) == without_request_id(responses[1])


def test_the_agreed_event_list_matches_the_app():
    from app.repository.audit import EVENT_TYPES

    assert len(AUDIT_EVENT_TYPES) == 19
    assert EVENT_TYPES == AUDIT_EVENT_TYPES


def test_every_audit_event_type_is_written_in_the_agreed_format(seeded):  # AUD-01, AUD-02
    admin, hadm = seeded.login("admin")
    ahmed, ha = seeded.login("ahmed")
    viewer, hv = seeded.login("vera")
    laptop = seeded.case_id("laptop")

    # The seed already wrote LOGIN, USER_CREATED, CASE_CREATED, EVIDENCE_REGISTERED,
    # TRANSFER_CREATED and TRANSFER_ACCEPTED. Produce the rest:
    r = admin.post(f"{API}/admin/users", headers=hadm,
                   json={"username": "temp_user", "password": "temp-password-1", "role": "viewer"})
    assert r.status_code == 201
    assert admin.patch(f"{API}/admin/users/{r.json()['user']['id']}", headers=hadm,
                       json={"is_active": False}).status_code == 200                       # ROLE_CHANGED
    assert admin.put(f"{API}/admin/config", headers=hadm, json={"max_upload_mb": 20}).status_code == 200  # CONFIG_CHANGED
    assert ahmed.post(f"{API}/cases/{laptop}/evidence", headers=ha,
                      files={"file": ("fake.png", b"not a png")}).status_code == 400     # UPLOAD_REJECTED
    assert seeded.transfer("ahmed", "chat_export.json", "sara").status_code == 201      # TRANSFER_CREATED
    r = ahmed.post(f"{API}/evidence/{seeded.evidence_id('cctv_frame.png')}/transfers", headers=ha,
                   json={"to_user_id": seeded.user_id("sara"), "reason": "x", "password": "wrong-password-1"})
    assert_error(r, "REAUTH_FAILED")                                                     # TRANSFER_REJECTED
    seeded.verify()                                                                      # VERIFICATION_RUN
    assert ahmed.get(f"{API}/cases/{laptop}/export").status_code == 200                 # REPORT_EXPORTED
    assert admin.get(f"{API}/admin/audit/export").status_code == 200                    # AUDIT_EXPORTED
    assert_error(viewer.post(f"{API}/cases", headers=hv, json={"title": "x"}), "FORBIDDEN")  # ACCESS_DENIED
    assert ahmed.post(f"{API}/cases/{seeded.case_id('server')}/members", headers=ha,
                      json={"user_id": seeded.user_id("bilal")}).status_code == 201     # CASE_MEMBER_CHANGED

    sara = TestClient(seeded.app)
    r = sara.post(f"{API}/auth/login", json={"username": "sara", "password": seeded.state["user_password"]})
    assert sara.post(f"{API}/auth/logout", headers={"X-CSRF-Token": r.json()["csrf_token"]}).status_code == 200  # LOGOUT

    bilal = TestClient(seeded.app)
    bilal.post(f"{API}/auth/login", json={"username": "bilal", "password": seeded.state["user_password"]})
    with seeded.app.state.session_factory() as db:
        for session in db.query(UserSession).filter(UserSession.user_id == seeded.user_id("bilal")):
            session.expires_at = "2000-01-01T00:00:00.000Z"
        db.commit()
    assert_error(bilal.get(f"{API}/auth/me"), "UNAUTHENTICATED")                       # SESSION_EXPIRED

    guesser = TestClient(seeded.app)
    codes = [guesser.post(f"{API}/auth/login", json={"username": "nobody", "password": "guess-guess"}).status_code
             for _ in range(6)]                                                          # LOGIN_FAILED x5
    assert codes == [401] * 5 + [429]                                                    # RATE_LIMITED

    body = admin.get(f"{API}/admin/audit", params={"limit": 500}).json()
    assert body["total"] <= 500, "raise the limit or page through the results"
    for event in body["events"]:
        assert_audit_event(event)
    assert {e["event_type"] for e in body["events"]} == AUDIT_EVENT_TYPES

    config = [e for e in body["events"] if e["event_type"] == "CONFIG_CHANGED"]
    assert config[0]["details"]["old"] == "25" and config[0]["details"]["new"] == "20"   # AUD-04
