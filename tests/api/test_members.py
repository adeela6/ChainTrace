"""Case membership routes: POST/DELETE /cases/{id}/members, GET .../members/candidates.

Seeded state (scripts/seed_demo_data.py):
  laptop case (created by ahmed): ahmed, sara, bilal, vera
      incident_notes.txt custodian bilal; server_access.log custodian ahmed, pending to sara
  server case (created by ahmed): ahmed, sara
"""

import json
import uuid

from fastapi.testclient import TestClient
from sqlalchemy import select

from app.repository.audit import CASE_MEMBER_CHANGED
from app.repository.models import AuditEvent
from tests.helpers import assert_error, assert_verification_result
from tests.seeded import API


def members_url(seeded, case="server", user=None):
    url = f"{API}/cases/{seeded.case_id(case)}/members"
    return f"{url}/{user}" if user else url


def add(seeded, actor, user_id, case="server"):
    client, headers = seeded.login(actor)
    return client.post(members_url(seeded, case), headers=headers, json={"user_id": user_id})


def remove(seeded, actor, user_id, case="laptop"):
    client, headers = seeded.login(actor)
    return client.delete(members_url(seeded, case, user_id), headers=headers)


def member_events(seeded):
    """CASE_MEMBER_CHANGED events written by this test (the seed's own are skipped)."""
    with seeded.app.state.session_factory() as db:
        rows = db.scalars(
            select(AuditEvent)
            .where(AuditEvent.event_type == CASE_MEMBER_CHANGED)
            .order_by(AuditEvent.timestamp)
        ).all()
    events = [(r.outcome, json.loads(r.details_json)) for r in rows]
    return events[SEED_MEMBER_EVENTS:]


SEED_MEMBER_EVENTS = 4  # seed_demo_data adds sara, bilal, vera to laptop and sara to server


def test_seed_adds_members_through_the_route(seeded):
    with seeded.app.state.session_factory() as db:
        rows = db.scalars(select(AuditEvent).where(AuditEvent.event_type == CASE_MEMBER_CHANGED)).all()
    assert len(rows) == SEED_MEMBER_EVENTS
    assert all(r.outcome == "SUCCESS" and json.loads(r.details_json)["action"] == "added" for r in rows)
    assert member_names(seeded, "laptop") == {"ahmed", "sara", "bilal", "vera"}
    assert member_names(seeded, "server") == {"ahmed", "sara"}


def member_names(seeded, case):
    client, _ = seeded.login("ahmed")
    return {m["username"] for m in client.get(f"{API}/cases/{seeded.case_id(case)}").json()["members"]}


# --- adding --------------------------------------------------------------------------


def test_case_creator_adds_a_member_who_then_sees_the_case(seeded):
    blocks = seeded.block_count()
    bilal, _ = seeded.login("bilal")
    assert bilal.get(f"{API}/cases/{seeded.case_id('server')}").status_code == 404

    r = add(seeded, "ahmed", seeded.user_id("bilal"))
    assert r.status_code == 201
    assert r.json() == {"member": {"id": seeded.user_id("bilal"), "username": "bilal", "role": "analyst"},
                        "created": True}
    assert "bilal" in member_names(seeded, "server")
    assert bilal.get(f"{API}/cases/{seeded.case_id('server')}").status_code == 200

    assert member_events(seeded) == [("SUCCESS", {
        "case_id": seeded.case_id("server"), "user_id": seeded.user_id("bilal"), "action": "added"})]
    assert seeded.block_count() == blocks  # membership is not a ledger event
    assert_verification_result(seeded.verify(), "PASS")


def test_adding_an_existing_member_changes_nothing(seeded):
    r = add(seeded, "ahmed", seeded.user_id("sara"))
    assert r.status_code == 200 and r.json()["created"] is False
    assert member_events(seeded) == []


def test_admin_can_add_to_any_case_and_viewers_can_be_added(seeded):
    r = add(seeded, "admin", seeded.user_id("vera"))
    assert r.status_code == 201 and r.json()["member"]["role"] == "viewer"


def test_who_may_not_manage_members(seeded):
    real, fake = seeded.case_id("server"), str(uuid.uuid4())
    vera, hv = seeded.login("vera")
    # Viewer: role check before any lookup, identical for a real and a made-up case.
    responses = [vera.post(f"{API}/cases/{c}/members", headers=hv, json={"user_id": seeded.user_id("bilal")})
                 for c in (real, fake)]
    for r in responses:
        assert_error(r, "FORBIDDEN")
    assert {k: v for k, v in responses[0].json()["error"].items() if k != "request_id"} == \
           {k: v for k, v in responses[1].json()["error"].items() if k != "request_id"}

    # Analyst outside the case: 404, like a case that doesn't exist.
    assert_error(add(seeded, "bilal", seeded.user_id("vera")), "NOT_FOUND")
    # Member who didn't create the case: 403, audited as a denied change.
    assert_error(add(seeded, "sara", seeded.user_id("bilal")), "FORBIDDEN")
    assert member_events(seeded) == [("DENIED", {
        "case_id": real, "user_id": seeded.user_id("bilal"), "action": "added", "error_code": "FORBIDDEN"})]

    # No session, and no CSRF token.
    r = TestClient(seeded.app).post(members_url(seeded), json={"user_id": seeded.user_id("bilal")})
    assert_error(r, "UNAUTHENTICATED")
    ahmed, _ = seeded.login("ahmed")
    assert_error(ahmed.post(members_url(seeded), json={"user_id": seeded.user_id("bilal")}), "CSRF_FAILED")
    assert "bilal" not in member_names(seeded, "server")


def test_invalid_people_to_add_all_get_the_same_answer(seeded):
    admin, hadm = seeded.login("admin")
    inactive = admin.post(f"{API}/admin/users", headers=hadm,
                          json={"username": "gone", "password": "gone-password-1", "role": "analyst"}).json()
    admin.patch(f"{API}/admin/users/{inactive['user']['id']}", headers=hadm, json={"is_active": False})
    with seeded.app.state.session_factory() as db:
        from app.repository.models import User
        admin_id = db.scalar(select(User.id).where(User.role == "admin"))

    targets = [admin_id, inactive["user"]["id"], str(uuid.uuid4()), "not-a-uuid"]
    errors = [assert_error(add(seeded, "ahmed", t), "VALIDATION_ERROR") for t in targets]
    assert len({e["message"] for e in errors}) == 1
    assert all(outcome == "FAILURE" for outcome, _ in member_events(seeded))

    ahmed, ha = seeded.login("ahmed")
    r = ahmed.post(members_url(seeded), headers=ha, json={"user_id": seeded.user_id("bilal"), "role": "admin"})
    assert_error(r, "VALIDATION_ERROR")  # unknown fields are rejected


# --- removing ------------------------------------------------------------------------


def test_removing_a_member_ends_their_access(seeded):
    vera, _ = seeded.login("vera")
    laptop = f"{API}/cases/{seeded.case_id('laptop')}"
    assert vera.get(laptop).status_code == 200

    r = remove(seeded, "ahmed", seeded.user_id("vera"))
    assert r.status_code == 200 and r.json() == {"removed": True}
    assert_error(vera.get(laptop), "NOT_FOUND")
    assert member_events(seeded) == [("SUCCESS", {
        "case_id": seeded.case_id("laptop"), "user_id": seeded.user_id("vera"), "action": "removed"})]


def test_people_holding_evidence_cannot_be_removed(seeded):
    blocked = {
        "ahmed": "creator (and custodian of server_access.log)",
        "bilal": "custodian of incident_notes.txt",
        "sara": "receiver of the pending server_access.log transfer",
    }
    errors = [assert_error(remove(seeded, "admin", seeded.user_id(name)), "VALIDATION_ERROR") for name in blocked]
    assert len({e["message"] for e in errors}) == 1
    assert member_names(seeded, "laptop") >= set(blocked)


def test_removed_member_can_no_longer_receive_evidence(seeded):
    assert remove(seeded, "ahmed", seeded.user_id("sara"), case="server").status_code == 200
    assert_error(seeded.transfer("ahmed", "chat_export.json", "sara"), "INVALID_RECIPIENT")


def test_remove_rejections(seeded):
    assert_error(remove(seeded, "ahmed", seeded.user_id("bilal"), case="server"), "NOT_FOUND")  # not a member
    assert_error(remove(seeded, "ahmed", "not-a-uuid"), "NOT_FOUND")
    assert_error(remove(seeded, "sara", seeded.user_id("vera")), "FORBIDDEN")   # member, not creator
    assert_error(remove(seeded, "vera", seeded.user_id("sara")), "FORBIDDEN")   # viewer role
    assert "vera" in member_names(seeded, "laptop")


# --- candidates ----------------------------------------------------------------------


def test_candidates_lists_people_who_could_be_added(seeded):
    ahmed, _ = seeded.login("ahmed")
    r = ahmed.get(f"{members_url(seeded)}/candidates")
    assert r.status_code == 200
    assert [c["username"] for c in r.json()["candidates"]] == ["bilal", "vera"]  # no admin, no members

    admin, _ = seeded.login("admin")
    assert admin.get(f"{members_url(seeded, 'laptop')}/candidates").json()["candidates"] == []


def test_candidates_is_only_for_people_who_manage_the_case(seeded):
    sara, _ = seeded.login("sara")
    vera, _ = seeded.login("vera")
    assert_error(sara.get(f"{members_url(seeded)}/candidates"), "FORBIDDEN")
    assert_error(vera.get(f"{members_url(seeded, 'laptop')}/candidates"), "FORBIDDEN")
    assert member_events(seeded) == []  # listing never writes CASE_MEMBER_CHANGED
