import json

import pytest
from cryptography.fernet import Fernet
from fastapi.testclient import TestClient
from sqlalchemy import select

from app.api.security import hash_password
from app.config import Settings
from app.engine.keys import new_user_keys
from app.main import create_app
from app.repository.models import AuditEvent, CaseMember, User

PASSWORD = "correct-horse-battery"
BAD = "wrong-password-1"
AUDIT = "/api/v1/admin/audit"
EXPORT = "/api/v1/admin/audit/export"
EVENT_FIELDS = {
    "id", "timestamp", "actor_id", "actor_role", "event_type", "target_type",
    "target_id", "outcome", "ip", "request_id", "details",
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


def make_user(app, username, role="analyst", active=True):
    master = app.state.settings.CHAINTRACE_MASTER_KEY
    keys = new_user_keys(master) if role == "analyst" else {}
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


def audit_rows(app, event_type):
    with app.state.session_factory() as db:
        return list(db.scalars(select(AuditEvent).where(AuditEvent.event_type == event_type)))


def code(response):
    return response.json()["error"]["code"]


@pytest.mark.parametrize("path", [AUDIT, EXPORT])
def test_audit_routes_are_admin_only(app, path):
    make_user(app, "alice")
    make_user(app, "vic", "viewer")
    make_user(app, "root", "admin")
    assert TestClient(app).get(path).status_code == 401
    for name in ("alice", "vic"):
        client, _ = sign_in(app, name)
        r = client.get(path)
        assert r.status_code == 403 and code(r) == "FORBIDDEN"
    assert len(audit_rows(app, "ACCESS_DENIED")) == 2
    admin, _ = sign_in(app, "root")
    assert admin.get(path).status_code == 200


def test_audit_list_shape_filters_and_paging(app):
    make_user(app, "root", "admin")
    make_user(app, "alice")
    anon = TestClient(app)
    for name in ("alice", "nobody"):
        anon.post("/api/v1/auth/login", json={"username": name, "password": BAD})
    admin, _ = sign_in(app, "root")

    body = admin.get(AUDIT, params={"event_type": "LOGIN_FAILED"}).json()
    assert body["total"] == 2 and len(body["events"]) == 2
    assert set(body["events"][0]) == EVENT_FIELDS
    assert {e["details"]["username"] for e in body["events"]} == {"alice", "nobody"}
    assert all(e["outcome"] == "FAILURE" for e in body["events"])

    assert admin.get(AUDIT, params={"outcome": "SUCCESS"}).json()["total"] == 1

    page1 = admin.get(AUDIT, params={"limit": 1}).json()
    page2 = admin.get(AUDIT, params={"limit": 1, "offset": 1}).json()
    assert page1["total"] == page2["total"] == 3
    assert page1["events"][0]["id"] != page2["events"][0]["id"]


def test_audit_time_filters_and_bad_input(app):
    make_user(app, "root", "admin")
    admin, _ = sign_in(app, "root")
    assert admin.get(AUDIT, params={"since": "2000-01-01T00:00:00Z"}).json()["total"] == 1
    assert admin.get(AUDIT, params={"since": "2999-01-01T00:00:00Z"}).json()["total"] == 0
    assert admin.get(AUDIT, params={"until": "2000-01-01T00:00:00Z"}).json()["total"] == 0
    for bad in (
        {"event_type": "NOT_A_TYPE"}, {"outcome": "MAYBE"}, {"since": "yesterday"},
        {"limit": 501}, {"offset": -1},
    ):
        r = admin.get(AUDIT, params=bad)
        assert r.status_code == 400 and code(r) == "VALIDATION_ERROR"


def test_audit_export_contents_and_event(app):
    make_user(app, "root", "admin")
    admin, _ = sign_in(app, "root")

    r = admin.get(EXPORT)
    assert r.status_code == 200
    assert "attachment" in r.headers["content-disposition"]
    assert r.headers["cache-control"] == "no-store"
    data = r.json()
    assert data["event_count"] == len(data["events"]) == 1  # just the LOGIN
    assert data["chain_head"]["head_index"] == 0  # genesis only
    assert data["exported_by"]

    rows = audit_rows(app, "AUDIT_EXPORTED")
    assert len(rows) == 1
    details = json.loads(rows[0].details_json)
    assert details["event_count"] == 1 and details["head_index"] == 0

    again = admin.get(EXPORT).json()  # now includes the first export's event
    assert {e["event_type"] for e in again["events"]} == {"LOGIN", "AUDIT_EXPORTED"}
    stamps = [e["timestamp"] for e in again["events"]]
    assert stamps == sorted(stamps)


def test_audit_export_contains_no_secrets(app):
    make_user(app, "root", "admin")
    make_user(app, "alice")
    TestClient(app).post("/api/v1/auth/login", json={"username": "alice", "password": BAD})
    admin, headers = sign_in(app, "root")
    text = admin.get(EXPORT).text
    for secret in (
        PASSWORD, BAD, headers["X-CSRF-Token"],
        admin.cookies.get("chaintrace_session"),
        app.state.settings.CHAINTRACE_MASTER_KEY,
    ):
        assert secret and secret not in text


def test_case_detail_lists_active_members_for_non_viewers(app):
    make_user(app, "alice")
    bob_id = make_user(app, "bob")
    dan_id = make_user(app, "dan", active=False)
    vic_id = make_user(app, "vic", "viewer")
    make_user(app, "root", "admin")
    alice, ha = sign_in(app, "alice")
    case = alice.post("/api/v1/cases", json={"title": "C"}, headers=ha).json()["case"]
    for user_id in (bob_id, dan_id, vic_id):
        add_member(app, case["id"], user_id)
    url = f"/api/v1/cases/{case['id']}"

    members = alice.get(url).json()["members"]
    assert [(m["username"], m["role"]) for m in members] == [
        ("alice", "analyst"), ("bob", "analyst"), ("vic", "viewer"),
    ]  # inactive dan is left out
    assert all(set(m) == {"id", "username", "role"} for m in members)

    admin, _ = sign_in(app, "root")
    assert len(admin.get(url).json()["members"]) == 3

    viewer, _ = sign_in(app, "vic")
    r = viewer.get(url)
    assert "members" not in r.json()
    assert "alice" not in r.text and "bob" not in r.text