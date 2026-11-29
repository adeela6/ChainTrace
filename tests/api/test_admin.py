import json
from uuid import uuid4

import pytest
from cryptography.fernet import Fernet
from fastapi.testclient import TestClient
from sqlalchemy import select

from app.api.security import hash_password
from app.config import Settings
from app.engine.keys import new_user_keys
from app.main import create_app
from app.repository.models import AuditEvent, User, UserSession

PASSWORD = "correct-horse-battery"
USERS = "/api/v1/admin/users"
CONFIG = "/api/v1/admin/config"
ALL_TYPES = ["csv", "jpg", "json", "log", "pdf", "png", "txt", "zip"]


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


def sign_in(app, username, password=PASSWORD):
    client = TestClient(app)
    r = client.post("/api/v1/auth/login", json={"username": username, "password": password})
    assert r.status_code == 200
    return client, {"X-CSRF-Token": r.json()["csrf_token"]}


def get_user(app, username):
    with app.state.session_factory() as db:
        return db.scalar(select(User).where(User.username == username))


def audit_rows(app, event_type):
    with app.state.session_factory() as db:
        return list(db.scalars(select(AuditEvent).where(AuditEvent.event_type == event_type)))


def code(response):
    return response.json()["error"]["code"]


def new_user(**override):
    return {"username": "newbie", "password": "long-enough-pass", "role": "analyst", **override}


def call(client, method, path, headers=None, body=None):
    kwargs = {"headers": headers} if headers else {}
    if body is not None:
        kwargs["json"] = body
    return getattr(client, method)(path, **kwargs)


def analyst_with_case(app):
    make_user(app, "alice")
    alice, headers = sign_in(app, "alice")
    case = alice.post("/api/v1/cases", json={"title": "C"}, headers=headers).json()["case"]
    return alice, headers, case["id"]


def upload(client, headers, case_id, name, content):
    return client.post(
        f"/api/v1/cases/{case_id}/evidence", files={"file": (name, content)}, headers=headers
    )


# ------------------------------------------------------------------ access
@pytest.mark.parametrize(
    "method, path, body",
    [
        ("get", USERS, None),
        ("post", USERS, new_user()),
        ("patch", f"{USERS}/{uuid4()}", {"is_active": False}),
        ("get", CONFIG, None),
        ("put", CONFIG, {"max_upload_mb": 5}),
    ],
)
def test_admin_routes_are_admin_only(app, method, path, body):
    make_user(app, "alice")
    make_user(app, "vic", "viewer")
    assert call(TestClient(app), method, path, body=body).status_code == 401
    for name in ("alice", "vic"):
        client, headers = sign_in(app, name)
        r = call(client, method, path, headers, body)
        assert r.status_code == 403 and code(r) == "FORBIDDEN"
    assert len(audit_rows(app, "ACCESS_DENIED")) == 2


# ------------------------------------------------------------------- users
def test_create_user_and_login(app):
    make_user(app, "root", "admin")
    admin, h = sign_in(app, "root")
    for role in ("analyst", "viewer", "admin"):
        r = admin.post(USERS, json=new_user(username=f"new_{role}", role=role), headers=h)
        assert r.status_code == 201
        view = r.json()["user"]
        assert set(view) == {"id", "username", "role", "is_active", "key_fingerprint", "created_at"}
        assert "long-enough-pass" not in r.text
        stored = get_user(app, f"new_{role}")
        assert stored.password_hash.startswith("$argon2id$")
        if role == "analyst":  # only analysts sign custody events
            assert len(view["key_fingerprint"]) == 16
            assert stored.public_key and stored.encrypted_private_key
        else:
            assert view["key_fingerprint"] is None and stored.public_key is None
    assert len(audit_rows(app, "USER_CREATED")) == 3
    sign_in(app, "new_analyst", "long-enough-pass")


@pytest.mark.parametrize(
    "override",
    [
        {"username": "ab"}, {"username": "a" * 33}, {"username": "has space"},
        {"username": "dash-name"}, {"username": ""},
        {"password": "123456789"}, {"role": "superuser"}, {"surprise": 1},
    ],
)
def test_create_user_rejects_bad_input(app, override):
    make_user(app, "root", "admin")
    admin, h = sign_in(app, "root")
    r = admin.post(USERS, json=new_user(**override), headers=h)
    assert r.status_code == 400 and code(r) == "VALIDATION_ERROR"
    with app.state.session_factory() as db:
        assert len(db.scalars(select(User)).all()) == 1  # nothing created


def test_create_user_boundaries_are_accepted(app):
    make_user(app, "root", "admin")
    admin, h = sign_in(app, "root")
    for name in ("abc", "a" * 32, "Mixed.Case_9"):
        r = admin.post(USERS, json=new_user(username=name, password="0123456789"), headers=h)
        assert r.status_code == 201


def test_duplicate_usernames_are_refused_case_insensitively(app):
    make_user(app, "root", "admin")
    admin, h = sign_in(app, "root")
    assert admin.post(USERS, json=new_user(username="carol"), headers=h).status_code == 201
    for name in ("carol", "Carol", "CAROL"):
        r = admin.post(USERS, json=new_user(username=name), headers=h)
        assert r.status_code == 400 and code(r) == "VALIDATION_ERROR"


def test_update_role_and_status(app):
    make_user(app, "root", "admin")
    vic_id = make_user(app, "vic", "viewer")
    admin, h = sign_in(app, "root")
    vic, _ = sign_in(app, "vic")

    r = admin.patch(f"{USERS}/{vic_id}", json={"role": "analyst"}, headers=h)
    assert r.status_code == 200 and r.json()["user"]["role"] == "analyst"
    assert get_user(app, "vic").public_key  # a promoted viewer gets a signing key
    first = audit_rows(app, "ROLE_CHANGED")[0]
    assert json.loads(first.details_json) == {"role": {"old": "viewer", "new": "analyst"}}

    r = admin.patch(f"{USERS}/{vic_id}", json={"is_active": False}, headers=h)
    assert r.status_code == 200 and r.json()["user"]["is_active"] is False
    assert vic.get("/api/v1/auth/me").status_code == 401  # the open session ended
    with app.state.session_factory() as db:
        assert db.scalars(select(UserSession).where(UserSession.user_id == vic_id)).first() is None
    r = TestClient(app).post("/api/v1/auth/login", json={"username": "vic", "password": PASSWORD})
    assert r.status_code == 401

    r = admin.patch(f"{USERS}/{vic_id}", json={"is_active": False}, headers=h)  # no change
    assert r.status_code == 200
    assert len(audit_rows(app, "ROLE_CHANGED")) == 2  # so no extra event


def test_update_rejects_bad_requests(app):
    make_user(app, "root", "admin")
    vic_id = make_user(app, "vic", "viewer")
    admin, h = sign_in(app, "root")
    for body in ({}, {"role": "boss"}, {"password": "new-password-123"}):
        r = admin.patch(f"{USERS}/{vic_id}", json=body, headers=h)
        assert r.status_code == 400 and code(r) == "VALIDATION_ERROR"
    for target in (str(uuid4()), "not-a-uuid"):
        r = admin.patch(f"{USERS}/{target}", json={"is_active": False}, headers=h)
        assert r.status_code == 404 and code(r) == "NOT_FOUND"


def test_the_last_active_admin_cannot_be_removed(app):
    root_id = make_user(app, "root", "admin")
    admin, h = sign_in(app, "root")
    for body in ({"role": "analyst"}, {"is_active": False}, {"role": "viewer", "is_active": False}):
        r = admin.patch(f"{USERS}/{root_id}", json=body, headers=h)
        assert r.status_code == 400 and code(r) == "VALIDATION_ERROR"
    root = get_user(app, "root")
    assert root.role == "admin" and root.is_active
    assert audit_rows(app, "ROLE_CHANGED") == []

    make_user(app, "root2", "admin")  # now there is another one
    assert admin.patch(f"{USERS}/{root_id}", json={"role": "viewer"}, headers=h).status_code == 200


def test_user_list_hides_secrets(app):
    make_user(app, "root", "admin")
    make_user(app, "alice")
    admin, _ = sign_in(app, "root")
    r = admin.get(USERS)
    assert [u["username"] for u in r.json()["users"]] == ["alice", "root"]
    for secret in ("password_hash", "argon2", "private", "public_key"):
        assert secret not in r.text


# ------------------------------------------------------------------ config
def test_config_defaults(app):
    make_user(app, "root", "admin")
    admin, _ = sign_in(app, "root")
    assert admin.get(CONFIG).json() == {
        "max_upload_mb": 25, "allowed_types": ALL_TYPES, "supported_types": ALL_TYPES,
    }


def test_lowering_the_size_limit_applies_to_the_next_upload(app):
    make_user(app, "root", "admin")
    alice, ha, case_id = analyst_with_case(app)
    admin, h = sign_in(app, "root")
    assert upload(alice, ha, case_id, "a.txt", b"a" * (1536 * 1024)).status_code == 201

    r = admin.put(CONFIG, json={"max_upload_mb": 1}, headers=h)
    assert r.status_code == 200 and r.json()["max_upload_mb"] == 1
    r = upload(alice, ha, case_id, "b.txt", b"b" * (1536 * 1024))
    assert r.status_code == 413 and code(r) == "FILE_TOO_LARGE"

    (event,) = audit_rows(app, "CONFIG_CHANGED")
    assert json.loads(event.details_json) == {"key": "max_upload_mb", "old": "25", "new": "1"}


def test_allowed_types_can_be_narrowed(app):
    make_user(app, "root", "admin")
    alice, ha, case_id = analyst_with_case(app)
    admin, h = sign_in(app, "root")

    r = admin.put(CONFIG, json={"allowed_types": [".TXT", "txt", "pdf"]}, headers=h)
    assert r.status_code == 200 and r.json()["allowed_types"] == ["pdf", "txt"]
    r = upload(alice, ha, case_id, "a.csv", b"a,b")
    assert r.status_code == 400 and code(r) == "INVALID_FILE_TYPE"
    assert upload(alice, ha, case_id, "a.txt", b"hello").status_code == 201

    (event,) = audit_rows(app, "CONFIG_CHANGED")
    details = json.loads(event.details_json)
    assert details == {"key": "allowed_types", "old": ",".join(ALL_TYPES), "new": "pdf,txt"}


@pytest.mark.parametrize(
    "body",
    [
        {}, {"max_upload_mb": 0}, {"max_upload_mb": -1}, {"max_upload_mb": 26},
        {"allowed_types": []}, {"allowed_types": ["exe"]},
        {"max_upload_mb": 5, "surprise": 1},
    ],
)
def test_config_rejects_bad_input(app, body):
    make_user(app, "root", "admin")
    admin, h = sign_in(app, "root")
    r = admin.put(CONFIG, json=body, headers=h)
    assert r.status_code == 400 and code(r) == "VALIDATION_ERROR"
    assert audit_rows(app, "CONFIG_CHANGED") == []


def test_unchanged_config_writes_no_event(app):
    make_user(app, "root", "admin")
    admin, h = sign_in(app, "root")
    r = admin.put(CONFIG, json={"max_upload_mb": 25, "allowed_types": ALL_TYPES}, headers=h)
    assert r.status_code == 200
    assert audit_rows(app, "CONFIG_CHANGED") == []