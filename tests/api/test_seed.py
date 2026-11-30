"""First-run admin seeding from SEED_ADMIN_USERNAME / SEED_ADMIN_PASSWORD."""

import pytest
from cryptography.fernet import Fernet
from fastapi.testclient import TestClient
from sqlalchemy import select

from app.config import Settings
from app.main import create_app
from app.repository.models import User

SEED_PASSWORD = "first-admin-password"


def make_settings(tmp_path, password=SEED_PASSWORD, key=None):
    return Settings(
        _env_file=None,
        CHAINTRACE_MASTER_KEY=key or Fernet.generate_key().decode(),
        DATABASE_URL=f"sqlite:///{tmp_path / 'test.db'}",
        STORAGE_DIR=str(tmp_path / "storage" / "evidence"),
        SEED_ADMIN_USERNAME="admin",
        SEED_ADMIN_PASSWORD=password,
    )


def users(app):
    with app.state.session_factory() as db:
        return [(u.username, u.role) for u in db.scalars(select(User))]


def test_creates_admin_on_first_start_and_it_can_log_in(tmp_path):
    app = create_app(make_settings(tmp_path), seed_admin=True)
    assert users(app) == [("admin", "admin")]

    r = TestClient(app).post(
        "/api/v1/auth/login", json={"username": "admin", "password": SEED_PASSWORD}
    )
    assert r.status_code == 200
    assert r.json()["user"]["role"] == "admin"


def test_restart_does_not_add_or_reset_anyone(tmp_path):
    key = Fernet.generate_key().decode()
    create_app(make_settings(tmp_path, key=key), seed_admin=True)
    app = create_app(make_settings(tmp_path, password="a-different-password", key=key), seed_admin=True)

    assert users(app) == [("admin", "admin")]
    r = TestClient(app).post(
        "/api/v1/auth/login", json={"username": "admin", "password": SEED_PASSWORD}
    )
    assert r.status_code == 200  # the original password still works


def test_empty_password_creates_nobody(tmp_path):
    app = create_app(make_settings(tmp_path, password=""), seed_admin=True)
    assert users(app) == []


def test_short_password_stops_startup(tmp_path):
    with pytest.raises(RuntimeError, match="SEED_ADMIN_PASSWORD"):
        create_app(make_settings(tmp_path, password="short"), seed_admin=True)


def test_invalid_username_stops_startup(tmp_path):
    settings = make_settings(tmp_path)
    settings.SEED_ADMIN_USERNAME = "no spaces allowed"
    with pytest.raises(RuntimeError, match="SEED_ADMIN_USERNAME"):
        create_app(settings, seed_admin=True)


def test_apps_built_with_test_settings_are_not_seeded(tmp_path):
    # Other tests pass their own Settings and expect only the users they add.
    app = create_app(make_settings(tmp_path))
    assert users(app) == []
