"""Seeded-state fixtures, shared by the evaluation tests and some API tests.

The demo state from scripts/seed_demo_data.py is built ONCE per test session.
Each test then gets its own copy of that database file and storage folder, and
breaks exactly one thing in its copy (test plan section 8).

Use in a test module or conftest with:
    from tests.seeded import seeded, seeded_template, seeded_with  # noqa: F401
"""

import shutil
import sqlite3
from dataclasses import dataclass, field
from pathlib import Path

import pytest
from cryptography.fernet import Fernet
from fastapi.testclient import TestClient
from sqlalchemy import select

from app.config import Settings
from app.engine.keys import decrypt_private_key
from app.main import create_app
from app.repository.models import Block, User
from scripts.seed_demo_data import seed_demo
from tests.conftest import TEST_ADMIN_PASSWORD, TEST_MASTER_KEY

API = "/api/v1"


def make_settings(base: Path, **overrides) -> Settings:
    values = {
        "CHAINTRACE_ENV": "test",
        "DATABASE_URL": f"sqlite:///{(base / 'chaintrace.db').as_posix()}",
        "STORAGE_DIR": str(base / "storage" / "evidence"),
        "CHAINTRACE_MASTER_KEY": TEST_MASTER_KEY,
        "SEED_ADMIN_USERNAME": "admin",
        "SEED_ADMIN_PASSWORD": TEST_ADMIN_PASSWORD,
        "LOG_LEVEL": "WARNING",
    }
    values.update(overrides)
    return Settings(_env_file=None, **values)


@pytest.fixture(scope="session")
def seeded_template(tmp_path_factory):
    """The seeded demo state on disk, built once. Never modified by tests."""
    base = tmp_path_factory.mktemp("seeded-template")
    Fernet(TEST_MASTER_KEY.encode())  # sanity: the shared test key is valid
    app = create_app(make_settings(base), seed_admin=True)
    try:
        state = seed_demo(app, "admin", TEST_ADMIN_PASSWORD)
    finally:
        app.state.engine.dispose()  # release the file so it can be copied (Windows)
    return base, state


@dataclass
class Seeded:
    """One test's private copy of the seeded state."""

    app: object
    base: Path
    state: dict
    _clients: dict = field(default_factory=dict)

    # --- paths -----------------------------------------------------------------

    @property
    def db_path(self) -> Path:
        return self.base / "chaintrace.db"

    @property
    def storage_dir(self) -> Path:
        return self.base / "storage" / "evidence"

    def evidence_path(self, file_name: str) -> Path:
        return self.storage_dir / f"{self.state['evidence'][file_name]}.bin"

    # --- ids -------------------------------------------------------------------

    def user_id(self, name: str) -> str:
        return self.state["users"][name]

    def evidence_id(self, file_name: str) -> str:
        return self.state["evidence"][file_name]

    def case_id(self, key: str) -> str:
        return self.state["cases"][key]["id"]

    # --- clients ---------------------------------------------------------------

    def login(self, name: str) -> tuple[TestClient, dict]:
        """A logged-in client for this user (cached, so each user logs in once)."""
        if name not in self._clients:
            password = self.state["admin_password"] if name == "admin" else self.state["user_password"]
            client = TestClient(self.app)
            r = client.post(f"{API}/auth/login", json={"username": name, "password": password})
            assert r.status_code == 200, r.text
            self._clients[name] = (client, {"X-CSRF-Token": r.json()["csrf_token"]})
        return self._clients[name]

    def password(self, name: str) -> str:
        return self.state["admin_password"] if name == "admin" else self.state["user_password"]

    def transfer(self, sender: str, file_name: str, receiver: str, reason: str = "Evaluation handover"):
        client, headers = self.login(sender)
        return client.post(
            f"{API}/evidence/{self.evidence_id(file_name)}/transfers", headers=headers,
            json={"to_user_id": self.user_id(receiver), "reason": reason, "password": self.password(sender)},
        )

    def accept(self, receiver: str, transfer_id: str):
        client, headers = self.login(receiver)
        return client.post(
            f"{API}/transfers/{transfer_id}/accept", headers=headers, json={"password": self.password(receiver)},
        )

    def verify(self, scope: str = "chain", target_id: str | None = None, as_user: str = "ahmed") -> dict:
        client, headers = self.login(as_user)
        path = f"{API}/verify/chain" if scope == "chain" else f"{API}/verify/{scope}/{target_id}"
        r = client.post(path, headers=headers)
        assert r.status_code == 200, r.text
        return r.json()

    # --- database --------------------------------------------------------------

    def block_count(self) -> int:
        with self.app.state.session_factory() as db:
            return len(db.scalars(select(Block.index)).all())

    def private_key(self, name: str):
        with self.app.state.session_factory() as db:
            user = db.scalar(select(User).where(User.username == name))
            return decrypt_private_key(user.encrypted_private_key, TEST_MASTER_KEY)

    def raw_sql(self, *statements, params=()):
        """Plain sqlite3 on this test's database copy, outside the app (like an attacker with file access)."""
        connection = sqlite3.connect(self.db_path)
        try:
            for sql in statements:
                connection.execute(sql, params)
            connection.commit()
        finally:
            connection.close()


def copy_seeded_state(template_base: Path, target: Path) -> None:
    shutil.copy2(template_base / "chaintrace.db", target / "chaintrace.db")
    shutil.copytree(template_base / "storage", target / "storage")


@pytest.fixture
def seeded(seeded_template, tmp_path):
    """A fresh copy of the seeded state with its own app."""
    template_base, state = seeded_template
    copy_seeded_state(template_base, tmp_path)
    app = create_app(make_settings(tmp_path))
    yield Seeded(app=app, base=tmp_path, state=state)
    app.state.engine.dispose()


@pytest.fixture
def seeded_with(seeded_template, tmp_path):
    """Like `seeded`, but takes settings overrides: seeded_with(RATE_LIMIT_TRANSFER="1000/minute")."""
    apps = []

    def build(**overrides) -> Seeded:
        template_base, state = seeded_template
        copy_seeded_state(template_base, tmp_path)
        app = create_app(make_settings(tmp_path, **overrides))
        apps.append(app)
        return Seeded(app=app, base=tmp_path, state=state)

    yield build
    for app in apps:
        app.state.engine.dispose()
