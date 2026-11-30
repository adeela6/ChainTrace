"""T-final: misuse and robustness. Bad input, wrong roles, repeated submits, and a server restart mid-workflow."""

import os
import socket
import sqlite3
import subprocess
import sys
import time
from pathlib import Path

import httpx
import pytest

from tests.conftest import build_test_env
from tests.helpers import assert_error, assert_no_leaks, assert_verification_result
from tests.seeded import API, copy_seeded_state

ROOT = Path(__file__).resolve().parents[2]
NOTES_TEXT = b"Plain text pretending to be an image.\n"


@pytest.mark.evaluation_case(
    id="T-final",
    input="Malformed JSON, 30 MB file, fake .png, .exe, wrong-role requests, repeated upload and accept",
    expected="Correct error codes with the agreed envelope, no stack traces, nothing extra appended, chain still PASS",
)
def test_t_final_bad_input_and_misuse(seeded):
    ahmed, ha = seeded.login("ahmed")
    viewer, hv = seeded.login("vera")
    admin, hadm = seeded.login("admin")
    laptop = seeded.case_id("laptop")
    upload = f"{API}/cases/{laptop}/evidence"
    start = seeded.block_count()

    # Malformed JSON and unknown fields
    r = ahmed.post(f"{API}/cases", headers={**ha, "Content-Type": "application/json"}, content=b'{"title": "x",')
    assert_error(r, "VALIDATION_ERROR")
    assert_error(ahmed.post(f"{API}/cases", headers=ha, json={"title": "x", "is_admin": True}), "VALIDATION_ERROR")

    # Oversized, disguised and disallowed files
    assert_error(ahmed.post(upload, headers=ha, files={"file": ("big.txt", b"a" * (30 * 1024 * 1024))}),
                 "FILE_TOO_LARGE")
    assert_error(ahmed.post(upload, headers=ha, files={"file": ("photo.png", NOTES_TEXT)}), "INVALID_FILE_TYPE")
    assert_error(ahmed.post(upload, headers=ha, files={"file": ("tool.exe", b"MZ\x90\x00")}), "INVALID_FILE_TYPE")

    # Wrong role, and a missing CSRF token
    assert_error(viewer.post(f"{API}/cases", headers=hv, json={"title": "Viewer case"}), "FORBIDDEN")
    assert_error(viewer.post(f"{API}/verify/chain", headers=hv), "FORBIDDEN")
    assert_error(admin.post(upload, headers=hadm, files={"file": ("a.txt", b"admin upload")}), "FORBIDDEN")
    assert_error(ahmed.get(f"{API}/admin/audit"), "FORBIDDEN")
    assert_error(ahmed.post(f"{API}/cases", json={"title": "No CSRF"}), "CSRF_FAILED")

    # Repeated submits: the same file again, and the same accept twice
    same_file = seeded.state["files"]["incident_notes.txt"]
    assert_error(ahmed.post(upload, headers=ha, files={"file": ("again.txt", same_file)}), "DUPLICATE_EVIDENCE")
    pending = seeded.state["transfers"]["log_to_sara_pending"]
    assert seeded.accept("sara", pending).status_code == 201
    assert_error(seeded.accept("sara", pending), "TRANSFER_NOT_PENDING")

    # Not found, for a made-up ID and a non-UUID
    assert_error(ahmed.get(f"{API}/cases/00000000-0000-4000-8000-000000000000"), "NOT_FOUND")
    assert_error(ahmed.get(f"{API}/evidence/not-a-uuid"), "NOT_FOUND")

    assert seeded.block_count() == start + 1  # only the one real ACCEPT
    assert_verification_result(seeded.verify(), "PASS")


# --- restart mid-workflow (real server process) ----------------------------------


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Server:
    """uvicorn in a separate process on a copy of the seeded state."""

    def __init__(self, base: Path):
        self.base = base
        self.port = free_port()
        self.url = f"http://127.0.0.1:{self.port}"
        env = {**os.environ, **build_test_env(base)}
        env["DATABASE_URL"] = f"sqlite:///{(base / 'chaintrace.db').as_posix()}"
        self.env = env
        self.process = None
        self.log = base / "server.log"

    def start(self):
        log = open(self.log, "ab")  # noqa: SIM115 - closed in stop()
        self._log_handle = log
        self.process = subprocess.Popen(
            [sys.executable, "-m", "uvicorn", "app.main:create_app", "--factory",
             "--host", "127.0.0.1", "--port", str(self.port), "--log-level", "warning"],
            cwd=ROOT, env=self.env, stdout=log, stderr=subprocess.STDOUT,
        )
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            if self.process.poll() is not None:
                raise AssertionError(f"server exited early:\n{self.log.read_text(errors='replace')}")
            try:
                if httpx.get(f"{self.url}{API}/auth/me", timeout=1).status_code == 401:
                    return
            except httpx.TransportError:
                time.sleep(0.2)
        raise AssertionError("server did not start within 30 s")

    def kill(self):
        """Hard stop, like a crash or a pulled plug (no graceful shutdown)."""
        if self.process and self.process.poll() is None:
            self.process.kill()
            self.process.wait(timeout=10)
        self._log_handle.close()


def login(server: Server, username: str, password: str) -> tuple[httpx.Client, dict]:
    client = httpx.Client(base_url=server.url, timeout=10)
    r = client.post(f"{API}/auth/login", json={"username": username, "password": password})
    assert r.status_code == 200, r.text
    return client, {"X-CSRF-Token": r.json()["csrf_token"]}


@pytest.mark.slow
@pytest.mark.evaluation_case(
    id="T-final",
    input="Real uvicorn process: transfer created, server killed, restarted, transfer accepted, chain verified",
    expected="Pending transfer and session survive the restart; accept works; chain still PASS; no stack traces",
)
def test_t_final_restart_mid_workflow(seeded_template, tmp_path):
    template_base, state = seeded_template
    copy_seeded_state(template_base, tmp_path)
    password = state["user_password"]
    chat_id = state["evidence"]["chat_export.json"]

    server = Server(tmp_path)
    server.start()
    try:
        ahmed, ha = login(server, "ahmed", password)
        r = ahmed.post(f"{API}/evidence/{chat_id}/transfers", headers=ha,
                       json={"to_user_id": state["users"]["sara"], "reason": "Before restart", "password": password})
        assert r.status_code == 201, r.text
        transfer_id = r.json()["transfer"]["id"]
    finally:
        server.kill()

    server.start()
    try:
        # The old session is stored in the database, so it still works after the restart.
        ahmed.close()
        ahmed = httpx.Client(base_url=server.url, timeout=10, cookies=dict(ahmed.cookies))
        assert ahmed.get(f"{API}/auth/me").status_code == 200

        sara, hs = login(server, "sara", password)
        r = sara.post(f"{API}/transfers/{transfer_id}/accept", headers=hs, json={"password": password})
        assert r.status_code == 201, r.text

        r = ahmed.post(f"{API}/verify/chain", headers=ha)
        assert r.status_code == 200, r.text
        result = r.json()
        assert_verification_result(result, "PASS")
        assert result["head_index"] == state["head_index"] + 2  # TRANSFER + ACCEPT
        for client in (ahmed, sara):
            client.close()
    finally:
        server.kill()

    with sqlite3.connect(tmp_path / "chaintrace.db") as connection:
        (custodian,) = connection.execute(
            "SELECT current_custodian_id FROM evidence WHERE id = ?", (chat_id,)
        ).fetchone()
    assert custodian == state["users"]["sara"]
    assert_no_leaks(server.log.read_text(errors="replace"))  # no tracebacks in the server output
