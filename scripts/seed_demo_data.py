"""Build the known-good demo state: users, 2 cases, 4 evidence files, a few transfers.

Everything goes through the real API (in-process), so every block is signed,
every action is audited and every rule is checked exactly as in the running app.
All data is synthetic (the safe sample files from fixtures/engine_fixtures.py).

Usage (from the repo root, venv active, .env filled in):
    python scripts/seed_demo_data.py                      # seed the database in .env
    python scripts/seed_demo_data.py --password other-pw  # pick the demo users' password

It refuses to run on a database that already has cases or evidence; run
`python scripts/reset_db.py --yes` first to start over.

The resulting chain (the evaluation tests rely on this layout):
    0 GENESIS
    1 REGISTER incident_notes.txt  (case 1)    2 REGISTER server_access.log (case 1)
    3 REGISTER chat_export.json    (case 2)    4 REGISTER cctv_frame.png    (case 2)
    5 TRANSFER notes ahmed -> sara              6 ACCEPT by sara
    7 TRANSFER notes sara -> bilal              8 ACCEPT by bilal
    9 TRANSFER log ahmed -> sara  (left PENDING, so the demo can accept it)
"""

import argparse
import os
import sys
import tempfile
import warnings
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:  # allow `python scripts/seed_demo_data.py`
    sys.path.insert(0, str(ROOT))
# A library notice from starlette's TestClient, not a ChainTrace problem.
warnings.filterwarnings("ignore", message=r"Using `httpx` with `starlette\.testclient`")

from fastapi.testclient import TestClient
from sqlalchemy import func, select

from app.repository.models import Block, Case, CaseMember

API = "/api/v1"
DEMO_PASSWORD = "demo-password-1"

ANALYSTS = ("ahmed", "sara", "bilal")
VIEWER = "vera"

CASES = {
    "laptop": {
        "title": "Laptop seizure - Incident 042",
        "description": "Synthetic demo case: a laptop seized during a workplace incident.",
        "members": ("sara", "bilal", VIEWER),
        "files": ("incident_notes.txt", "server_access.log"),
    },
    "server": {
        "title": "Server intrusion review",
        "description": "Synthetic demo case: unusual admin-page requests on a web server.",
        "members": ("sara",),
        "files": ("chat_export.json", "cctv_frame.png"),
    },
}


class SeedError(RuntimeError):
    pass


def _check(response, status: int, what: str) -> dict:
    if response.status_code != status:
        try:
            detail = response.json()["error"]["code"]
        except Exception:  # noqa: BLE001 - only used to build the message
            detail = response.text[:200]
        raise SeedError(f"{what} failed: HTTP {response.status_code} {detail}")
    return response.json()


def _login(app, username: str, password: str) -> tuple[TestClient, dict]:
    client = TestClient(app)
    body = _check(
        client.post(f"{API}/auth/login", json={"username": username, "password": password}),
        200, f"login as {username}",
    )
    return client, {"X-CSRF-Token": body["csrf_token"]}


def _sample_files() -> dict[str, bytes]:
    from fixtures.engine_fixtures import write_sample_files

    with tempfile.TemporaryDirectory() as folder:
        return {name: path.read_bytes() for name, path in write_sample_files(folder).items()}


def seed_demo(app, admin_username: str, admin_password: str, user_password: str = DEMO_PASSWORD) -> dict:
    """Seed `app` (made by create_app) and return the ids the tests and demo need.

    The admin must already exist (create_app seeds it from SEED_ADMIN_*).
    """
    admin, admin_headers = _login(app, admin_username, admin_password)

    users = {}
    for name in (*ANALYSTS, VIEWER):
        role = "viewer" if name == VIEWER else "analyst"
        body = _check(
            admin.post(f"{API}/admin/users", headers=admin_headers,
                       json={"username": name, "password": user_password, "role": role}),
            201, f"create user {name}",
        )
        users[name] = body["user"]["id"]

    clients = {name: _login(app, name, user_password) for name in ANALYSTS}
    ahmed, ha = clients["ahmed"]
    files = _sample_files()

    cases, evidence = {}, {}
    for key, spec in CASES.items():
        case = _check(
            ahmed.post(f"{API}/cases", headers=ha,
                       json={"title": spec["title"], "description": spec["description"]}),
            201, f"create case {key}",
        )["case"]
        cases[key] = {"id": case["id"], "case_number": case["case_number"]}

        # There is no API route for case membership yet, so members are added directly.
        with app.state.session_factory() as db:
            for member in spec["members"]:
                db.add(CaseMember(case_id=case["id"], user_id=users[member]))
            db.commit()

        for name in spec["files"]:
            item = _check(
                ahmed.post(f"{API}/cases/{case['id']}/evidence", headers=ha,
                           files={"file": (name, files[name])}),
                201, f"upload {name}",
            )["evidence"]
            evidence[name] = item["id"]

    def transfer(sender, receiver, file_name, reason):
        client, headers = clients[sender]
        return _check(
            client.post(f"{API}/evidence/{evidence[file_name]}/transfers", headers=headers,
                        json={"to_user_id": users[receiver], "reason": reason, "password": user_password}),
            201, f"transfer {file_name} {sender}->{receiver}",
        )["transfer"]["id"]

    def accept(receiver, transfer_id):
        client, headers = clients[receiver]
        _check(
            client.post(f"{API}/transfers/{transfer_id}/accept", headers=headers,
                        json={"password": user_password}),
            201, f"accept by {receiver}",
        )

    transfers = {}
    transfers["notes_to_sara"] = transfer("ahmed", "sara", "incident_notes.txt", "Sent to lab for analysis")
    accept("sara", transfers["notes_to_sara"])
    transfers["notes_to_bilal"] = transfer("sara", "bilal", "incident_notes.txt", "Second review by senior examiner")
    accept("bilal", transfers["notes_to_bilal"])
    transfers["log_to_sara_pending"] = transfer("ahmed", "sara", "server_access.log", "Log review")

    with app.state.session_factory() as db:
        head_index = db.scalar(select(func.max(Block.index)))

    return {
        "users": users,
        "admin_username": admin_username,
        "admin_password": admin_password,
        "user_password": user_password,
        "cases": cases,
        "evidence": evidence,
        "transfers": transfers,
        "files": files,
        "head_index": head_index,
    }


def _already_seeded(app) -> bool:
    with app.state.session_factory() as db:
        has_cases = db.scalar(select(func.count()).select_from(Case)) > 0
        has_blocks = db.scalar(select(func.count()).select_from(Block)) > 1  # more than genesis
    return has_cases or has_blocks


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--password", default=DEMO_PASSWORD,
                        help=f"password for the demo users (default: {DEMO_PASSWORD})")
    args = parser.parse_args()
    if len(args.password) < 10:
        parser.error("--password must be at least 10 characters")

    os.chdir(ROOT)  # always use the repo's .env and relative paths
    from app.config import Settings
    from app.main import create_app

    settings = Settings()
    if not settings.SEED_ADMIN_PASSWORD:
        print("SEED_ADMIN_PASSWORD is empty in .env. Run `python scripts/setup.py` or fill it in.", file=sys.stderr)
        return 1

    app = create_app(settings, seed_admin=True)
    try:
        if _already_seeded(app):
            print("The database already has cases or evidence. To start over, run:\n"
                  "    python scripts/reset_db.py --yes", file=sys.stderr)
            return 1
        try:
            state = seed_demo(app, settings.SEED_ADMIN_USERNAME, settings.SEED_ADMIN_PASSWORD, args.password)
        except SeedError as exc:
            print(f"Seeding stopped: {exc}", file=sys.stderr)
            if "login as" in str(exc) and settings.SEED_ADMIN_USERNAME in str(exc):
                print("The admin password in .env doesn't match the existing admin account. "
                      "Reset the database or fix SEED_ADMIN_PASSWORD.", file=sys.stderr)
            return 1
    finally:
        app.state.engine.dispose()

    print("Demo data created.\n")
    print(f"  {'Username':<10} {'Role':<8} Password")
    print(f"  {settings.SEED_ADMIN_USERNAME:<10} {'admin':<8} (SEED_ADMIN_PASSWORD from .env)")
    for name in ANALYSTS:
        print(f"  {name:<10} {'analyst':<8} {args.password}")
    print(f"  {VIEWER:<10} {'viewer':<8} {args.password}")
    print()
    for key, case in state["cases"].items():
        print(f"  {case['case_number']}  {CASES[key]['title']}")
    print(f"\n  Chain head: block {state['head_index']}. "
          "sara has one pending transfer (server_access.log) to accept.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
