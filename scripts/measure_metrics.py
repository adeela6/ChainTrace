"""Measure the metrics from test-plan section 10 and save them for docs/test-results.md.

    python scripts/measure_metrics.py           # full run (several minutes)
    python scripts/measure_metrics.py --quick   # smaller run for a quick check
    python scripts/make_test_results.py         # then rebuild the results doc; it includes these

Everything runs on throwaway databases in a temp folder with a throwaway master
key, through the real app (in-process). Your .env, chaintrace.db and storage/
are never touched.

Metrics:
  False positives   verify N freshly seeded clean chains; any FAIL is a false positive (target 0)
  False negatives   verify each tampered case (T1, T2, T3b, T5, T5b); any PASS is a false negative (target 0)
  Verification time median of 5 runs of POST /verify/chain at 100, 1,000 and 10,000 blocks
  API latency       median and 95th percentile of 30 calls each for register, transfer and verify
                    (rate limits are lifted for this measurement only; transfer includes the password re-check)
"""

import argparse
import base64
import json
import logging
import math
import shutil
import sqlite3
import statistics
import subprocess
import sys
import tempfile
import time
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
import warnings

warnings.filterwarnings("ignore", message=r"Using `httpx` with `starlette\.testclient`")

from cryptography.fernet import Fernet
from fastapi.testclient import TestClient
from sqlalchemy import select

from app.config import Settings
from app.engine.blocks import ACCEPT, TRANSFER, build_block, compute_block_hash
from app.engine.keys import decrypt_private_key
from app.main import create_app
from app.repository import ledger
from app.repository.models import Evidence, User, new_id
from app.repository.triggers import BLOCKS_NO_DELETE, BLOCKS_NO_UPDATE
from scripts.seed_demo_data import seed_demo

API = "/api/v1"
METRICS_PATH = ROOT / "build" / "metrics.json"
MASTER_KEY = Fernet.generate_key().decode()
ADMIN_PASSWORD = "metrics-admin-password"
FAST_LIMITS = {"RATE_LIMIT_UPLOAD": "100000/minute", "RATE_LIMIT_TRANSFER": "100000/minute"}


# --- environments ------------------------------------------------------------------


def make_app(base: Path, **overrides):
    values = {
        "CHAINTRACE_ENV": "test",
        "DATABASE_URL": f"sqlite:///{(base / 'chaintrace.db').as_posix()}",
        "STORAGE_DIR": str(base / "storage" / "evidence"),
        "CHAINTRACE_MASTER_KEY": MASTER_KEY,
        "SEED_ADMIN_USERNAME": "admin",
        "SEED_ADMIN_PASSWORD": ADMIN_PASSWORD,
        "LOG_LEVEL": "WARNING",
        **overrides,
    }
    return create_app(Settings(_env_file=None, **values), seed_admin=True)


def seed_into(base: Path) -> dict:
    base.mkdir(parents=True, exist_ok=True)
    app = make_app(base)
    try:
        return seed_demo(app, "admin", ADMIN_PASSWORD)
    finally:
        app.state.engine.dispose()


def copy_state(source: Path, target: Path) -> None:
    target.mkdir(parents=True)
    shutil.copy2(source / "chaintrace.db", target / "chaintrace.db")
    shutil.copytree(source / "storage", target / "storage")


def login(app, username: str, password: str):
    client = TestClient(app)
    r = client.post(f"{API}/auth/login", json={"username": username, "password": password})
    r.raise_for_status()
    return client, {"X-CSRF-Token": r.json()["csrf_token"]}


def verify_chain(app, state) -> dict:
    client, headers = login(app, "ahmed", state["user_password"])
    r = client.post(f"{API}/verify/chain", headers=headers)
    r.raise_for_status()
    return r.json()


def raw_sql(base: Path, *statements, params=()):
    connection = sqlite3.connect(base / "chaintrace.db")
    try:
        for sql in statements:
            connection.execute(sql, params)
        connection.commit()
    finally:
        connection.close()


# --- false positives / negatives ---------------------------------------------------


def false_positives(work: Path, runs: int) -> dict:
    failures = 0
    for number in range(runs):
        base = work / f"clean-{number}"
        state = seed_into(base)
        app = make_app(base)
        try:
            if verify_chain(app, state)["status"] != "PASS":
                failures += 1
        finally:
            app.state.engine.dispose()
        print(f"  clean chain {number + 1}/{runs}", end="\r")
    print()
    return {"runs": runs, "false_positives": failures}


def _tamper_t1(base, state, app):
    connection = sqlite3.connect(base / "chaintrace.db")
    try:
        connection.execute(f"DROP TRIGGER {BLOCKS_NO_UPDATE}")
        connection.execute('UPDATE blocks SET payload_json = ? WHERE "index" = 5', ('{"tampered":true}',))
        connection.commit()
    finally:
        connection.close()


def _tamper_t2(base, state, app):
    path = base / "storage" / "evidence" / f"{state['evidence']['server_access.log']}.bin"
    data = bytearray(path.read_bytes())
    data[0] ^= 0x01
    path.write_bytes(bytes(data))


def _tamper_t3b(base, state, app):
    connection = sqlite3.connect(base / "chaintrace.db")
    connection.row_factory = sqlite3.Row
    try:
        row = connection.execute('SELECT * FROM blocks WHERE "index" = 6').fetchone()
        block = dict(row)
        block["payload"] = json.loads(block.pop("payload_json"))
        raw = bytearray(base64.b64decode(block["signature"]))
        raw[0] ^= 0x01
        block["signature"] = base64.b64encode(bytes(raw)).decode()
        block["block_hash"] = compute_block_hash(block)
        connection.execute(f"DROP TRIGGER {BLOCKS_NO_UPDATE}")
        connection.execute('UPDATE blocks SET signature = ?, block_hash = ? WHERE "index" = 6',
                           (block["signature"], block["block_hash"]))
        connection.commit()
    finally:
        connection.close()


def _tamper_t5(base, state, app):
    raw_sql(base, f"DROP TRIGGER {BLOCKS_NO_DELETE}", 'DELETE FROM blocks WHERE "index" = 5')


def _tamper_t5b(base, state, app):
    verify_chain(app, state)  # records the head
    raw_sql(base, f"DROP TRIGGER {BLOCKS_NO_DELETE}", 'DELETE FROM blocks WHERE "index" > 6')


TAMPERED_CASES = {
    "T1 edited block 5": _tamper_t1,
    "T2 altered file": _tamper_t2,
    "T3b flipped signature byte": _tamper_t3b,
    "T5 deleted middle block": _tamper_t5,
    "T5b deleted newest blocks": _tamper_t5b,
}


def false_negatives(work: Path, template: Path, state: dict) -> dict:
    cases = []
    for name, tamper in TAMPERED_CASES.items():
        base = work / f"tampered-{len(cases)}"
        copy_state(template, base)
        app = make_app(base)
        try:
            tamper(base, state, app)
            result = verify_chain(app, state)
            cases.append({"case": name, "status": result["status"], "first_failure": result["first_failure"]})
        finally:
            app.state.engine.dispose()
    return {"cases": cases, "false_negatives": sum(c["status"] == "PASS" for c in cases)}


# --- verification time -------------------------------------------------------------


def grow_chain(app, state, n_blocks: int) -> None:
    """Append signed TRANSFER/ACCEPT pairs for chat_export.json directly through the ledger
    (the same checks as the API, without the per-request password hashing), up to n_blocks."""
    with app.state.session_factory() as db:
        users = {u.username: u for u in db.scalars(select(User))}
        keys = {name: decrypt_private_key(users[name].encrypted_private_key, MASTER_KEY) for name in ("ahmed", "sara")}
        item = db.get(Evidence, state["evidence"]["chat_export.json"])
        holder, other = "ahmed", "sara"
        last = ledger.get_last_block(db)
        while last["index"] + 1 < n_blocks:
            transfer_id = new_id()
            for event_type, signer, payload in (
                (TRANSFER, holder, {"transfer_id": transfer_id, "from_user_id": users[holder].id,
                                    "to_user_id": users[other].id, "evidence_sha256": item.sha256,
                                    "reason": "Benchmark handover"}),
                (ACCEPT, other, {"transfer_id": transfer_id, "evidence_sha256": item.sha256}),
            ):
                block = build_block(last, event_type=event_type, case_id=item.case_id, evidence_id=item.id,
                                    actor_id=users[signer].id, payload=payload, private_key=keys[signer])
                ledger.append_block(db, block, signer_public_key_b64=users[signer].public_key)
                last = block
            holder, other = other, holder
            if last["index"] % 500 < 2:
                db.commit()
        item.current_custodian_id = users[holder].id
        db.commit()


def verification_time(work: Path, template: Path, state: dict, sizes, runs: int = 5) -> list[dict]:
    rows = []
    for size in sizes:
        base = work / f"chain-{size}"
        copy_state(template, base)
        app = make_app(base)
        try:
            grow_chain(app, state, size)
            client, headers = login(app, "ahmed", state["user_password"])
            timings, result = [], None
            for _ in range(runs):
                start = time.perf_counter()
                r = client.post(f"{API}/verify/chain", headers=headers)
                timings.append((time.perf_counter() - start) * 1000)
                r.raise_for_status()
                result = r.json()
            rows.append({
                "blocks": result["blocks_checked"],
                "median_ms": round(statistics.median(timings), 1),
                "per_block_ms": round(statistics.median(timings) / result["blocks_checked"], 3),
                "status": result["status"],
                "runs": runs,
            })
            print(f"  {result['blocks_checked']} blocks: {rows[-1]['median_ms']} ms")
        finally:
            app.state.engine.dispose()
    return rows


# --- API latency -------------------------------------------------------------------


def percentile(values, pct: float) -> float:
    ordered = sorted(values)
    return ordered[max(0, math.ceil(pct / 100 * len(ordered)) - 1)]


def api_latency(work: Path, template: Path, state: dict, calls: int) -> list[dict]:
    base = work / "latency"
    copy_state(template, base)
    app = make_app(base, **FAST_LIMITS)
    password = state["user_password"]
    try:
        ahmed, ha = login(app, "ahmed", password)
        sara, hs = login(app, "sara", password)
        clients = {"ahmed": (ahmed, ha), "sara": (sara, hs)}
        timings = {"register": [], "transfer": [], "verify": []}
        laptop = state["cases"]["laptop"]["id"]
        chat = state["evidence"]["chat_export.json"]
        ids = state["users"]

        for number in range(calls):
            content = f"Benchmark note {number}: synthetic content only.\n".encode()
            start = time.perf_counter()
            r = ahmed.post(f"{API}/cases/{laptop}/evidence", headers=ha, files={"file": (f"n{number}.txt", content)})
            timings["register"].append((time.perf_counter() - start) * 1000)
            assert r.status_code == 201, r.text

        holder, other = "ahmed", "sara"
        for _ in range(calls):
            client, headers = clients[holder]
            start = time.perf_counter()
            r = client.post(f"{API}/evidence/{chat}/transfers", headers=headers,
                            json={"to_user_id": ids[other], "reason": "Latency test", "password": password})
            timings["transfer"].append((time.perf_counter() - start) * 1000)
            assert r.status_code == 201, r.text
            receiver, receiver_headers = clients[other]
            accepted = receiver.post(f"{API}/transfers/{r.json()['transfer']['id']}/accept",
                                     headers=receiver_headers, json={"password": password})
            assert accepted.status_code == 201, accepted.text
            holder, other = other, holder

        for _ in range(calls):
            start = time.perf_counter()
            r = ahmed.post(f"{API}/verify/chain", headers=ha)
            timings["verify"].append((time.perf_counter() - start) * 1000)
            assert r.status_code == 200 and r.json()["status"] == "PASS", r.text
        blocks = r.json()["blocks_checked"]
    finally:
        app.state.engine.dispose()

    return [
        {"action": action, "calls": len(values), "median_ms": round(statistics.median(values), 1),
         "p95_ms": round(percentile(values, 95), 1),
         **({"chain_blocks": blocks} if action == "verify" else {})}
        for action, values in timings.items()
    ]


# --- output ------------------------------------------------------------------------


def git_commit() -> str:
    try:
        return subprocess.check_output(["git", "rev-parse", "--short", "HEAD"], cwd=ROOT, text=True).strip()
    except (OSError, subprocess.CalledProcessError):
        return "unknown"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--quick", action="store_true", help="5 clean chains, sizes 100 and 1,000, 10 calls each")
    args = parser.parse_args()
    logging.getLogger("chaintrace").setLevel(logging.ERROR)  # hide "created the first admin" per temp DB

    clean_runs = 5 if args.quick else 20
    sizes = (100, 1_000) if args.quick else (100, 1_000, 10_000)
    calls = 10 if args.quick else 30

    with tempfile.TemporaryDirectory(prefix="chaintrace-metrics-") as folder:
        work = Path(folder)
        print("Seeding the template state...")
        template = work / "template"
        state = seed_into(template)

        print(f"False positives: verifying {clean_runs} freshly seeded clean chains...")
        fp = false_positives(work, clean_runs)
        print("False negatives: verifying each tampered case...")
        fn = false_negatives(work, template, state)
        print(f"Verification time at {', '.join(f'{s:,}' for s in sizes)} blocks...")
        vt = verification_time(work, template, state, sizes)
        print(f"API latency over {calls} calls each...")
        latency = api_latency(work, template, state, calls)

    metrics = {
        "generated_at": datetime.now(UTC).strftime("%Y-%m-%d %H:%M UTC"),
        "commit": git_commit(),
        "quick": args.quick,
        "false_positives": fp,
        "false_negatives": fn,
        "verification_time": vt,
        "api_latency": latency,
    }
    METRICS_PATH.parent.mkdir(parents=True, exist_ok=True)
    METRICS_PATH.write_text(json.dumps(metrics, indent=2), encoding="utf-8")

    print()
    print(f"False positives: {fp['false_positives']} of {fp['runs']} clean chains (target 0)")
    print(f"False negatives: {fn['false_negatives']} of {len(fn['cases'])} tampered cases (target 0)")
    for case in fn["cases"]:
        print(f"  {case['case']:<30} {case['status']}  {case['first_failure']}")
    for row in latency:
        print(f"  {row['action']:<9} median {row['median_ms']} ms, p95 {row['p95_ms']} ms")
    print(f"\nSaved {METRICS_PATH.relative_to(ROOT)}. Run `python scripts/make_test_results.py` to add it to the doc.")
    ok = fp["false_positives"] == 0 and fn["false_negatives"] == 0
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
