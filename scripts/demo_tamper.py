"""Play the attacker with file access, for the live demo. Then show that verification catches it.

    python scripts/demo_tamper.py file server_access.log   # T2: flip one byte of a stored file
    python scripts/demo_tamper.py block 5                  # T1: edit block 5 directly in the database
    python scripts/demo_tamper.py truncate 2               # T5b: delete the newest 2 blocks

`file` can be undone by running the same command again (it flips the same bit back).
`block` and `truncate` damage the ledger for good: afterwards run
    python scripts/reset_db.py --yes && python scripts/seed_demo_data.py

This works on the DATABASE_URL / STORAGE_DIR in .env, outside the app, the same way
an attacker with access to the server's disk would. It drops the append-only
triggers to do it. It is not part of the app, and it refuses to run when
CHAINTRACE_ENV=production.
"""

import argparse
import json
import os
import sqlite3
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


def db_path(settings) -> Path:
    from sqlalchemy.engine import make_url

    url = make_url(settings.DATABASE_URL)
    if url.get_backend_name() != "sqlite" or not url.database:
        raise SystemExit("Only works on a SQLite file database.")
    path = Path(url.database).resolve()
    if not path.exists():
        raise SystemExit(f"No database at {path.name} yet. Start the app or seed the demo data first.")
    return path


def find_evidence(connection, ref: str) -> tuple[str, str]:
    rows = connection.execute(
        "SELECT id, original_filename FROM evidence WHERE id = ? OR original_filename = ?", (ref, ref)
    ).fetchall()
    if not rows:
        raise SystemExit(f"No evidence with ID or file name {ref!r}.")
    if len(rows) > 1:
        raise SystemExit(f"{ref!r} matches {len(rows)} evidence items; use the evidence ID instead.")
    return rows[0]


def drop_trigger(connection, name: str) -> None:
    connection.execute(f"DROP TRIGGER IF EXISTS {name}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="action", required=True)
    sub.add_parser("file", help="flip one byte of a stored evidence file").add_argument("evidence")
    sub.add_parser("block", help="edit one block's payload").add_argument("index", type=int)
    sub.add_parser("truncate", help="delete the newest N blocks").add_argument("count", type=int)
    args = parser.parse_args()

    os.chdir(ROOT)
    from app.config import Settings
    from app.repository.triggers import BLOCKS_NO_DELETE, BLOCKS_NO_UPDATE

    settings = Settings()
    if settings.CHAINTRACE_ENV.lower() == "production":
        print("CHAINTRACE_ENV is production; refusing.", file=sys.stderr)
        return 1

    connection = sqlite3.connect(db_path(settings))
    try:
        if args.action == "file":
            evidence_id, name = find_evidence(connection, args.evidence)
            path = Path(settings.STORAGE_DIR) / f"{evidence_id}.bin"
            data = bytearray(path.read_bytes())
            data[0] ^= 0x01
            path.write_bytes(bytes(data))
            print(f"Flipped one bit in {name} ({evidence_id}). Run the same command again to undo it.")
            print("Now verify that evidence (or the whole chain): expect FILE_HASH_MATCH.")

        elif args.action == "block":
            row = connection.execute('SELECT event_type, payload_json FROM blocks WHERE "index" = ?',
                                     (args.index,)).fetchone()
            if row is None:
                raise SystemExit(f"There is no block {args.index}.")
            payload = json.loads(row[1])
            field = "reason" if "reason" in payload else "note" if "note" in payload else "edited"
            payload[field] = "Edited directly in the database"
            drop_trigger(connection, BLOCKS_NO_UPDATE)
            connection.execute('UPDATE blocks SET payload_json = ? WHERE "index" = ?',
                               (json.dumps(payload, sort_keys=True, separators=(",", ":")), args.index))
            connection.commit()
            print(f"Edited the {field!r} of block {args.index} ({row[0]}).")
            print(f"Now verify the chain: expect BLOCK_HASH_VALID at block {args.index}.")

        elif args.action == "truncate":
            (last,) = connection.execute('SELECT MAX("index") FROM blocks').fetchone()
            if args.count < 1 or last is None or args.count > last:
                raise SystemExit(f"Can delete between 1 and {last or 0} blocks.")
            drop_trigger(connection, BLOCKS_NO_DELETE)
            connection.execute('DELETE FROM blocks WHERE "index" > ?', (last - args.count,))
            connection.commit()
            print(f"Deleted blocks {last - args.count + 1}-{last}. The rest of the chain is still perfectly linked.")
            print("Now verify the chain: expect CHAIN_HEAD_CONSISTENT, IF a verification ran before this.")
    finally:
        connection.close()

    if args.action != "file":
        print("Undo: python scripts/reset_db.py --yes, then python scripts/seed_demo_data.py")
    return 0


if __name__ == "__main__":
    sys.exit(main())
