"""Delete the local database and stored evidence files, to start from scratch.

    python scripts/reset_db.py         # show what would be deleted
    python scripts/reset_db.py --yes   # delete it

This wipes the ledger, users, cases and audit log in the DATABASE_URL from .env,
and the evidence files (*.bin) in STORAGE_DIR. It's for development and demos
only and refuses to run when CHAINTRACE_ENV=production. Stop the server first.
"""

import argparse
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


def targets(settings) -> list[Path]:
    from sqlalchemy.engine import make_url

    url = make_url(settings.DATABASE_URL)
    if url.get_backend_name() != "sqlite" or not url.database or url.database == ":memory:":
        raise SystemExit(f"Only a SQLite file database can be reset; DATABASE_URL is {url.get_backend_name()}.")
    db = Path(url.database).resolve()
    files = [p for p in (db, *(db.with_name(db.name + s) for s in ("-wal", "-shm", "-journal"))) if p.exists()]

    storage = Path(settings.STORAGE_DIR).resolve()
    if storage.is_dir():  # only the app's own files, never anything else in the folder
        files += sorted(storage.glob("*.bin")) + sorted(storage.glob(".upload-*.tmp"))
    return files


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--yes", action="store_true", help="really delete")
    args = parser.parse_args()

    os.chdir(ROOT)
    from app.config import Settings

    settings = Settings()
    if settings.CHAINTRACE_ENV.lower() == "production":
        print("CHAINTRACE_ENV is production; refusing to delete anything.", file=sys.stderr)
        return 1

    files = targets(settings)
    if not files:
        print("Nothing to delete: no database or evidence files yet.")
        return 0
    evidence = sum(p.suffix == ".bin" for p in files)
    print(f"Database: {Path(settings.DATABASE_URL.split('///', 1)[-1]).name}  |  evidence files: {evidence}")
    if not args.yes:
        print("Nothing deleted. Rerun with --yes to delete these (users, cases, ledger, audit log, evidence).")
        return 0

    try:
        for path in files:
            path.unlink()
    except PermissionError:
        print("A file is in use. Stop the server (Ctrl+C) and try again.", file=sys.stderr)
        return 1
    print("Deleted. The next start creates a fresh database and the first admin from .env.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
