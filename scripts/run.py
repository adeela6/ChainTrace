"""Start ChainTrace (API + frontend) on http://127.0.0.1:8000.

    python scripts/run.py                # auto-reload on code changes
    python scripts/run.py --no-reload    # e.g. for the demo
    python scripts/run.py --port 8080

Same as `uvicorn app.main:create_app --factory --reload`. The app is built by
create_app(), so plain `uvicorn app.main:app` does not work.
"""

import argparse
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8000)
    parser.add_argument("--no-reload", action="store_true")
    args = parser.parse_args()

    os.chdir(ROOT)  # .env and the relative paths in it are read from the repo root
    if not (ROOT / ".env").exists():
        print("No .env found. Run `python scripts/setup.py` first.", file=sys.stderr)
        return 1
    try:
        import uvicorn
    except ImportError:
        print("uvicorn isn't installed here. Activate the venv first (venv\\Scripts\\activate), "
              "or run `python scripts/setup.py`.", file=sys.stderr)
        return 1

    print(f"ChainTrace: http://{args.host}:{args.port}   (Ctrl+C to stop)")
    uvicorn.run("app.main:create_app", factory=True, app_dir=str(ROOT), host=args.host, port=args.port,
                reload=not args.no_reload, reload_dirs=[str(ROOT / "app")] if not args.no_reload else None)
    return 0


if __name__ == "__main__":
    sys.exit(main())
