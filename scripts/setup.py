"""One-command setup: venv, dependencies and a working .env.

    python scripts/setup.py          # set everything up
    python scripts/setup.py --demo   # ...and load the demo data (scripts/seed_demo_data.py)

Safe to run again: it never overwrites a value already in .env and never touches
the database. Uses only the standard library, so it runs before the venv exists.
"""

import argparse
import base64
import os
import secrets
import subprocess
import sys
import venv
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
VENV = ROOT / "venv"
ENV_FILE = ROOT / ".env"
ENV_EXAMPLE = ROOT / ".env.example"


def venv_python() -> Path:
    return VENV / ("Scripts/python.exe" if os.name == "nt" else "bin/python")


def step(message: str) -> None:
    print(f"\n==> {message}")


def ensure_venv() -> None:
    if venv_python().exists():
        print(f"venv already exists: {VENV.name}/")
        return
    step("Creating the virtual environment (venv/)")
    venv.EnvBuilder(with_pip=True).create(VENV)


def install_requirements() -> None:
    step("Installing pinned dependencies from requirements.txt")
    subprocess.check_call([str(venv_python()), "-m", "pip", "install", "--disable-pip-version-check",
                           "-q", "-r", str(ROOT / "requirements.txt")])


def read_env(path: Path) -> list[str]:
    return path.read_text(encoding="utf-8").splitlines() if path.exists() else []


def ensure_env_file() -> list[str]:
    """Create .env from .env.example, add any missing keys, and fill in the two secrets.
    Returns the names of the values it generated."""
    step("Checking .env")
    example = read_env(ENV_EXAMPLE)
    lines = read_env(ENV_FILE)
    if not lines:
        lines = list(example)
        print("Created .env from .env.example")

    def keys_in(text_lines):
        return {line.split("=", 1)[0].strip() for line in text_lines
                if "=" in line and not line.lstrip().startswith("#")}

    missing = [line for line in example
               if "=" in line and not line.lstrip().startswith("#") and line.split("=", 1)[0].strip() not in keys_in(lines)]
    if missing:
        lines += missing
        print("Added settings that were missing from .env: " + ", ".join(m.split("=", 1)[0] for m in missing))

    generated = {}
    for i, line in enumerate(lines):
        if line.lstrip().startswith("#") or "=" not in line:
            continue
        key, value = (part.strip() for part in line.split("=", 1))
        if value:
            continue
        if key == "CHAINTRACE_MASTER_KEY":  # a Fernet key is 32 random bytes, url-safe base64
            generated[key] = base64.urlsafe_b64encode(os.urandom(32)).decode()
        elif key == "SEED_ADMIN_PASSWORD":
            generated[key] = secrets.token_urlsafe(12)
        else:
            continue
        lines[i] = f"{key}={generated[key]}"

    ENV_FILE.write_text("\n".join(lines) + "\n", encoding="utf-8")
    if "CHAINTRACE_MASTER_KEY" in generated:
        print("Generated CHAINTRACE_MASTER_KEY. Keep .env private, and keep the key: "
              "without it the stored signing keys can't be decrypted.")
    if "SEED_ADMIN_PASSWORD" in generated:
        print(f"Generated the first admin's password: {generated['SEED_ADMIN_PASSWORD']}  (also in .env)")
    if not generated and not missing:
        print(".env is complete; nothing changed.")
    return list(generated)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--demo", action="store_true", help="load the demo users, cases and evidence afterwards")
    args = parser.parse_args()

    if sys.version_info < (3, 11):  # noqa: UP036 - runs on whatever Python the user starts it with
        print(f"ChainTrace needs Python 3.11 or newer; this is {sys.version.split()[0]}.", file=sys.stderr)
        return 1

    ensure_venv()
    install_requirements()
    ensure_env_file()

    if args.demo:
        step("Loading demo data")
        code = subprocess.call([str(venv_python()), str(ROOT / "scripts" / "seed_demo_data.py")], cwd=ROOT)
        if code:
            return code

    activate = r"venv\Scripts\activate" if os.name == "nt" else "source venv/bin/activate"
    step("Done. To start ChainTrace:")
    print(f"    {activate}")
    print("    python scripts/run.py")
    print("Then open http://127.0.0.1:8000 and log in as SEED_ADMIN_USERNAME / SEED_ADMIN_PASSWORD from .env.")
    if not args.demo:
        print("For demo users and data: python scripts/seed_demo_data.py")
    return 0


if __name__ == "__main__":
    sys.exit(main())
