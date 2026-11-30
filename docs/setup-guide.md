# ChainTrace Setup Guide

Owner: D. Reviewer: A.

## One command

```bash
python scripts/setup.py --demo
```

This:

1. Checks for Python 3.11 or newer.
2. Creates `venv/` (if it isn't there) and installs the pinned `requirements.txt`.
3. Creates `.env` from `.env.example`, or adds any settings your `.env` is missing. It generates `CHAINTRACE_MASTER_KEY` and `SEED_ADMIN_PASSWORD` only if they're empty, and prints the admin password once. It never overwrites a value you already have.
4. With `--demo`, loads the demo data (below).

It's safe to run again. Then start the app:

```bash
venv\Scripts\activate          # Windows
# source venv/bin/activate     # macOS / Linux
python scripts/run.py          # http://127.0.0.1:8000, reloads on code changes
python scripts/run.py --no-reload   # for the demo
```

API docs are at http://127.0.0.1:8000/docs.

## Manual setup (what the script does)

```bash
python -m venv venv
venv\Scripts\activate
pip install -r requirements.txt
copy .env.example .env         # Windows (cp on macOS / Linux)
python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
#   -> paste into CHAINTRACE_MASTER_KEY in .env, and set SEED_ADMIN_PASSWORD (10+ characters)
uvicorn app.main:create_app --factory --reload
```

On the first start with an empty database, the app creates one admin from `SEED_ADMIN_USERNAME` / `SEED_ADMIN_PASSWORD`. After that the admin creates every other user on the Users page.

## Demo data

```bash
python scripts/seed_demo_data.py
```

Everything goes through the real API, so every block is signed and every action is audited. All files are small synthetic samples.

| Username | Role | Password |
|---|---|---|
| value of `SEED_ADMIN_USERNAME` | admin | value of `SEED_ADMIN_PASSWORD` |
| `ahmed`, `sara`, `bilal` | analyst | `demo-password-1` (change with `--password`) |
| `vera` | viewer | same |

| Case | Members | Evidence |
|---|---|---|
| CT-YYYY-0001 Laptop seizure - Incident 042 | ahmed, sara, bilal, vera | `incident_notes.txt`, `server_access.log` |
| CT-YYYY-0002 Server intrusion review | ahmed, sara | `chat_export.json`, `cctv_frame.png` |

The chain after seeding (the evaluation tests rely on this layout):

| Block | Event |
|---|---|
| 0 | GENESIS |
| 1-4 | REGISTER the four files (ahmed) |
| 5, 6 | `incident_notes.txt` ahmed → sara, accepted |
| 7, 8 | `incident_notes.txt` sara → bilal, accepted |
| 9 | `server_access.log` ahmed → sara, **pending**, so the demo can show an accept |

The seed script refuses to run on a database that already has cases or evidence.

**Case membership:** there's no API route or page to add someone to a case yet; the creator is the only automatic member. The seed script adds the demo members directly in the database. Until A adds a route, new cases in the demo only include their creator.

## Starting over

```bash
python scripts/reset_db.py         # shows what would be deleted
python scripts/reset_db.py --yes   # deletes the database and the evidence files
```

Stop the server first. It refuses to run when `CHAINTRACE_ENV=production`, and it only deletes the SQLite file from `DATABASE_URL` and the app's own `*.bin` files in `STORAGE_DIR`.

## Troubleshooting

| Problem | Fix |
|---|---|
| `Attribute "app" not found in module "app.main"` | Use `python scripts/run.py` or `uvicorn app.main:create_app --factory`. |
| `CHAINTRACE_MASTER_KEY in .env is missing or not a valid Fernet key` | Run `python scripts/setup.py`, or generate one as shown above. |
| Can't log in as admin on a fresh install | `SEED_ADMIN_PASSWORD` was empty on the first start. Set it, then `python scripts/reset_db.py --yes` and start again. |
| Admin password in `.env` changed, but the old one still works | The admin is created once; later `.env` changes don't touch it. Reset the database to re-create it. |
| `No module named ...` | The venv isn't active: `venv\Scripts\activate`. |
| `A file is in use` from `reset_db.py` | Stop the server (Ctrl+C) first. |
| Changed the master key, now transfers fail | Signing keys are encrypted with the old key. Put the old key back, or reset the database. |
