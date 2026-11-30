# ChainTrace

Blockchain-backed chain-of-custody tracking for digital evidence, built with FastAPI and SQLite.

## Quick start

Needs Python 3.11 or newer.

```bash
git clone https://github.com/adeela6/ChainTrace.git
cd ChainTrace
python scripts/setup.py --demo     # venv, dependencies, .env with fresh keys, demo data
venv\Scripts\activate              # Windows
# source venv/bin/activate         # macOS / Linux
python scripts/run.py              # http://127.0.0.1:8000
```

Log in as the admin from `.env` (`SEED_ADMIN_USERNAME` / `SEED_ADMIN_PASSWORD`), or as a demo user: `ahmed`, `sara`, `bilal` (analysts) or `vera` (viewer), password `demo-password-1`.

`python scripts/run.py` is the same as `uvicorn app.main:create_app --factory --reload`. The app is built by `create_app()`, so plain `uvicorn app.main:app` does not work.

See [docs/setup-guide.md](docs/setup-guide.md) for the manual steps, resetting, and troubleshooting.

Never commit `.env`, databases, or anything under `storage/`.

## Tests

```bash
pytest                                  # all tests
pytest -m "not slow"                    # skip the real-server restart test (~20 s)
pytest tests/evaluation                 # T1-T6, T5b, T-final
python scripts/measure_metrics.py       # false positives/negatives, verification time, API latency
python scripts/make_test_results.py     # run tests and regenerate docs/test-results.md (includes the metrics)
coverage run -m pytest && coverage report
```

Tests use a temporary database, storage folder and master key, so they never touch your real `.env` or data. See [docs/test-plan.md](docs/test-plan.md) for what is tested and why, and [docs/threat-model.md](docs/threat-model.md) for the threats each test covers.

## Git workflow

- **No direct pushes to `main`.**
- One branch per task, prefixed by owner: `a/...`, `b/...`, `c/...`, `d/...` (e.g. `a/login-endpoint`).
- Open a pull request into `main`; it needs **one approving review** before merge.
