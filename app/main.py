from pathlib import Path

from cryptography.fernet import Fernet
from fastapi import FastAPI

from app.api.auth import router as auth_router
from app.api.cases import router as cases_router
from app.api.errors import register_error_handlers
from app.api.evidence import router as evidence_router
from app.api.ratelimit import RateLimiter
from app.api.transfers import router as transfers_router
from app.config import Settings
from app.repository.database import init_db, make_engine, make_session_factory
from app.repository.ledger import ensure_genesis


def create_app(settings: Settings | None = None) -> FastAPI:
    """Tests pass their own Settings (temp DB + temp storage folder)."""
    settings = settings or Settings()

    try:
        Fernet(settings.CHAINTRACE_MASTER_KEY.encode())
    except (ValueError, TypeError):
        raise RuntimeError(
            "CHAINTRACE_MASTER_KEY in .env is missing or not a valid Fernet key."
        ) from None

    Path(settings.STORAGE_DIR).mkdir(parents=True, exist_ok=True)

    engine = make_engine(settings.DATABASE_URL)
    init_db(engine)

    app = FastAPI(title="ChainTrace", version="1.0.0")
    app.state.settings = settings
    app.state.engine = engine
    session_factory = make_session_factory(engine)
    with session_factory() as db:
        ensure_genesis(db)
    app.state.session_factory = session_factory
    app.state.limiter = RateLimiter()  # fresh per app, so tests don't share counters

    register_error_handlers(app)

    app.include_router(auth_router, prefix="/api/v1")
    app.include_router(cases_router, prefix="/api/v1")
    app.include_router(evidence_router, prefix="/api/v1")
    app.include_router(transfers_router, prefix="/api/v1")

    return app