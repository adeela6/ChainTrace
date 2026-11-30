from pathlib import Path

from cryptography.fernet import Fernet
from fastapi import FastAPI
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.staticfiles import StaticFiles

from app.api.admin_audit import router as admin_audit_router
from app.api.auth import router as auth_router
from app.api.cases import router as cases_router
from app.api.errors import register_error_handlers
from app.api.evidence import router as evidence_router
from app.api.ratelimit import RateLimiter
from app.api.transfers import router as transfers_router
from app.config import Settings
from app.repository.database import init_db, make_engine, make_session_factory
from app.repository.ledger import ensure_genesis
from app.api.reports import router as reports_router
from app.api.admin import router as admin_router
from app.api.verify import router as verify_router
from app.api.members import router as members_router
from app.services.seed import ensure_seed_admin

STATIC_DIR = Path(__file__).parent / "static"


class SiteFiles(StaticFiles):
    """Serves the frontend. Anything that isn't a GET/HEAD for a real file is a plain
    404, so unknown API paths keep the NOT_FOUND envelope for every method."""

    async def get_response(self, path, scope):
        if scope["method"] not in ("GET", "HEAD"):
            raise StarletteHTTPException(status_code=404)
        return await super().get_response(path, scope)


def create_app(settings: Settings | None = None, *, seed_admin: bool | None = None) -> FastAPI:
    """Tests pass their own Settings (temp DB + temp storage folder).

    The first admin is seeded from .env on a real start (no settings passed).
    Tests get no seeded user unless they ask for one with seed_admin=True."""
    if seed_admin is None:
        seed_admin = settings is None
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
        if seed_admin:
            ensure_seed_admin(db, settings)
    app.state.session_factory = session_factory
    app.state.limiter = RateLimiter()   

    register_error_handlers(app)

    app.include_router(auth_router, prefix="/api/v1")
    app.include_router(cases_router, prefix="/api/v1")
    app.include_router(evidence_router, prefix="/api/v1")
    app.include_router(transfers_router, prefix="/api/v1")
    app.include_router(admin_audit_router, prefix="/api/v1")
    app.include_router(reports_router, prefix="/api/v1")
    app.include_router(admin_router, prefix="/api/v1")
    app.include_router(verify_router, prefix="/api/v1")
    app.include_router(members_router, prefix="/api/v1")

    # KEEP THIS LAST: the site mount matches every path no API route handled.
    # check_dir=False so the app still starts before app/static exists.
    
    app.mount("/", SiteFiles(directory=STATIC_DIR, html=True, check_dir=False), name="site")

    return app