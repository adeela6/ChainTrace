"""First-run admin account, so a fresh clone can log in.

On startup, if the database has no users at all, create one admin from
SEED_ADMIN_USERNAME / SEED_ADMIN_PASSWORD in .env. Once any user exists this
does nothing, so restarting never creates a second admin or resets a password.
The same rules and create_user() as POST /admin/users are used.
"""

import logging

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.config import Settings
from app.repository.models import User
from app.services.users import MIN_PASSWORD_LENGTH, create_user, is_valid_username

logger = logging.getLogger("chaintrace")


def ensure_seed_admin(db: Session, settings: Settings) -> None:
    if db.scalar(select(func.count()).select_from(User)) > 0:
        return

    username = settings.SEED_ADMIN_USERNAME
    password = settings.SEED_ADMIN_PASSWORD
    if not password:
        logger.warning(
            "No users yet and SEED_ADMIN_PASSWORD is empty in .env, so nobody can "
            "log in. Set it and restart to create the first admin."
        )
        return
    if not is_valid_username(username):
        raise RuntimeError(
            "SEED_ADMIN_USERNAME in .env must be 3-32 letters, digits, '_' or '.'."
        )
    if len(password) < MIN_PASSWORD_LENGTH:
        raise RuntimeError(
            f"SEED_ADMIN_PASSWORD in .env must be at least {MIN_PASSWORD_LENGTH} characters."
        )

    create_user(
        db,
        username=username,
        password=password,
        role="admin",
        master_key=settings.CHAINTRACE_MASTER_KEY,
    )
    db.commit()
    # A warning, not info: nothing configures logging yet, so only warnings reach the
    # terminal, and a new admin account is worth seeing anyway.
    logger.warning("Created the first admin account '%s' from SEED_ADMIN_* in .env.", username)
