import re

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.security import hash_password
from app.engine.keys import new_user_keys
from app.repository.models import User

MIN_PASSWORD_LENGTH = 10
_USERNAME = re.compile(r"[A-Za-z0-9_.]{3,32}")


def is_valid_username(username: str) -> bool:
    return _USERNAME.fullmatch(username) is not None


def username_taken(db: Session, username: str) -> bool:
    """Case-insensitive, so 'Admin' cannot be created next to 'admin'."""
    return (
        db.scalar(select(User.id).where(func.lower(User.username) == username.lower()))
        is not None
    )


def create_user(
    db: Session, *, username: str, password: str, role: str, master_key: str
) -> User:
    """Shared by POST /admin/users and the seed script. Adds the user and flushes;
    the caller commits. Analysts get their Ed25519 key pair here."""
    keys = new_user_keys(master_key) if role == "analyst" else {}
    user = User(
        username=username, password_hash=hash_password(password), role=role, **keys
    )
    db.add(user)
    db.flush()
    return user


def ensure_signing_keys(user: User, master_key: str) -> None:
    """A viewer or admin promoted to analyst needs a key pair. Existing keys are never
    replaced or deleted: the verifier needs old public keys to check old blocks."""
    if not user.public_key:
        for field, value in new_user_keys(master_key).items():
            setattr(user, field, value)