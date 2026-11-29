from sqlalchemy.orm import Session

from app.config import Settings
from app.repository.models import ConfigEntry, utc_now

MAX_UPLOAD_MB_KEY = "max_upload_mb"
ALLOWED_TYPES_KEY = "allowed_types"


def _read(db: Session, key: str) -> str | None:
    row = db.get(ConfigEntry, key)
    return row.value if row else None


def get_max_upload_mb(db: Session, settings: Settings) -> float:
    raw = _read(db, MAX_UPLOAD_MB_KEY)
    try:
        return float(raw) if raw is not None else float(settings.MAX_UPLOAD_MB)
    except ValueError:
        return float(settings.MAX_UPLOAD_MB)


def get_max_upload_bytes(db: Session, settings: Settings) -> int:
    return int(get_max_upload_mb(db, settings) * 1024 * 1024)


def get_allowed_types(db: Session, settings: Settings) -> set[str]:
    raw = _read(db, ALLOWED_TYPES_KEY) or settings.ALLOWED_TYPES
    return {t.strip().lower().lstrip(".") for t in raw.split(",") if t.strip()}


def set_value(db: Session, key: str, value: str, user_id: str) -> None:
    row = db.get(ConfigEntry, key)
    if row is None:
        db.add(ConfigEntry(key=key, value=value, updated_by=user_id, updated_at=utc_now()))
    else:
        row.value = value
        row.updated_by = user_id
        row.updated_at = utc_now()