from sqlalchemy.orm import Session

from app.config import Settings
from app.repository.models import ConfigEntry


def _read(db: Session, key: str) -> str | None:
    row = db.get(ConfigEntry, key)
    return row.value if row else None


def get_max_upload_bytes(db: Session, settings: Settings) -> int:
    raw = _read(db, "max_upload_mb")
    try:
        megabytes = float(raw) if raw is not None else float(settings.MAX_UPLOAD_MB)
    except ValueError:
        megabytes = float(settings.MAX_UPLOAD_MB)
    return int(megabytes * 1024 * 1024)


def get_allowed_types(db: Session, settings: Settings) -> set[str]:
    raw = _read(db, "allowed_types") or settings.ALLOWED_TYPES
    return {t.strip().lower().lstrip(".") for t in raw.split(",") if t.strip()}