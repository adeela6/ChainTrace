from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator
from sqlalchemy import delete, func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.api.deps import AuthContext, DbSession, require_role
from app.api.errors import err
from app.config import Settings
from app.repository import audit, config_store
from app.repository.models import User, UserSession
from app.services import users as user_service
from app.services.evidence import FILE_TYPES

router = APIRouter(prefix="/admin", tags=["admin"])

AdminOnly = Annotated[AuthContext, Depends(require_role("admin"))]
AdminGuard = Depends(require_role("admin"))
Role = Literal["admin", "analyst", "viewer"]


# users
class UserCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    username: str
    password: str = Field(min_length=user_service.MIN_PASSWORD_LENGTH, max_length=1024)
    role: Role

    @field_validator("username")
    @classmethod
    def _username_rules(cls, value: str) -> str:
        if not user_service.is_valid_username(value):
            raise ValueError("invalid username")
        return value


class UserUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    role: Role | None = None
    is_active: bool | None = None

    @model_validator(mode="after")
    def _something_to_change(self):
        if self.role is None and self.is_active is None:
            raise ValueError("nothing to update")
        return self


def user_view(user: User) -> dict:
    """Never includes the password hash or any key material."""
    return {
        "id": user.id,
        "username": user.username,
        "role": user.role,
        "is_active": user.is_active,
        "key_fingerprint": user.key_fingerprint,
        "created_at": user.created_at,
    }


def _find_user(db: Session, raw_id: str) -> User:
    user = None
    try:
        user = db.get(User, str(UUID(raw_id)))
    except ValueError:
        pass
    if user is None:
        raise err("NOT_FOUND")
    return user


@router.get("/users", dependencies=[AdminGuard])
def list_users(db: DbSession):
    users = db.scalars(select(User).order_by(func.lower(User.username)))
    return {"users": [user_view(u) for u in users]}


@router.post("/users", status_code=201)
def create_user_route(body: UserCreate, request: Request, ctx: AdminOnly, db: DbSession):
    actor_id, actor_role = ctx.user.id, ctx.user.role
    taken = err("VALIDATION_ERROR", "That username is not available.")
    if user_service.username_taken(db, body.username):
        raise taken
    try:
        user = user_service.create_user(
            db,
            username=body.username,
            password=body.password,
            role=body.role,
            master_key=request.app.state.settings.CHAINTRACE_MASTER_KEY,
        )
    except IntegrityError:
        db.rollback()
        raise taken from None
    audit.log_request(
        db, request,
        actor_id=actor_id, actor_role=actor_role,
        event_type="USER_CREATED", outcome="SUCCESS",
        target_type="user", target_id=user.id,
        details={
            "username": user.username,
            "role": user.role,
            "key_fingerprint": user.key_fingerprint,
        },
    )
    db.commit()
    return {"user": user_view(user)}


@router.patch("/users/{user_id}")
def update_user(
    user_id: str, body: UserUpdate, request: Request, ctx: AdminOnly, db: DbSession
):
    actor_id, actor_role = ctx.user.id, ctx.user.role
    user = _find_user(db, user_id)

    new_role = body.role if body.role is not None else user.role
    new_active = body.is_active if body.is_active is not None else user.is_active
    changes = {}
    if new_role != user.role:
        changes["role"] = {"old": user.role, "new": new_role}
    if new_active != user.is_active:
        changes["is_active"] = {"old": user.is_active, "new": new_active}
    if not changes:
        return {"user": user_view(user)}

    # Never lock everyone out: keep at least one active admin.
    if user.role == "admin" and user.is_active and (new_role != "admin" or not new_active):
        other_admins = db.scalar(
            select(func.count()).select_from(User).where(
                User.role == "admin", User.is_active.is_(True), User.id != user.id
            )
        )
        if not other_admins:
            raise err("VALIDATION_ERROR", "At least one active admin is required.")

    user.role = new_role
    user.is_active = new_active
    if new_role == "analyst":
        user_service.ensure_signing_keys(user, request.app.state.settings.CHAINTRACE_MASTER_KEY)
    if not new_active:  # access ends immediately
        db.execute(delete(UserSession).where(UserSession.user_id == user.id))

    audit.log_request(
        db, request,
        actor_id=actor_id, actor_role=actor_role,
        event_type="ROLE_CHANGED", outcome="SUCCESS",  # also covers deactivate / reactivate
        target_type="user", target_id=user.id,
        details=changes,
    )
    db.commit()
    return {"user": user_view(user)}


# config
class ConfigUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    max_upload_mb: float | None = Field(default=None, gt=0, le=25)  # 26 MB request cap
    allowed_types: list[str] | None = Field(default=None, min_length=1, max_length=len(FILE_TYPES))

    @field_validator("allowed_types")
    @classmethod
    def _known_types(cls, values):
        if values is None:
            return values
        cleaned = set()
        for value in values:
            name = value.strip().lower().lstrip(".")
            if name not in FILE_TYPES:  # nobody can allow .exe: only supported types
                raise ValueError("unsupported file type")
            cleaned.add(name)
        return sorted(cleaned)

    @model_validator(mode="after")
    def _something_to_change(self):
        if self.max_upload_mb is None and self.allowed_types is None:
            raise ValueError("nothing to update")
        return self


def _num(value: float) -> int | float:
    return int(value) if float(value).is_integer() else value


def _config_view(db: Session, settings: Settings) -> dict:
    return {
        "max_upload_mb": _num(config_store.get_max_upload_mb(db, settings)),
        "allowed_types": sorted(
            config_store.get_allowed_types(db, settings) & FILE_TYPES.keys()
        ),
        "supported_types": sorted(FILE_TYPES),
    }


@router.get("/config", dependencies=[AdminGuard])
def get_config(request: Request, db: DbSession):
    return _config_view(db, request.app.state.settings)


@router.put("/config")
def update_config(body: ConfigUpdate, request: Request, ctx: AdminOnly, db: DbSession):
    settings = request.app.state.settings
    actor_id, actor_role = ctx.user.id, ctx.user.role
    changes = []  # (key, old, new): only real changes are recorded

    if body.max_upload_mb is not None:
        old = str(_num(config_store.get_max_upload_mb(db, settings)))
        new = str(_num(body.max_upload_mb))
        if old != new:
            config_store.set_value(db, config_store.MAX_UPLOAD_MB_KEY, new, actor_id)
            changes.append((config_store.MAX_UPLOAD_MB_KEY, old, new))

    if body.allowed_types is not None:
        old = ",".join(sorted(config_store.get_allowed_types(db, settings)))
        new = ",".join(body.allowed_types)
        if old != new:
            config_store.set_value(db, config_store.ALLOWED_TYPES_KEY, new, actor_id)
            changes.append((config_store.ALLOWED_TYPES_KEY, old, new))

    for key, old, new in changes:
        audit.log_request(
            db, request,
            actor_id=actor_id, actor_role=actor_role,
            event_type="CONFIG_CHANGED", outcome="SUCCESS",
            target_type="config", target_id=key,
            details={"key": key, "old": old, "new": new},  # both values, so it is traceable
        )
    db.commit()
    return _config_view(db, settings)