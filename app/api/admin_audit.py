import json
from datetime import datetime, timezone
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, Query, Request, Response
from sqlalchemy import func, select

from app.api.deps import AuthContext, DbSession, require_role
from app.api.errors import err
from app.repository import audit, ledger
from app.repository.models import AuditEvent, utc_now

router = APIRouter(prefix="/admin", tags=["admin"])

AdminOnly = Annotated[AuthContext, Depends(require_role("admin"))]

_COLUMNS = {
    "event_type": AuditEvent.event_type,
    "outcome": AuditEvent.outcome,
    "actor_id": AuditEvent.actor_id,
    "target_type": AuditEvent.target_type,
    "target_id": AuditEvent.target_id,
    "request_id": AuditEvent.request_id,
}


def _parse_time(value: str) -> str:
    """Accepts e.g. 2026-11-10T08:30:00Z (use Z: a '+' in a URL turns into a space)
    and returns the stored format with milliseconds, so string comparison is exact."""
    try:
        moment = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        raise err("VALIDATION_ERROR") from None
    if moment.tzinfo is None:
        raise err("VALIDATION_ERROR")
    utc = moment.astimezone(timezone.utc)
    return utc.isoformat(timespec="milliseconds").replace("+00:00", "Z")


def audit_filters(
    event_type: Annotated[str | None, Query(max_length=40)] = None,
    outcome: Annotated[Literal["SUCCESS", "FAILURE", "DENIED"] | None, Query()] = None,
    actor_id: Annotated[str | None, Query(max_length=64)] = None,
    target_type: Annotated[str | None, Query(max_length=40)] = None,
    target_id: Annotated[str | None, Query(max_length=64)] = None,
    request_id: Annotated[str | None, Query(max_length=64)] = None,
    since: Annotated[str | None, Query(max_length=40)] = None,
    until: Annotated[str | None, Query(max_length=40)] = None,
) -> dict:
    if event_type is not None and event_type not in audit.EVENT_TYPES:
        raise err("VALIDATION_ERROR")
    filters = {
        "event_type": event_type,
        "outcome": outcome,
        "actor_id": actor_id,
        "target_type": target_type,
        "target_id": target_id,
        "request_id": request_id,
        "since": _parse_time(since) if since else None,
        "until": _parse_time(until) if until else None,
    }
    return {key: value for key, value in filters.items() if value is not None}


Filters = Annotated[dict, Depends(audit_filters)]


def _query(filters: dict):
    stmt = select(AuditEvent)
    for name, column in _COLUMNS.items():
        if name in filters:
            stmt = stmt.where(column == filters[name])
    if "since" in filters:
        stmt = stmt.where(AuditEvent.timestamp >= filters["since"])
    if "until" in filters:
        stmt = stmt.where(AuditEvent.timestamp <= filters["until"])
    return stmt


def _event(row: AuditEvent) -> dict:
    """The agreed audit event format."""
    return {
        "id": row.id,
        "timestamp": row.timestamp,
        "actor_id": row.actor_id,
        "actor_role": row.actor_role,
        "event_type": row.event_type,
        "target_type": row.target_type,
        "target_id": row.target_id,
        "outcome": row.outcome,
        "ip": row.ip,
        "request_id": row.request_id,
        "details": json.loads(row.details_json),
    }


@router.get("/audit", dependencies=[Depends(require_role("admin"))])
def list_audit(
    filters: Filters,
    db: DbSession,
    limit: Annotated[int, Query(ge=1, le=500)] = 100,
    offset: Annotated[int, Query(ge=0)] = 0,
):
    """Newest first. Viewing the log is not itself an audit event."""
    base = _query(filters)
    total = db.scalar(select(func.count()).select_from(base.subquery()))
    rows = db.scalars(
        base.order_by(AuditEvent.timestamp.desc(), AuditEvent.id.desc())
        .limit(limit)
        .offset(offset)
    )
    return {
        "events": [_event(row) for row in rows],
        "total": total,
        "limit": limit,
        "offset": offset,
    }


@router.get("/audit/export")
def export_audit(request: Request, ctx: AdminOnly, filters: Filters, db: DbSession):
    rows = db.scalars(_query(filters).order_by(AuditEvent.timestamp, AuditEvent.id)).all()
    head = ledger.current_head(db)
    document = {
        "exported_at": utc_now(),
        "exported_by": ctx.user.id,
        "filters": filters,
        "event_count": len(rows),
        "chain_head": head,  # keep a copy off the machine: it is the truncation anchor
        "events": [_event(row) for row in rows],
    }
    body = json.dumps(document, indent=2, ensure_ascii=False).encode("utf-8")

    audit.log_request(
        db, request,
        actor_id=ctx.user.id, actor_role=ctx.user.role,
        event_type="AUDIT_EXPORTED", outcome="SUCCESS",
        target_type="audit",
        details={
            "event_count": len(rows),
            "filters": filters,
            "head_index": head["head_index"] if head else None,
            "head_hash": head["head_hash"] if head else None,
        },
        commit=True,
    )

    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    return Response(
        content=body,
        media_type="application/json",
        headers={
            "Content-Disposition": f'attachment; filename="audit-export-{stamp}.json"',
            "Cache-Control": "no-store",
        },
    )