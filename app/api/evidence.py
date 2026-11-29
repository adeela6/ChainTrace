from typing import Annotated

from fastapi import APIRouter, Depends, Request
from fastapi.concurrency import run_in_threadpool
from starlette.datastructures import UploadFile as FormUpload

from app.api.access import get_visible_case, get_visible_evidence
from app.api.deps import AuthContext, CurrentAuth, DbSession, require_role
from app.api.errors import err
from app.api.ratelimit import enforce_rate_limit
from app.api.views import evidence_view
from app.repository import audit
from app.repository.config_store import get_allowed_types, get_max_upload_bytes
from app.services.evidence import register_evidence
from app.services.history import evidence_detail

router = APIRouter(tags=["evidence"])

MAX_REQUEST_BYTES = 26 * 1024 * 1024  

_MULTIPART_DOCS = {
    "requestBody": {
        "required": True,
        "content": {
            "multipart/form-data": {
                "schema": {
                    "type": "object",
                    "properties": {"file": {"type": "string", "format": "binary"}},
                    "required": ["file"],
                }
            }
        },
    }
}


@router.post(
    "/cases/{case_id}/evidence", status_code=201, openapi_extra=_MULTIPART_DOCS
)
async def upload_evidence(
    case_id: str,
    request: Request,
    ctx: Annotated[AuthContext, Depends(require_role("analyst"))],
    db: DbSession,
):
    settings = request.app.state.settings

    enforce_rate_limit(
        request, db,
        scope="upload", key=(ctx.user.id,), spec=settings.RATE_LIMIT_UPLOAD,
        actor_id=ctx.user.id, actor_role=ctx.user.role,
    )
    case = get_visible_case(request, db, ctx, case_id)

    length = request.headers.get("content-length", "")
    if not length.isdigit():
        raise err("VALIDATION_ERROR")
    if int(length) > MAX_REQUEST_BYTES:
        audit.log_request(
            db, request,
            actor_id=ctx.user.id, actor_role=ctx.user.role,
            event_type="UPLOAD_REJECTED", outcome="FAILURE",
            target_type="case", target_id=case.id,
            details={"error_code": "FILE_TOO_LARGE", "reason": "request_too_large"},
            commit=True,
        )
        raise err("FILE_TOO_LARGE")

    form = await request.form()
    try:
        uploads = form.getlist("file")
        if (
            set(form.keys()) != {"file"}
            or len(uploads) != 1
            or not isinstance(uploads[0], FormUpload)
        ):
            raise err("VALIDATION_ERROR")
        upload = uploads[0]
        evidence = await run_in_threadpool(
            register_evidence,
            request=request,
            db=db,
            user=ctx.user,
            case_id=case.id,
            src=upload.file,
            raw_filename=upload.filename,
            max_bytes=get_max_upload_bytes(db, settings),
            allowed_types=get_allowed_types(db, settings),
        )
    finally:
        await form.close()

    return {"evidence": evidence_view(evidence, ctx.user.role)}


@router.get("/evidence/{evidence_id}")
def get_evidence(evidence_id: str, request: Request, ctx: CurrentAuth, db: DbSession):
    evidence = get_visible_evidence(request, db, ctx, evidence_id)
    return evidence_detail(db, evidence, ctx.user.role)