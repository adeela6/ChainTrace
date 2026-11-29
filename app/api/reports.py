"""Case report export: GET /cases/{case_id}/export?format=json|pdf

Who may export (test plan section 4): admins, and analysts who are members of
the case. Viewers get 403 FORBIDDEN; analysts outside the case get 404, the
same answer as for a case that doesn't exist. Every export is audited as
REPORT_EXPORTED with the chain head it contains.

`wrapped=true` returns the same file inside JSON ({filename, content_type,
content_base64}) instead of as a raw download. The case page uses it because
download managers such as IDM grab raw PDF responses away from the page.
"""

import base64
import json
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, Query, Request, Response
from fastapi.responses import JSONResponse

from app.api.access import get_visible_case
from app.api.deps import AuthContext, DbSession, require_role
from app.reports.case_report import build_case_report
from app.reports.pdf import render_case_report_pdf
from app.repository import audit

router = APIRouter(tags=["reports"])

MEDIA_TYPES = {"json": "application/json", "pdf": "application/pdf"}


@router.get("/cases/{case_id}/export")
def export_case_report(
    case_id: str,
    request: Request,
    ctx: Annotated[AuthContext, Depends(require_role("admin", "analyst"))],
    db: DbSession,
    format: Annotated[Literal["json", "pdf"], Query()] = "json",
    wrapped: Annotated[bool, Query()] = False,
):
    case = get_visible_case(request, db, ctx, case_id)
    report = build_case_report(db, case, ctx.user)

    if format == "pdf":
        body = render_case_report_pdf(report)
    else:
        body = json.dumps(report, indent=2, ensure_ascii=False).encode("utf-8")

    audit.log_request(
        db, request,
        actor_id=ctx.user.id, actor_role=ctx.user.role,
        event_type="REPORT_EXPORTED", outcome="SUCCESS",
        target_type="case", target_id=case.id,
        details={
            "case_number": case.case_number,
            "format": format,
            "head_index": report["chain_head"]["head_index"],
            "head_hash": report["chain_head"]["head_hash"],
        },
        commit=True,
    )

    filename = f"{case.case_number}-report.{format}"
    if wrapped:
        return JSONResponse(
            {
                "filename": filename,
                "content_type": MEDIA_TYPES[format],
                "content_base64": base64.b64encode(body).decode("ascii"),
            },
            headers={"Cache-Control": "no-store"},
        )
    return Response(
        content=body,
        media_type=MEDIA_TYPES[format],
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "Cache-Control": "no-store",
        },
    )
