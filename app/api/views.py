from app.repository.models import Case, Evidence


def case_view(case: Case, role: str) -> dict:
    data = {"id": case.id, "case_number": case.case_number}
    if role != "viewer":
        data.update(
            title=case.title,
            description=case.description,
            created_by=case.created_by,
            created_at=case.created_at,
        )
    return data


def evidence_view(ev: Evidence, role: str) -> dict:
    data = {"id": ev.id, "case_id": ev.case_id, "sha256": ev.sha256}
    if role != "viewer":
        data.update(
            original_filename=ev.original_filename,
            mime_type=ev.mime_type,
            size_bytes=ev.size_bytes,
            registered_by=ev.registered_by,
            current_custodian_id=ev.current_custodian_id,
            registered_at=ev.registered_at,
        )
    return data