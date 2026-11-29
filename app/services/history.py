from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.views import evidence_view
from app.engine import custody
from app.repository import ledger
from app.repository.models import Evidence, User


def evidence_detail(db: Session, evidence: Evidence, role: str) -> dict:
    blocks = ledger.get_evidence_blocks(db, evidence.id)
    state = custody.custody_state(blocks, evidence.id)

    ids = set()
    for b in blocks:
        ids.add(b["actor_id"])
        ids.update((b["payload"].get("from_user_id"), b["payload"].get("to_user_id")))
    ids.discard(None)
    users = {u.id: u for u in db.scalars(select(User).where(User.id.in_(ids)))}

    def who(user_id):
        u = users.get(user_id)
        if u is None:
            return None
        if role == "viewer":
            return {"role": u.role}  # role names only
        return {"id": u.id, "username": u.username, "role": u.role}

    history = []
    for b in blocks:
        p = b["payload"]
        item = {
            "block_index": b["index"],
            "timestamp": b["timestamp"],
            "event_type": b["event_type"],
            "actor": who(b["actor_id"]),
        }
        if b["event_type"] == "TRANSFER":
            item["from"], item["to"] = who(p.get("from_user_id")), who(p.get("to_user_id"))
        if role != "viewer":
            if "transfer_id" in p:
                item["transfer_id"] = p["transfer_id"]
            if b["event_type"] == "TRANSFER":
                item["reason"] = p.get("reason")
        history.append(item)

    pending = state["pending"] if state else None
    pending_view = None
    if pending:
        pending_view = {"from": who(pending["from_user_id"]), "to": who(pending["to_user_id"])}
        if role != "viewer":
            pending_view["transfer_id"] = pending["transfer_id"]

    return {
        "evidence": evidence_view(evidence, role),
        "custody": {
            "custodian": who(state["custodian"]) if state else None,
            "pending_transfer": pending_view,
        },
        "history": history,
    }