import hashlib
from datetime import datetime, timezone

from src.enums import Status
from src.findings import get
from src.audit import record

def assign(db,finding_id, assignee,root_cause,actor="system") -> None:
    if get(db,finding_id)["status"] != Status.TRIAGED:
        raise ValueError("only TRIAGED findings can be assigned")
    if not (assignee.strip() and root_cause.strip()):
        raise ValueError("assignee and root cause are required")
    with db:
        db.execute("UPDATE findings SET assignee = ?, root_cause = ?, status = ? WHERE id = ?",
            (assignee, root_cause, Status.IN_REMEDIATION, finding_id))
        record(db,finding_id,actor,f"asigneed to {assignee}")

def submit_evidence(db,finding_id, user, filename, content:bytes,store=None) -> str:
    finding= get(db,finding_id)
    if finding["status"] != Status.IN_REMEDIATION:
        raise ValueError("finding not in remediation")
    if user != finding["assignee"]:
        raise PermissionError("only the assignee can submit evidence")
    if not content:
        raise ValueError("evidence file is empty")
    if store:
        store.save(content)

    digest = hashlib.sha256(content).hexdigest()
    with db:
        db.execute(
            "INSERT INTO evidence (finding_id, filename, sha256, uploaded_by, uploaded_at) "
            "VALUES (?, ?, ?, ?, ?)",
            (finding_id, filename, digest, user, datetime.now(timezone.utc).isoformat()))
        db.execute("UPDATE findings SET status = ? WHERE id = ?",
                   (Status.PENDING_RESCAN, finding_id))
        record(db,finding_id,user,f"evidence {digest}")

    return digest