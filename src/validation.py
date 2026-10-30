from datetime import datetime,timezone

from src.enums import Status
from src.findings import get
from src.audit import record

def _now() -> str:
    return datetime.now(timezone.utc).isoformat()

def rescan(db,finding_id,tester,passed:bool, reference) -> None:
    finding= get(db,finding_id)
    if finding["status"] != Status.PENDING_RESCAN:
        raise ValueError("finding is not awaiting a scan")
    if tester == finding["assignee"]:
        raise PermissionError("assignee cannot test their own fix")
    if not reference.strip():
        raise ValueError("rescan reference is required")

    new_status= Status.PENDING_CLOSURE if passed else Status.IN_REMEDIATION
    with db:
        db.execute(
            "INSERT INTO rescan (finding_id, tester, passed, reference, tested_at) "
            "VALUES (?, ?, ?, ?, ?)",
            (finding_id, tester, passed, reference, _now()))
        db.execute("UPDATE findings SET status = ? WHERE id = ?",
                   (new_status, finding_id))
        record(db,finding_id,tester,f"rescan {reference} passed = {passed}")

def close(db,finding_id,approver) -> None:
    finding = get(db,finding_id)
    if finding["status"] != Status.PENDING_CLOSURE:
        raise ValueError("Rescan required")
    tester = db.execute(
        "SELECT tester FROM rescan WHERE finding_id = ? ORDER BY id DESC LIMIT 1",
        (finding_id,)).fetchone()["tester"]
    if approver in (finding["assignee"],tester):
        raise PermissionError("approver must be independent")
    with db:
        db.execute("INSERT INTO closure VALUES (?, ?, ?)",
                   (finding_id, approver, _now()))
        db.execute("UPDATE findings SET status = ? WHERE id = ?",
                   (Status.CLOSED, finding_id))
        record(db,finding_id,approver,"closed")
        