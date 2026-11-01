from datetime import datetime,date,timezone

from src.audit import record
from src.enums import Severity,Status
from src.findings import get

def effective_due(db,finding_id)-> str:
    extended = db.execute("SELECT MAX (expires) FROM approval WHERE finding_id = ? AND kind = 'exception'",(finding_id,)).fetchone()[0]
    return extended or get(db,finding_id)["due"]

def _check(db, finding, requester, approvers, reason, control, expires, max_days):
    owner = db.execute("SELECT owner FROM asset WHERE id = ?",
                       (finding["asset_id"],)).fetchone()["owner"]
    if requester != owner:
        raise PermissionError("only the asset owner can request this")
    if any(a in (requester, finding["assignee"]) for a in approvers):
        raise PermissionError("approver must be independent")
    if not (reason.strip() and control.strip()):
        raise ValueError("reason and compensating control are required")
    if not 0 < (expires - date.today()).days <= max_days:
        raise ValueError(f"expiry must be within {max_days} days")

def _save(db, finding_id, kind, requester, approver, reason, control, expires):
    db.execute(
        "INSERT INTO approval (finding_id, kind, requester, approver, reason, control, "
        "expires, approved_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        (finding_id, kind, requester, approver, reason, control,
         expires.isoformat(), datetime.now(timezone.utc).isoformat()))
    record(db, finding_id, approver, f"{kind} approved until {expires}: {reason}")


def accept_risk(db, finding_id, requester, approver, reason, control, expires, ciso=None):
    finding = get(db, finding_id)
    if finding["status"] != Status.IN_REMEDIATION:
        raise ValueError("finding must be in remediation")
    approvers = [approver]
    if finding["severity"] == Severity.CRITICAL:
        if not ciso or ciso == approver:
            raise PermissionError("Critical risk also needs CISO approval")
        approvers.append(ciso)
    _check(db, finding, requester, approvers, reason, control, expires, 365)
    with db:
        for person in approvers:
            _save(db, finding_id, "risk", requester, person, reason, control, expires)
        db.execute("UPDATE findings SET status = ? WHERE id = ?",
                   (Status.RISK_ACCEPTED, finding_id))


def grant_exception(db, finding_id, requester, approver, reason, control, expires):
    finding = get(db, finding_id)
    if finding["status"] in (Status.NEW, Status.CLOSED, Status.RISK_ACCEPTED):
        raise ValueError("finding is not eligible for an exception")
    _check(db, finding, requester, [approver], reason, control, expires, 90)
    if expires.isoformat() <= effective_due(db, finding_id):
        raise ValueError("exception must extend the due date")
    with db:
        _save(db, finding_id, "exception", requester, approver, reason, control, expires)


def expire_acceptances(db, today=None) -> int:
    rows = db.execute("SELECT f.id FROM findings f JOIN approval a ON a.finding_id = f.id AND a.kind = 'risk' WHERE f.status = ? GROUP BY f.id HAVING MAX(a.expires) < ?",
        (Status.RISK_ACCEPTED, (today or date.today()).isoformat())).fetchall()
    with db:
        for row in rows:
            db.execute("UPDATE findings SET status = ? WHERE id = ?",
                       (Status.TRIAGED, row["id"]))
            record(db, row["id"], "system", "risk acceptance expired")
    return len(rows)