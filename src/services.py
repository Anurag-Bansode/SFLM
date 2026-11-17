import base64
from datetime import date

import src.findings as findings
import src.remediation as remediation
import src.risk as risk
import src.validation as validation
from src.enums import Severity
import src.reports as reports
import src.evidence_pack as evidence_pack
from src.audit import record
from src.storage import check_type
from src.zap_import import import_report


def _allow(condition):
    if not condition:
        raise PermissionError("not permitted")

def executive_report(db, user, body):
    _allow(user.role in ("Governance", "CISO", "Auditor"))
    return reports.executive_summary(db)

def export_evidence(db, user, finding_id, body):
    _allow(user.role in ("Governance", "Auditor"))
    return evidence_pack.build(db, finding_id)

def _require_owner(db, user, finding_id):
    finding = findings.get(db, finding_id)
    owner = db.execute("SELECT owner FROM asset WHERE id = ?",
                       (finding["asset_id"],)).fetchone()["owner"]
    _allow(user.role == "Owner" and user.name == owner)


def _status(db, finding_id):
    return {"status": findings.get(db, finding_id)["status"]}


def create_asset(db, user, body):
    _allow(user.role == "Governance")
    level = Severity[body["criticality"]]
    return {"id": findings.add_asset(db, body["name"], body["owner"], level)}


def create_finding(db, user, body):
    _allow(user.role in ("Governance", "Tester"))
    return {"id": findings.register(db, body["asset_id"], body["title"], body["source"],
                                    body["description"], actor=user.name)}


def list_findings(db, user, body):
    rows = db.execute("SELECT f.*, a.owner FROM findings f "
                      "JOIN asset a ON a.id = f.asset_id").fetchall()
    sees_all = user.role in ("Governance", "Auditor", "Tester", "Committee", "CISO")
    return [dict(r) for r in rows
            if sees_all
            or (user.role == "Owner" and r["owner"] == user.name)
            or (user.role == "Developer" and r["assignee"] == user.name)]


def triage_finding(db, user, finding_id, body):
    _allow(user.role == "Governance")
    findings.triage(db, finding_id, float(body["cvss"]), actor=user.name)
    return _status(db, finding_id)


def assign_finding(db, user, finding_id, body):
    _require_owner(db, user, finding_id)
    remediation.assign(db, finding_id, body["assignee"], body["root_cause"], actor=user.name)
    return _status(db, finding_id)


def upload_evidence(db, user, finding_id, body, store):
    _allow(user.role == "Developer")
    content = base64.b64decode(body["content"], validate=True)
    check_type(body["filename"], content)
    remediation.submit_evidence(db, finding_id, user.name, body["filename"], content, store)
    return _status(db, finding_id)


def download_evidence(db, user, finding_id, evidence_id, store):
    _allow(user.role in ("Governance", "Auditor", "Tester"))
    row = db.execute("SELECT filename, sha256 FROM evidence WHERE id = ? AND finding_id = ?",
                     (evidence_id, finding_id)).fetchone()
    if row is None:
        raise LookupError("evidence not found")
    content = store.load(row["sha256"])
    with db:
        record(db, finding_id, user.name, f"evidence {evidence_id} downloaded")
    return row["filename"], content

def import_zap(db, user, asset_id, body):
    _allow(user.role in ("Governance", "Tester"))
    if not db.execute("SELECT 1 FROM asset WHERE id = ?", (asset_id,)).fetchone():
        raise LookupError("asset not found")
    return import_report(db, asset_id, body, user.name)

def rescan_finding(db, user, finding_id, body):
    _allow(user.role == "Tester")
    if not isinstance(body["passed"], bool):
        raise TypeError("passed must be true or false")
    validation.rescan(db, finding_id, user.name, body["passed"], body["reference"])
    return _status(db, finding_id)


def close_finding(db, user, finding_id, body):
    _allow(user.role == "Governance")
    validation.close(db, finding_id, user.name)
    return _status(db, finding_id)


def _create_request(db, user, finding_id, kind, body):
    _require_owner(db, user, finding_id)
    reason, control = body["reason"].strip(), body["control"].strip()
    expires = date.fromisoformat(body["expires"])
    max_days = 365 if kind == "risk" else 90
    if not (reason and control):
        raise ValueError("reason and control are required")
    if not 0 < (expires - date.today()).days <= max_days:
        raise ValueError(f"expiry must be within {max_days} days")
    with db:
        cur = db.execute(
            "INSERT INTO approval_request (finding_id, kind, requester, reason, "
            "control, expires) VALUES (?, ?, ?, ?, ?, ?)",
            (finding_id, kind, user.name, reason, control, expires.isoformat()))
        record(db, finding_id, user.name, f"{kind} requested")
    return {"request_id": cur.lastrowid}


def request_risk(db, user, finding_id, body):
    return _create_request(db, user, finding_id, "risk", body)


def request_exception(db, user, finding_id, body):
    return _create_request(db, user, finding_id, "exception", body)


def approve_request(db, user, request_id, body):
    q = db.execute("SELECT * FROM approval_request WHERE id = ?", (request_id,)).fetchone()
    if q is None:
        raise LookupError("request not found")
    q = dict(q)
    finding = findings.get(db, q["finding_id"])
    critical = finding["severity"] == Severity.CRITICAL
    if q["kind"] == "exception":
        _allow(user.role == "Governance")
    else:
        _allow(user.role == "Committee" or (user.role == "CISO" and critical))
    _allow(user.name not in (q["requester"], finding["assignee"]))

    slot = "ciso" if user.role == "CISO" else "signer"
    q[slot] = user.name
    db.execute(f"UPDATE approval_request SET {slot} = ? WHERE id = ?",
               (user.name, request_id))
    # must come before the early return below
    record(db, q["finding_id"], user.name, f"request {request_id} signed as {user.role}")

    if not q["signer"] or (q["kind"] == "risk" and critical and not q["ciso"]):
        db.commit()
        return {"status": "awaiting second approval"}

    args = (db, q["finding_id"], q["requester"], q["signer"], q["reason"],
            q["control"], date.fromisoformat(q["expires"]))
    if q["kind"] == "risk":
        risk.accept_risk(*args, ciso=q["ciso"])
    else:
        risk.grant_exception(*args)
    with db:
        db.execute("DELETE FROM approval_request WHERE id = ?", (request_id,))
    return {"status": "approved"}