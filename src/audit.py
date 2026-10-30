import hashlib
import json
from datetime import datetime,timezone

def _digest(*fields) -> str:
    return hashlib.sha256(json.dumps(fields).encode()).hexdigest()

def head(db) -> str:
    row = db.execute("SELECT hash FROM audit_log ORDER BY id DESC LIMIT 1").fetchone()
    return row["hash"] if row else ""

def record(db,finding_id,actor,action) -> None:
    prev,at = head(db), datetime.now(timezone.utc).isoformat()
    db.execute(
        "INSERT INTO audit_log (finding_id, actor, action, at, prev_hash, hash) "
        "VALUES (?, ?, ?, ?, ?, ?)",
        (finding_id, actor, action, at, prev, _digest(prev, finding_id, actor, action, at)))

def verify(db,expected_head=None) -> bool:
    prev= ""
    for r in db.execute("SELECT * FROM audit_log ORDER BY id"):
        expected = _digest(prev,r["finding_id"], r["actor"], r["action"], r["at"])
        if r["prev_hash"]!=prev or r["hash"]!=expected:
            return False
        prev =r["hash"]
    return expected_head is None or prev == expected_head
