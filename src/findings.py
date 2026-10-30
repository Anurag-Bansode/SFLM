from datetime import date
from src.enums import Severity,Status
from src.severity import due_date,severity
from src.audit import record


def add_asset(db,name,owner,criticality:Severity) -> int:
    with db:
        cur= db.execute("INSERT INTO asset (name,owner,criticality) VALUES (?,?,?)",(name,owner,criticality))
        return cur.lastrowid

def register(db,asset_id,title,source,description,discovered=None,actor="system") -> int:
    if not all(text.strip() for text in (title,source,description)):
        raise ValueError("title,source and description are required")
    discovered= discovered or date.today()
    with db:
        cur= db.execute("INSERT INTO findings (asset_id,title,source,description,discovered) VALUES(?,?,?,?,?)",(asset_id,title,source,description,discovered.isoformat()))
        record(db,cur.lastrowid,actor,"registered")
    return cur.lastrowid

def get(db,finding_id):
    row= db.execute("SELECT * from findings where id=?",(finding_id,)).fetchone()
    if row is None:
        raise LookupError(f"finding {finding_id} not found")
    return row

def triage(db,finding_id,cvss:float,actor="system") -> None:
    finding= get(db,finding_id)
    if finding["status"] != Status.NEW:
        raise ValueError("only NEW Findings can be triaged")

    level= Severity[severity(cvss).upper()]
    due= due_date(date.fromisoformat(finding["discovered"]),cvss)

    with db:
        db.execute("UPDATE findings SET cvss = ?, severity = ?, due = ?, status = ? WHERE id = ?",
            (cvss, level, due.isoformat(), Status.TRIAGED, finding_id))
        record(db,finding_id,actor,f"triaged cvss={cvss}")

