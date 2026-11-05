import src.audit as audit
import src.findings as findings

TABLES = ("evidence", "rescan", "closure", "approval", "audit_log")


def build(db, finding_id) -> dict:
    """Everything recorded about one finding."""
    pack = {"finding": dict(findings.get(db, finding_id))}
    for table in TABLES: 
        rows = db.execute(f"SELECT * FROM {table} WHERE finding_id = ?", (finding_id,))
        pack[table] = [dict(r) for r in rows]
    pack["chain_valid"] = audit.verify(db)
    pack["chain_head"] = audit.head(db)
    return pack