"""Runs finding F-001 end to end on demo data and saves its evidence pack."""
import json
import sqlite3
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).parents[1]
sys.path.insert(0, str(ROOT))

import src.evidence_pack as evidence_pack
from src.db import connect
from src.enums import Severity
from src.findings import add_asset, register, triage
from src.remediation import assign, submit_evidence
from src.storage import LocalStore
from src.validation import close, rescan

PAYLOAD = "' OR '1'='1"


def injection_test() -> tuple[int, int]:
    """Rows leaked by the vulnerable query and by the fixed one."""
    demo = sqlite3.connect(":memory:")
    demo.executescript("CREATE TABLE users(name TEXT);"
                       "INSERT INTO users VALUES ('asha'), ('ravi');")
    before = demo.execute(f"SELECT name FROM users WHERE name = '{PAYLOAD}'").fetchall()
    after = demo.execute("SELECT name FROM users WHERE name = ?", (PAYLOAD,)).fetchall()
    demo.close()
    return len(before), len(after)


def main():
    before, after = injection_test()
    if before == 0 or after != 0:
        raise SystemExit("proof failed, finding stays open")

    out = ROOT / "samples" / "F-001"
    out.mkdir(parents=True, exist_ok=True)
    proof = (f"Run at: {datetime.now(timezone.utc).isoformat()}\n"
             f"Payload: {PAYLOAD}\n"
             f"Concatenated query returned {before} rows (vulnerable)\n"
             f"Parameterised query returned {after} rows (fixed)\n").encode()
    (out / "proof.log").write_bytes(proof)

    db = connect()
    asset = add_asset(db, "Customer portal", "asha", Severity.CRITICAL)
    fid = register(db, asset, "SQL injection", "VAPT",
                   "Login query built by string concatenation", actor="tester")
    triage(db, fid, 9.8, actor="governance")
    assign(db, fid, "developer", "User input concatenated into SQL", actor="asha")
    submit_evidence(db, fid, "developer", "proof.log", proof, LocalStore(out / "store"))

    _, leaked = injection_test()  # independent retest
    rescan(db, fid, "tester", leaked == 0, "RS-001")
    close(db, fid, "governance")

    pack = evidence_pack.build(db, fid)
    (out / "evidence-pack.json").write_text(json.dumps(pack, indent=2), encoding="utf-8")
    db.close()
    print("closed; chain head:", pack["chain_head"])


if __name__ == "__main__":
    main()