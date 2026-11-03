"""Fictional demo data. Writes demo.db and dashboard.html."""
from datetime import date, timedelta
from pathlib import Path

import findings
import remediation
import reports
import validation
from db import connect
from enums import Severity

SAMPLES = [  # title, CVSS, days ago, stage
    ("SQL injection", 9.8, 3, "closed"),
    ("Host header injection", 5.4, 20, "open"),
    ("CSP misconfiguration", 4.7, 15, "rescan"),
    ("Open redirect", 6.1, 61, "open"),
    ("KYC validation bypass", 7.1, 10, "open"),
]

Path("demo.db").unlink(missing_ok=True)
db = connect("demo.db")
asset = findings.add_asset(db, "Customer portal", "asha", Severity.CRITICAL)

for title, cvss, age, stage in SAMPLES:
    fid = findings.register(db, asset, title, "VAPT", title,
                            date.today() - timedelta(days=age))
    findings.triage(db, fid, cvss)
    remediation.assign(db, fid, "dev", "See root cause analysis")
    if stage != "open":
        remediation.submit_evidence(db, fid, "dev", "fix.txt", b"sample")
    if stage == "closed":
        validation.rescan(db, fid, "tester", True, "RS-101")
        validation.close(db, fid, "gov")

Path("dashboard.html").write_text(
    reports.render_html(reports.executive_summary(db)), encoding="utf-8")
db.close()
print("wrote dashboard.html")