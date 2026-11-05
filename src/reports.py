from datetime import date
from html import escape

from src.enums import Severity, Status
from src.risk import effective_due

DONE = (Status.CLOSED, Status.RISK_ACCEPTED)
SERIOUS = (Severity.HIGH, Severity.CRITICAL)


def executive_summary(db, today=None) -> dict:
    today = (today or date.today()).isoformat()
    rows = db.execute("SELECT * FROM findings ORDER BY cvss DESC").fetchall()
    findings, on_time = [], []

    for r in rows:
        due = effective_due(db, r["id"])
        if r["status"] == Status.CLOSED and r["severity"] in SERIOUS:
            closed_at = db.execute("SELECT approved_at FROM closure WHERE finding_id = ?",
                                   (r["id"],)).fetchone()[0]
            on_time.append(closed_at[:10] <= due)
        findings.append({
            "id": r["id"],
            "title": r["title"],
            "severity": Severity(r["severity"]).name if r["severity"] else "-",
            "status": Status(r["status"]).name,
            "due": due or "-",
            "overdue": bool(due) and r["status"] not in DONE and due < today,
        })

    live = [r for r in rows if r["status"] not in DONE]
    return {
        "total": len(rows),
        "open": len(live),
        "overdue": sum(f["overdue"] for f in findings),
        "open_critical_high": sum(r["severity"] in SERIOUS for r in live),
        "sla_percent": round(100 * sum(on_time) / len(on_time)) if on_time else None,
        "findings": findings,
    }


def render_html(summary: dict) -> str:
    cards = "".join(
        f"<div><b>{'n/a' if value is None else value}</b><br>{key.replace('_', ' ')}</div>"
        for key, value in summary.items() if key != "findings")
    rows = "".join(
        "<tr>" + "".join(f"<td>{escape(str(v))}</td>" for v in f.values()) + "</tr>"
        for f in summary["findings"])
    return f"""<!doctype html><meta charset="utf-8"><title>Executive dashboard</title>
<style>body{{font-family:system-ui;margin:2rem}} .cards{{display:flex;flex-wrap:wrap;gap:1rem}}
.cards div,td,th{{border:1px solid #999;padding:.6rem}}
table{{border-collapse:collapse;margin-top:1rem}}</style>
<h1>Security findings</h1><div class="cards">{cards}</div>
<table><tr><th>ID<th>Finding<th>Severity<th>Status<th>Due<th>Overdue</tr>{rows}</table>"""