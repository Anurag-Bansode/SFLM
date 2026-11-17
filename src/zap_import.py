import hashlib
import html
import re
from urllib.parse import urlsplit

from src.enums import Status
from src.findings import register


def _plain(markup: str) -> str:
    return html.unescape(re.sub(r"<[^>]+>", " ", markup)).strip()


def _parse(report: dict) -> list[dict]:
    try:
        alerts = {}
        for site in report["site"]:
            for alert in site["alerts"]:
                if int(alert["riskcode"]) == 0:  # informational
                    continue
                item = alerts.setdefault(str(alert["pluginid"]), {
                    "title": str(alert["alert"])[:200],
                    "detail": _plain(alert.get("desc", "")),
                    "urls": set()})
                for hit in alert.get("instances", []):
                    url = urlsplit(hit["uri"])
                    item["urls"].add(f"{url.scheme}://{url.netloc}{url.path}")
        return [{"plugin": key, **value} for key, value in alerts.items()]
    except (KeyError, TypeError, AttributeError, ValueError):
        raise ValueError("not a valid ZAP JSON report") from None


def import_report(db, asset_id: int, report: dict, actor: str) -> dict:
    created, skipped = [], 0
    for alert in _parse(report):
        fingerprint = hashlib.sha256(f"{asset_id}|zap|{alert['plugin']}".encode()).hexdigest()
        exists = db.execute(
            "SELECT 1 FROM scan_ref r JOIN findings f ON f.id = r.finding_id "
            "WHERE r.fingerprint = ? AND f.status != ?",
            (fingerprint, Status.CLOSED)).fetchone()
        if exists:
            skipped += 1
            continue
        text = "\n".join([alert["detail"], *sorted(alert["urls"])[:20]]).strip()
        finding_id = register(db, asset_id, alert["title"], "OWASP ZAP",
                              text[:5000] or alert["title"], actor=actor)
        with db:
            db.execute("INSERT INTO scan_ref VALUES (?, ?)", (finding_id, fingerprint))
        created.append(finding_id)
    return {"created": created, "skipped": skipped}