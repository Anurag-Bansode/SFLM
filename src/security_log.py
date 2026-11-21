import json
import logging
import os
from datetime import datetime, timezone
from pathlib import Path

EVENTS = {401: "auth_failed", 403: "access_denied"}
_log = logging.getLogger("sflm.security")
_log.setLevel(logging.INFO)
_log.propagate = False


def _setup():
    path = Path(os.environ.get("SFLM_LOG", "logs/security.log"))
    path.parent.mkdir(parents=True, exist_ok=True)
    _log.addHandler(logging.FileHandler(path, encoding="utf-8"))


def write(status, method, path, ip, user=None):
    """Never pass tokens, bodies or query strings to this function."""
    if not _log.handlers:
        _setup()
    _log.info(json.dumps({
        "app": "sflm", "time": datetime.now(timezone.utc).isoformat(),
        "event": EVENTS.get(status, "request"), "status": status,
        "method": method, "path": path, "srcip": ip,
        "username": user.name if user else "anonymous",
        "role": user.role if user else "none"}))