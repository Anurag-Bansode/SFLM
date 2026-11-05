import json
import os
import re
import sqlite3
from http.server import BaseHTTPRequestHandler, HTTPServer

import services
from auth import StaticTokenAuth, User
from db import connect
from risk import expire_acceptances

ROUTES = [
    ("POST", r"/assets", services.create_asset),
    ("POST", r"/findings", services.create_finding),
    ("GET", r"/findings", services.list_findings),
    ("POST", r"/findings/(\d+)/triage", services.triage_finding),
    ("POST", r"/findings/(\d+)/assign", services.assign_finding),
    ("POST", r"/findings/(\d+)/evidence", services.upload_evidence),
    ("POST", r"/findings/(\d+)/rescan", services.rescan_finding),
    ("POST", r"/findings/(\d+)/close", services.close_finding),
    ("POST", r"/findings/(\d+)/risk-request", services.request_risk),
    ("POST", r"/findings/(\d+)/exception-request", services.request_exception),
    ("POST", r"/requests/(\d+)/approve", services.approve_request),
    ("GET", r"/reports/executive", services.executive_report),
    ("GET", r"/findings/(\d+)/evidence-pack", services.export_evidence),
]


def route(db, name, role, method, path, body):
    expire_acceptances(db)
    for verb, pattern, handler in ROUTES:
        match = re.fullmatch(pattern, path)
        if match and verb == method:
            return handler(db, User(name, role), *map(int, match.groups()), body)
    raise LookupError("unknown route")


def serve():
    auth = StaticTokenAuth(json.loads(os.environ["SFLM_TOKENS"]))
    db = connect("sflm.db")

    class Handler(BaseHTTPRequestHandler):
        def handle_request(self):
            who = auth.authenticate(self.headers.get("Authorization", ""))
            try:
                if not who:
                    code, out = 401, {"error": "unauthenticated"}
                else:
                    length = int(self.headers.get("Content-Length") or 0)
                    if not 0 <= length <= 10_000_000:
                        raise TypeError("body too large")
                    body = json.loads(self.rfile.read(length) or b"{}")
                    code, out = 200, route(db, *who, self.command, self.path, body)
            except (KeyError, TypeError, AttributeError, json.JSONDecodeError,
                    sqlite3.IntegrityError):
                code, out = 400, {"error": "invalid request"}
            except LookupError as e:
                code, out = 404, {"error": str(e)}
            except PermissionError as e:
                code, out = 403, {"error": str(e)}
            except ValueError as e:
                code, out = 409, {"error": str(e)}
            db.rollback()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps(out).encode())

        do_GET = do_POST = handle_request

    HTTPServer(("127.0.0.1", 8000), Handler).serve_forever()


if __name__ == "__main__":
    serve()