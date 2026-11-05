import sys
import unittest
from datetime import date, timedelta
from pathlib import Path

import src.services as services
from src.auth import User
from src.db import connect
from src.enums import Status

ACTIONS = {"assets": services.create_asset, "findings": services.create_finding,
           "triage": services.triage_finding, "assign": services.assign_finding,
           "close": services.close_finding, "risk-request": services.request_risk,
           "approve": services.approve_request}


def route(db, name, role, method, path, body):
    parts = path.strip("/").split("/")
    handler = services.list_findings if method == "GET" else ACTIONS[parts[-1]]
    ids = [int(parts[1])] if len(parts) > 1 else []
    return handler(db, User(name, role), *ids,body)

class ApiTest(unittest.TestCase):
    def setUp(self):
        self.db = connect()
        self.call("gov", "Governance", "/assets",
                  name="portal", owner="abcd", criticality="HIGH")
        self.call("qa", "Tester", "/findings", asset_id=1, title="SQLi",
                  source="VAPT", description="Login")
        self.call("gov", "Governance", "/findings/1/triage", cvss=9.8)
        self.call("abcd", "Owner", "/findings/1/assign", assignee="dev", root_cause="SQL")

    def tearDown(self):
        self.db.close()

    def call(self, user, role, path, **body):
        return route(self.db, user, role, "POST", path, body)

    def test_wrong_role_rejected(self):
        with self.assertRaises(PermissionError):
            self.call("aud", "Auditor", "/findings/1/close")

    def test_other_owner_sees_nothing(self):
        self.assertEqual(route(self.db, "ravi", "Owner", "GET", "/findings", {}), [])

    def test_critical_risk_needs_two_approvals(self):
        end = (date.today() + timedelta(days=30)).isoformat()
        self.call("abcd", "Owner", "/findings/1/risk-request",
                  reason="Legacy", control="WAF", expires=end)
        first = self.call("com", "Committee", "/requests/1/approve")
        self.assertEqual(first["status"], "awaiting second approval")
        second = self.call("cis", "CISO", "/requests/1/approve")
        self.assertEqual(second["status"], "approved")
        row = self.db.execute("SELECT status FROM findings").fetchone()
        self.assertEqual(row["status"], Status.RISK_ACCEPTED)

    def test_bad_expiry_rejected(self):
        with self.assertRaises(ValueError):
            self.call("abcd", "Owner", "/findings/1/risk-request",
                      reason="r", control="c", expires="next month")

    def test_first_signature_is_logged(self):
        end = (date.today() + timedelta(days=30)).isoformat()
        self.call("abcd", "Owner", "/findings/1/risk-request",
                  reason="r", control="c", expires=end)
        self.call("com", "Committee", "/requests/1/approve")
        last = self.db.execute(
            "SELECT action FROM audit_log ORDER BY id DESC LIMIT 1").fetchone()
        self.assertIn("signed", last["action"])

if __name__ == "__main__":
    unittest.main()