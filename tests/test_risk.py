import unittest
from datetime import date,timedelta

from src.db import connect
from src.findings import add_asset,get,register,triage
from src.remediation import assign
from src.enums import Severity,Status
from src.risk import accept_risk,effective_due,expire_acceptances,grant_exception


def in_days(n):
    return date.today() + timedelta(days=n)
class RiskTest(unittest.TestCase):
    def setUp(self):
        self.db = connect()
        asset = add_asset(self.db, "portal", "abcd", Severity.HIGH)
        self.fid = register(self.db, asset, "SQLi", "VAPT", "Login")
        triage(self.db, self.fid, 9.8)
        assign(self.db, self.fid, "dev", "String concatenation")

    def tearDown(self):
        self.db.close()

    def accept(self, ciso="ciso"):
        accept_risk(self.db, self.fid, "abcd", "committee", "Legacy system",
                    "WAF rule", in_days(30), ciso)

    def test_critical_needs_ciso(self):
        with self.assertRaises(PermissionError):
            self.accept(ciso=None)

    def test_acceptance_expires(self):
        self.accept()
        self.assertEqual(expire_acceptances(self.db, in_days(30)), 0)
        self.assertEqual(expire_acceptances(self.db, in_days(31)), 1)
        self.assertEqual(get(self.db, self.fid)["status"], Status.TRIAGED)

    def test_exception_extends_due_date_only(self):
        grant_exception(self.db, self.fid, "abcd", "governance", "Release freeze",
                        "WAF rule", in_days(30))
        self.assertEqual(effective_due(self.db, self.fid), in_days(30).isoformat())
        self.assertEqual(get(self.db, self.fid)["status"], Status.IN_REMEDIATION)

    def test_exception_limited_to_90_days(self):
        with self.assertRaises(ValueError):
            grant_exception(self.db, self.fid, "abcd", "governance", "r", "c", in_days(91))

    def test_assignee_cannot_approve(self):
        with self.assertRaises(PermissionError):
            grant_exception(self.db, self.fid, "abcd", "dev", "r", "c", in_days(30))

if __name__ == "__main__":
    unittest.TestCase