import unittest

from src.db import connect
from src.enums import Severity,Status
from src.findings import add_asset,get,register,triage
from src.remediation import assign, submit_evidence
from src.validation import close,rescan


class ValidationTest(unittest.TestCase):
    def setUp(self):
        self.db = connect()
        asset = add_asset(self.db, "portal", "abcd", Severity.HIGH)
        self.fid = register(self.db, asset, "SQL injection", "VAPT", "Login form")
        triage(self.db, self.fid, 9.8)
        assign(self.db, self.fid, "dev", "String concatenation")
        submit_evidence(self.db, self.fid, "dev", "fix.txt", b"diff")

    def tearDown(self):
        self.db.close()

    def status(self):
        return get(self.db, self.fid)["status"]

    def test_failed_rescan_reopens(self):
        rescan(self.db, self.fid, "tester", False, "RS-1")
        self.assertEqual(self.status(), Status.IN_REMEDIATION)

    def test_pass_then_close(self):
        rescan(self.db, self.fid, "tester", True, "RS-2")
        close(self.db, self.fid, "governance")
        self.assertEqual(self.status(), Status.CLOSED)

    def test_cannot_close_without_rescan(self):
        with self.assertRaises(ValueError):
            close(self.db, self.fid, "governance")

    def test_segregation_of_duties(self):
        with self.assertRaises(PermissionError):
            rescan(self.db, self.fid, "dev", True, "RS-3")
        rescan(self.db, self.fid, "tester", True, "RS-3")
        for person in ("dev", "tester"):
            with self.assertRaises(PermissionError):
                close(self.db, self.fid, person)


if __name__ == "__main__":
    unittest.main()