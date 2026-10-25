import sys
import unittest
from datetime import date

from src.db import connect
from src.enums import Severity,Status
from src.findings import add_asset,get,register,triage

class FindingTest(unittest.TestCase):
    def setUp(self):
        self.db = connect()
        self.asset = add_asset(self.db,"portal","abcd", Severity.HIGH)
        self.fid= register(self.db, self.asset,"SQL Injection","VAPT","Login form", date(2026,11,2))

    def tearDown(self):
        self.db.close()

    def test_new_finding(self):
        self.assertEqual(get(self.db, self.fid)["status"], Status.NEW)

    def test_triage_sets_severity_and_due_date(self):
        triage(self.db,self.fid,9.8)
        row= get(self.db,self.fid)
        self.assertEqual(row["severity"],Severity.CRITICAL)
        self.assertEqual(row["due"],"2026-11-09")
        self.assertEqual(row["status"], Status.TRIAGED)

    def test_cannot_triage_twice(self):
        triage(self.db,self.fid,9.8)
        with self.assertRaises(ValueError):
            triage(self.db,self.fid,2.8)

    def test_blank_title_rejected(self):
        with self.assertRaises(ValueError):
            register(self.db,self.asset," ","VAPT","x")

if __name__ == "__main__":
    unittest.main()