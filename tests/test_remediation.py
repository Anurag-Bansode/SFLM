from typing import Any
import unittest

from src.db import connect
from src.enums import Severity,Status
from src.findings import add_asset,get,register,triage
from src.remediation import assign,submit_evidence


class RemediationTest(unittest.TestCase):
    def setUp(self) -> None:
        self.db= connect()
        asset= add_asset(self.db,"portal","abcd",Severity.HIGH)
        self.fid = register(self.db, asset,"SQL Injection","VAPT","Login form")
        triage(self.db,self.fid,9.8)

    def tearDown(self):
        self.db.close()

    def test_root_cause_required(self):
        with self.assertRaises(ValueError):
            assign(self.db,self.fid,"dev"," ")

    def test_evidence_moves_to_pending_rescan(self):
        assign(self.db,self.fid,"dev","String Concatenation in SQL")
        digest= submit_evidence(self.db,self.fid,"dev","fix.txt",b"diff")
        self.assertEqual(len(digest),64)
        self.assertEqual(get(self.db,self.fid)["status"],Status.PENDING_RESCAN)

    def test_only_assignee_can_submit(self):
        assign(self.db,self.fid,"dev","cause")
        with self.assertRaises(PermissionError):
            submit_evidence(self.db,self.fid,"intruder","fix.txt",b"diff")

    def test_no_evidence_before_assignment(self):
        with self.assertRaises(ValueError):
            submit_evidence(self.db,self.fid,"dev","fix.txt",b"diff")


if __name__ =="__main__":
    unittest.main()