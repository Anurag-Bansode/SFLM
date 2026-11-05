import unittest

import src.evidence_pack as evidence_pack
from src.db import connect
from src.enums import Severity
from src.findings import add_asset, register, triage


class EvidencePackTest(unittest.TestCase):
    def setUp(self):
        self.db = connect()
        asset = add_asset(self.db, "portal", "asha", Severity.HIGH)
        self.fid = register(self.db, asset, "SQLi", "VAPT", "Login")
        triage(self.db, self.fid, 9.8)

    def tearDown(self):
        self.db.close()

    def test_contains_history(self):
        pack = evidence_pack.build(self.db, self.fid)
        self.assertEqual(len(pack["audit_log"]), 2)
        self.assertTrue(pack["chain_valid"])

    def test_unknown_finding(self):
        with self.assertRaises(LookupError):
            evidence_pack.build(self.db, 99)


if __name__ == "__main__":
    unittest.main()