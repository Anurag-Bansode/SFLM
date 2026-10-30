import unittest
import sqlite3

from src.audit import head,verify
from src.db import connect
from src.enums import Severity
from src.findings import add_asset,register,triage

class AuditTest(unittest.TestCase):
    def setUp(self):
        self.db = connect()
        asset = add_asset(self.db, "portal", "abcd", Severity.HIGH)
        fid = register(self.db, asset, "SQLi", "VAPT", "Login", actor="gov")
        triage(self.db, fid, 9.8, actor="gov")

    def tearDown(self):
        self.db.close()

    def test_chain_is_valid(self):
        self.assertTrue(verify(self.db))

    def test_log_is_append_only(self):
        with self.assertRaises(sqlite3.IntegrityError):
            self.db.execute("DELETE FROM audit_log")

    def test_edit_is_detected(self):
        self.db.execute("DROP TRIGGER audit_no_update")
        self.db.execute("UPDATE audit_log SET actor = 'x' WHERE id = 1")
        self.assertFalse(verify(self.db))

    def test_deleting_latest_entry_is_detected(self):
        saved = head(self.db)
        self.db.execute("DROP TRIGGER audit_no_delete")
        self.db.execute("DELETE FROM audit_log WHERE id = 2")
        self.assertFalse(verify(self.db, saved))


if __name__ == "__main__":
    unittest.main()