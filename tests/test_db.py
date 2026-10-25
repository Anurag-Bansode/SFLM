import sqlite3
import sys
import unittest
from pathlib import Path

from src.db import connect

class SchemaTest(unittest.TestCase):
    def setUp(self):
        self.db = connect()


    def tearDown(self):
        self.db.close()

    def test_finding_needs_a_real_asset(self):
        with self.assertRaises(sqlite3.IntegrityError):
            self.db.execute("INSERT INTO findings (asset_id,title,source, description, discovered) VALUES (99,'SQLi','VAPT','x','2026-12-21')")

    def test_criticality_must_exist(self):
        with self.assertRaises(sqlite3.IntegrityError):
            self.db.execute("INSERT INTO asset (name, owner, criticality) VALUES ('api', 'asha', '99')")

if __name__ == "__main__":
    unittest.main()