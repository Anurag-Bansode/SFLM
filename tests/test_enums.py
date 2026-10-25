import sys
import unittest
from pathlib import Path

#sys.path.insert(0, str(Path(__file__).parents[1] / "src"))
from src.db import connect
from src.enums import Severity, Status


class EnumTest(unittest.TestCase):
    def test_enums_match_lookup_tables(self):
        db = connect()
        for table, enum in (("severity", Severity), ("status", Status)):
            rows = dict(db.execute(f"SELECT id, name FROM {table}").fetchall())
            self.assertEqual(rows, {m.value: m.name for m in enum})
        db.close()


if __name__ == "__main__":
    unittest.main()