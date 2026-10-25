import sys
import unittest
from datetime import date
from pathlib import Path

#sys.path.insert(0, str(Path(__file__).parents[1] /"src"))
from src.severity import due_date,severity

class SeverityTest(unittest.TestCase):
    def test_band_edges(self):
        self.assertEqual(severity(9.0),"Critical")
        self.assertEqual(severity(8.9),"High")
        self.assertEqual(severity(6.0),"Medium")
        self.assertEqual(severity(4.0),"Medium")
        self.assertEqual(severity(3.9),"Low")

    def test_invalid_score(self):
        with self.assertRaises(ValueError):
            severity(11)

    def test_due_date(self):
        self.assertEqual(due_date(date(2026,10,2),9.8), date(2026,10,9))


if __name__ == "__main__":
    unittest.main()