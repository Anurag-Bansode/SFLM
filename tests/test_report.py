import sys
import unittest
from datetime import date
from pathlib import Path

from src.db import connect
from src.enums import Severity
from src.findings import add_asset, register, triage
from src.reports import executive_summary, render_html


class ReportTest(unittest.TestCase):
    def setUp(self):
        self.db = connect()
        asset = add_asset(self.db, "portal", "asha", Severity.HIGH)
        fid = register(self.db, asset, "<script>", "VAPT", "x", date(2026, 1, 1))
        triage(self.db, fid, 9.8)

    def tearDown(self):
        self.db.close()

    def test_overdue_is_counted(self):
        summary = executive_summary(self.db, date(2026, 2, 1))
        self.assertEqual(summary["overdue"], 1)
        self.assertEqual(summary["open_critical_high"], 1)

    def test_due_today_is_not_overdue(self):
        self.assertEqual(executive_summary(self.db, date(2026, 1, 8))["overdue"], 0)

    def test_titles_are_escaped(self):
        page = render_html(executive_summary(self.db))
        self.assertNotIn("<script>", page)


if __name__ == "__main__":
    unittest.main()