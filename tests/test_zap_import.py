import unittest

from src.db import connect
from src.enums import Severity
from src.findings import add_asset
from src.zap_import import import_report

REPORT = {"site": [{"alerts": [
    {"pluginid": "10038", "alert": "CSP Header Not Set", "riskcode": "2",
     "desc": "<p>No policy</p>", "instances": [{"uri": "http://localhost/a?token=x"}]},
    {"pluginid": "1", "alert": "Info only", "riskcode": "0"}]}]}


class ZapImportTest(unittest.TestCase):
    def setUp(self):
        self.db = connect()
        add_asset(self.db, "shop", "asha", Severity.HIGH)

    def tearDown(self):
        self.db.close()

    def test_import_then_skip_duplicate(self):
        first = import_report(self.db, 1, REPORT, "tester")
        self.assertEqual((len(first["created"]), first["skipped"]), (1, 0))
        again = import_report(self.db, 1, REPORT, "tester")
        self.assertEqual((len(again["created"]), again["skipped"]), (0, 1))

    def test_query_string_removed(self):
        import_report(self.db, 1, REPORT, "tester")
        text = self.db.execute("SELECT description FROM findings").fetchone()[0]
        self.assertNotIn("token", text)

    def test_bad_report_rejected(self):
        with self.assertRaises(ValueError):
            import_report(self.db, 1, {"site": [{}]}, "tester")


if __name__ == "__main__":
    unittest.main()