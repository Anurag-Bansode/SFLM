import sys
import tempfile
import unittest
from pathlib import Path

from src.storage import LocalStore, check_type


class StorageTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.store = LocalStore(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_round_trip(self):
        self.assertEqual(self.store.load(self.store.save(b"proof")), b"proof")

    def test_tampering_is_detected(self):
        digest = self.store.save(b"proof")
        (Path(self.tmp.name) / digest).write_bytes(b"changed")
        with self.assertRaises(ValueError):
            self.store.load(digest)

    def test_missing_file(self):
        with self.assertRaises(LookupError):
            self.store.load("0" * 64)

    def test_disguised_file_rejected(self):
        with self.assertRaises(ValueError):
            check_type("report.pdf", b"MZ not a pdf")


if __name__ == "__main__":
    unittest.main()