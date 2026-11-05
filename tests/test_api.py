import sys
import tempfile
import time
import unittest
from pathlib import Path

import jwt
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient

from src.api import create_app
from src.auth import JwtAuth

KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
ASSET = {"name": "portal", "owner": "asha", "criticality": "HIGH"}


def bearer(role, ttl=60):
    claims = {"sub": "u1", "role": role, "iss": "test", "aud": "sflm",
              "exp": int(time.time()) + ttl}
    return {"Authorization": "Bearer " + jwt.encode(claims, KEY, algorithm="RS256")}


class ApiTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        auth = JwtAuth(lambda token: KEY.public_key(), "test", "sflm")
        app = create_app(auth, f"{self.tmp.name}/t.db", ["testserver"])
        self.client = TestClient(app)

    def tearDown(self):
        self.tmp.cleanup()

    def post(self, role="Governance", body=ASSET, **kw):
        return self.client.post("/assets", json=body, headers=bearer(role, **kw))

    def test_allowed(self):
        response = self.post()
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.headers["x-content-type-options"], "nosniff")

    def test_no_or_expired_token(self):
        self.assertEqual(self.client.get("/findings").status_code, 401)
        self.assertEqual(self.post(ttl=-10).status_code, 401)

    def test_wrong_role(self):
        self.assertEqual(self.post("Auditor").status_code, 403)

    def test_unknown_field(self):
        self.assertEqual(self.post(body={**ASSET, "admin": True}).status_code, 422)

    def test_forged_host(self):
        response = self.client.get("/findings", headers={"Host": "evil.example"})
        self.assertEqual(response.status_code, 400)

    def test_docs_off_by_default(self):
        self.assertEqual(self.client.get("/docs").status_code, 404)


if __name__ == "__main__":
    unittest.main()