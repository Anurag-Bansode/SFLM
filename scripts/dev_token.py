"""
python scripts/dev_token.py NAME ROLE
 """
import sys
import time
from pathlib import Path

import jwt
from cryptography.hazmat.primitives import serialization as s
from cryptography.hazmat.primitives.asymmetric import rsa

folder = Path(".dev")
private, public = folder / "private.pem", folder / "public.pem"
if not private.exists():
    folder.mkdir(exist_ok=True)
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    private.write_bytes(key.private_bytes(
        s.Encoding.PEM, s.PrivateFormat.PKCS8, s.NoEncryption()))
    public.write_bytes(key.public_key().public_bytes(
        s.Encoding.PEM, s.PublicFormat.SubjectPublicKeyInfo))

claims = {"sub": sys.argv[1], "role": sys.argv[2], "iss": "sflm-dev",
          "aud": "sflm", "exp": int(time.time()) + 3600}
print(jwt.encode(claims, private.read_text(), algorithm="RS256"))