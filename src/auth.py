from typing import NamedTuple, Protocol

import jwt

ROLES = {"Governance", "Tester", "Owner", "Developer", "Auditor", "Committee", "CISO"}


class User(NamedTuple):
    name: str
    role: str


class Authenticator(Protocol):
    def authenticate(self, token: str) -> User | None: ...


class JwtAuth:
    def __init__(self, key_for, issuer: str, audience: str):
        self._key_for, self._issuer, self._audience = key_for, issuer, audience

    def authenticate(self, token: str) -> User | None:
        try:
            claims = jwt.decode(
                token, self._key_for(token), algorithms=["RS256"],
                issuer=self._issuer, audience=self._audience,
                options={"require": ["exp", "iss", "aud", "sub"]})
        except jwt.PyJWTError:
            return None
        role = claims.get("role")
        if not isinstance(role, str) or role not in ROLES:
            return None
        return User(claims["sub"], role)