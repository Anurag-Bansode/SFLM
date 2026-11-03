from typing import NamedTuple, Protocol


class User(NamedTuple):
    name: str
    role: str


class Authenticator(Protocol):
    def authenticate(self, header: str) -> User | None: ...


class StaticTokenAuth:

    def __init__(self, tokens: dict):
        self._tokens = tokens

    def authenticate(self, header: str) -> User | None:
        entry = self._tokens.get(header.removeprefix("Bearer "))
        return User(*entry) if entry else None