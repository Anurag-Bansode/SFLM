import hashlib
import os
import tempfile
from pathlib import Path
from typing import Protocol


class EvidenceStore(Protocol):
    def save(self, content: bytes) -> str: ...
    def load(self, digest: str) -> bytes: ...


class LocalStore:
    """Files are named by their SHA-256, never by user input."""

    def __init__(self, folder):
        self._folder = Path(folder)
        self._folder.mkdir(parents=True, exist_ok=True)

    def save(self, content: bytes) -> str:
        digest = hashlib.sha256(content).hexdigest()
        fd, temp = tempfile.mkstemp(dir=self._folder)
        with os.fdopen(fd, "wb") as file:
            file.write(content)
        os.replace(temp, self._folder / digest)  # no half-written files
        return digest

    def load(self, digest: str) -> bytes:
        try:
            content = (self._folder / digest).read_bytes()
        except FileNotFoundError:
            raise LookupError("evidence file not found") from None
        if hashlib.sha256(content).hexdigest() != digest:
            raise ValueError("evidence file failed its integrity check")
        return content


def check_type(filename: str, content: bytes) -> None:
    """Basic check that the content matches the extension. Not a malware scan."""
    suffix = Path(filename).suffix.lower()
    magic = {".pdf": b"%PDF-", ".png": b"\x89PNG\r\n\x1a\n"}
    if suffix in magic:
        valid = content.startswith(magic[suffix])
    elif suffix in (".txt", ".log"):
        try:
            valid = "\x00" not in content.decode("utf-8")
        except UnicodeDecodeError:
            valid = False
    else:
        valid = False
    if not valid:
        raise ValueError("file content does not match an allowed type")