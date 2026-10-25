import sqlite3
from pathlib import Path

SCHEMA = Path(__file__).parents[1]/"db"/"schema.sql"

def connect(path:str = ":memory:") -> sqlite3.Connection:
    conn = sqlite3.connect(path)
    conn.row_factory= sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.executescript(SCHEMA.read_text())
    return conn