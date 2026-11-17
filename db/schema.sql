CREATE TABLE IF NOT EXISTS severity (id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE);
INSERT OR IGNORE INTO severity VALUES (1,'LOW'), (2,'MEDIUM'), (3,'HIGH'), (4,'CRITICAL');

CREATE TABLE IF NOT EXISTS status (id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE);
INSERT OR IGNORE INTO status VALUES
    (1,'NEW'), (2,'TRIAGED'), (3,'IN_REMEDIATION'), (4,'PENDING_RESCAN'),
    (5,'PENDING_CLOSURE'), (6,'CLOSED'), (7,'RISK_ACCEPTED');

CREATE TABLE IF NOT EXISTS asset (
    id          INTEGER PRIMARY KEY,
    name        TEXT NOT NULL UNIQUE,
    owner       TEXT NOT NULL,
    criticality INTEGER NOT NULL REFERENCES severity(id)
);

CREATE TABLE IF NOT EXISTS findings (
    id          INTEGER PRIMARY KEY,
    asset_id    INTEGER NOT NULL REFERENCES asset(id),
    title       TEXT NOT NULL,
    source      TEXT NOT NULL,
    description TEXT NOT NULL,
    status      INTEGER NOT NULL DEFAULT 1 REFERENCES status(id),
    cvss        REAL CHECK (cvss BETWEEN 0 AND 10),
    severity    INTEGER REFERENCES severity(id),
    discovered  TEXT NOT NULL,
    due         TEXT,
    root_cause  TEXT,
    assignee    TEXT
);

CREATE TABLE IF NOT EXISTS evidence (
    id          INTEGER PRIMARY KEY,
    finding_id  INTEGER NOT NULL REFERENCES findings(id),
    filename    TEXT NOT NULL,
    sha256      TEXT NOT NULL,
    uploaded_by TEXT NOT NULL,
    uploaded_at TEXT NOT NULL
);


CREATE TABLE IF NOT EXISTS rescan (
    id         INTEGER PRIMARY KEY,
    finding_id INTEGER NOT NULL REFERENCES findings(id),
    tester     TEXT NOT NULL,
    passed     INTEGER NOT NULL CHECK (passed IN (0, 1)),
    reference  TEXT NOT NULL,
    tested_at  TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS closure (
    finding_id  INTEGER PRIMARY KEY REFERENCES findings(id),
    approver    TEXT NOT NULL,
    approved_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_log (
    id         INTEGER PRIMARY KEY,
    finding_id INTEGER NOT NULL REFERENCES findings(id),
    actor      TEXT NOT NULL,
    action     TEXT NOT NULL,
    at         TEXT NOT NULL,
    prev_hash  TEXT NOT NULL UNIQUE,
    hash       TEXT NOT NULL
);

CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON audit_log
BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END;

CREATE TRIGGER IF NOT EXISTS audit_no_delete BEFORE DELETE ON audit_log
BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END;

CREATE TABLE IF NOT EXISTS approval (
    id          INTEGER PRIMARY KEY,
    finding_id  INTEGER NOT NULL REFERENCES findings(id),
    kind        TEXT NOT NULL CHECK (kind IN ('risk', 'exception')),
    requester   TEXT NOT NULL,
    approver    TEXT NOT NULL CHECK (approver <> requester),
    reason      TEXT NOT NULL,
    control     TEXT NOT NULL,
    expires     TEXT NOT NULL,
    approved_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS approval_request (
    id         INTEGER PRIMARY KEY,
    finding_id INTEGER NOT NULL REFERENCES findings(id),
    kind       TEXT NOT NULL CHECK (kind IN ('risk', 'exception')),
    requester  TEXT NOT NULL,
    reason     TEXT NOT NULL,
    control    TEXT NOT NULL,
    expires    TEXT NOT NULL,
    signer     TEXT,
    ciso       TEXT
);

CREATE TABLE IF NOT EXISTS scan_ref (
    finding_id  INTEGER PRIMARY KEY REFERENCES findings(id),
    fingerprint TEXT NOT NULL
);