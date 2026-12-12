"""SQLite storage. Table and column names are fixed by contract section 11."""

import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS profiles (
    name TEXT PRIMARY KEY,
    tar_id TEXT NOT NULL,
    checksum TEXT NOT NULL,
    record_json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS orgs (
    org_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    role TEXT NOT NULL,
    public_key TEXT NOT NULL,
    tar_id TEXT,
    tar_checksum TEXT,
    record_json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS incidents (
    incident_id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    description TEXT NOT NULL,
    status TEXT NOT NULL,
    tar_id TEXT,
    holder TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS versions (
    incident_id TEXT NOT NULL,
    version INTEGER NOT NULL,
    record_json TEXT NOT NULL,
    checksum TEXT NOT NULL,
    anchored INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    -- The Registry's own number for this version. It runs ahead of ours if the
    -- Registry ever counted a version that never reached the chain.
    registry_version INTEGER,
    submitted_at REAL,
    PRIMARY KEY (incident_id, version)
);
CREATE TABLE IF NOT EXISTS evidence (
    evidence_id TEXT NOT NULL,
    incident_id TEXT NOT NULL,
    name TEXT NOT NULL,
    source TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    size INTEGER NOT NULL,
    stored_path TEXT NOT NULL,
    collected_at TEXT NOT NULL,
    collected_by TEXT NOT NULL,
    -- Evidence ids restart at EV-0001 in every incident
    PRIMARY KEY (incident_id, evidence_id)
);
CREATE TABLE IF NOT EXISTS source_state (
    incident_id TEXT NOT NULL,
    source TEXT NOT NULL,
    current_sha256 TEXT,
    current_size INTEGER,
    reported_at TEXT,
    drift_path TEXT,
    append_only INTEGER NOT NULL DEFAULT 1,
    PRIMARY KEY (incident_id, source)
);
"""


class Database:
    def __init__(self, path: Path):
        self.path = path

    def create(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.open() as conn:
            conn.executescript(SCHEMA)

    @contextmanager
    def open(self) -> Iterator[sqlite3.Connection]:
        """One short transaction: commits on success, rolls back on error."""
        conn = sqlite3.connect(self.path, timeout=10)
        conn.row_factory = sqlite3.Row
        try:
            with conn:
                yield conn
        finally:
            conn.close()
