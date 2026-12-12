"""SQLite storage. Table and column names are fixed by contract sections 11 and 16."""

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

-- The recorder: one TAR per watched server, one version per checkpoint
CREATE TABLE IF NOT EXISTS hosts (
    host_id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL,
    hostname TEXT NOT NULL,
    tar_id TEXT,
    interval_s INTEGER NOT NULL,
    last_seen REAL NOT NULL,
    recording INTEGER NOT NULL DEFAULT 1, -- 0 after a planned stop
    incident_id TEXT,                     -- what the agent is sealing into
    silence_incident TEXT,                -- where the current silence was reported
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS checkpoints (
    host_id TEXT NOT NULL,
    version INTEGER NOT NULL,
    record_json TEXT NOT NULL,
    checksum TEXT NOT NULL,
    anchored INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    registry_version INTEGER,
    submitted_at REAL,
    PRIMARY KEY (host_id, version)
);

-- Redaction: one TAR per incident that commits to every line of the evidence
CREATE TABLE IF NOT EXISTS line_seals (
    incident_id TEXT PRIMARY KEY,
    tar_id TEXT
);
CREATE TABLE IF NOT EXISTS line_seal_versions (
    incident_id TEXT NOT NULL,
    version INTEGER NOT NULL,
    record_json TEXT NOT NULL,
    checksum TEXT NOT NULL,
    anchored INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    registry_version INTEGER,
    submitted_at REAL,
    PRIMARY KEY (incident_id, version)
);
CREATE TABLE IF NOT EXISTS line_keys (
    incident_id TEXT NOT NULL,
    evidence_id TEXT NOT NULL,
    secret TEXT NOT NULL,
    PRIMARY KEY (incident_id, evidence_id)
);

-- Threat exchange: what BCBCTI's collection holds, and what we found out about it
CREATE TABLE IF NOT EXISTS threats (
    stix_id TEXT NOT NULL,
    modified TEXT NOT NULL,
    object_json TEXT NOT NULL,
    added_at TEXT NOT NULL,
    tar_id TEXT NOT NULL,
    tar_version INTEGER NOT NULL,
    checks_json TEXT NOT NULL,
    PRIMARY KEY (stix_id, modified)
);
CREATE TABLE IF NOT EXISTS sightings (
    stix_id TEXT PRIMARY KEY,
    threat_id TEXT NOT NULL,
    org_id TEXT NOT NULL,
    hostname TEXT NOT NULL,
    line TEXT NOT NULL,
    action TEXT NOT NULL,
    seen_at TEXT NOT NULL,
    object_json TEXT NOT NULL,
    submitted INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS markers (
    name TEXT PRIMARY KEY,
    value TEXT NOT NULL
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
