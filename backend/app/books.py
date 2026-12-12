"""The three kinds of TAR we keep adding versions to, and where they are stored.

Each kind has a table of owners, which holds the TAR id, and a table with one
row per version. Anchoring works the same way for all of them.
"""

import json
import logging
import sqlite3
from dataclasses import dataclass

from .jcs import canonicalize, checksum


@dataclass(frozen=True)
class Book:
    """Table and column names. They are fixed below and never come from a request."""

    what: str
    owners: str
    entries: str
    key: str
    log_level: int = logging.INFO

    def all(self, conn: sqlite3.Connection, owner: str) -> list[sqlite3.Row]:
        return conn.execute(
            f"SELECT * FROM {self.entries} WHERE {self.key} = ? ORDER BY version", (owner,)
        ).fetchall()

    def last(self, conn: sqlite3.Connection, owner: str) -> sqlite3.Row | None:
        return conn.execute(
            f"SELECT * FROM {self.entries} WHERE {self.key} = ? ORDER BY version DESC LIMIT 1", (owner,)
        ).fetchone()

    def add(self, conn: sqlite3.Connection, owner: str, record: dict) -> None:
        """Save a signed record as the next version. Anchoring happens afterwards."""
        conn.execute(
            f"INSERT INTO {self.entries} ({self.key}, version, record_json, checksum, created_at) VALUES (?,?,?,?,?)",
            (owner, record["seq"], canonicalize(record).decode("utf-8"), checksum(record), record["at"]),
        )


INCIDENTS = Book("Custody", "incidents", "versions", "incident_id")
# A checkpoint every few seconds would fill the log
HOSTS = Book("Checkpoint", "hosts", "checkpoints", "host_id", logging.DEBUG)
LINE_SEALS = Book("Line seal", "line_seals", "line_seal_versions", "incident_id")

# Checkpoints first: they are quick, and silence must not look longer than it was
ALL_BOOKS = (HOSTS, INCIDENTS, LINE_SEALS)


def next_link(last: sqlite3.Row | None) -> tuple[int, str | None]:
    """`seq` and `prevChecksum` of the version that follows this one."""
    return (last["version"] + 1, last["checksum"]) if last else (1, None)


def record_of(row: sqlite3.Row) -> dict:
    return json.loads(row["record_json"])
