"""Redacted copies: hide some lines of a log and still prove all the others.

When evidence is sealed, every line gets its own secret salt and a leaf hash:

    salt = first 16 bytes of HMAC-SHA256(secret of this file, line number)
    leaf = SHA-256(salt + line)
    root = SHA-256(all leaves, one after the other)

The root goes into a TAR of its own. A redacted copy gives the salt and text of
a line that is shown, and only the leaf of a line that is hidden. The receiver
computes the root again and compares it with the blockchain.

Custody records are not part of a redacted copy on purpose. They hold the hash
of the whole file, and with that hash and all other lines, somebody could try
out names until one fits. The salt stops the same trick on a single line.
"""

import hashlib
import hmac
import re
import sqlite3

from .books import LINE_SEALS, next_link, record_of
from .clock import now_iso
from .jcs import sha256_hex

MAX_LINES = 20_000

PERSONAL_DATA = [  # the first one that fits names the line
    ("patient data", re.compile(r"\b(patient|pacient)\w*", re.IGNORECASE)),
    ("e-mail address", re.compile(r"[\w.+-]+@[\w-]+\.[\w.-]+")),
    ("phone number", re.compile(r"\+383[\s/-]?\d{2}[\s/-]?\d{3}[\s/-]?\d{3}\b|\b04[3-9][\s/-]?\d{3}[\s/-]?\d{3}\b")),
    ("personal number", re.compile(r"\bpersonal[ _-]?(no|nr|num|number|id)\b", re.IGNORECASE)),
]


def split_lines(content: bytes) -> list[bytes] | None:
    """The lines of a text file. Joined with line feeds they give the exact file again."""
    if not content or content.count(b"\n") >= MAX_LINES or b"\0" in content:
        return None
    try:
        content.decode("utf-8")
    except UnicodeDecodeError:
        return None
    return content.split(b"\n")


def salt_of(secret: bytes, index: int) -> bytes:
    return hmac.new(secret, str(index).encode(), hashlib.sha256).digest()[:16]


def leaf_of(salt: bytes, line: bytes) -> bytes:
    return hashlib.sha256(salt + line).digest()


def root_of(secret: bytes, lines: list[bytes]) -> str:
    return sha256_hex(b"".join(leaf_of(salt_of(secret, i), line) for i, line in enumerate(lines)))


def personal_data_in(line: str) -> str | None:
    """A suggestion for the person who redacts. It does not claim to find everything."""
    return next((what for what, pattern in PERSONAL_DATA if pattern.search(line)), None)


def redact(secret: bytes, lines: list[bytes], hide: set[int]) -> list[dict]:
    """Line numbers start at 1."""
    entries = []
    for index, line in enumerate(lines):
        salt = salt_of(secret, index)
        if index + 1 in hide:
            entries.append({"leaf": leaf_of(salt, line).hex()})
        else:
            entries.append({"salt": salt.hex(), "text": line.decode("utf-8")})
    return entries


def readable(lines: list[bytes], hide: set[int], by: str) -> bytes:
    """The same copy as plain text, for people."""
    note = f"[hidden by {by}]".encode()
    return b"\n".join(note if index in hide else line for index, line in enumerate(lines, start=1))


def new_line_seal(
    conn: sqlite3.Connection, incident_id: str, org: dict, profile_tar: str, sealed: list[dict]
) -> dict | None:
    """The unsigned next line seal. Like the evidence list, its file list is cumulative."""
    if not sealed:
        return None
    conn.execute("INSERT OR IGNORE INTO line_seals (incident_id) VALUES (?)", (incident_id,))
    last = LINE_SEALS.last(conn, incident_id)
    seq, previous = next_link(last)
    return {
        "@context": profile_tar,
        "type": "WitnessLineSeal",
        "schema": 1,
        "incidentId": incident_id,
        "seq": seq,
        "at": now_iso(),
        "actor": {"orgId": org["org_id"], "orgTar": org["tar_id"], "by": "witness-backend"},
        "files": (record_of(last)["files"] if last else []) + sealed,
        "prevChecksum": previous,
    }
