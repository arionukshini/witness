"""An insider at NorthPeak IT rewrites the evidence and covers it up.

They have full rights on the backend's files and database. They replace the
attacker's address with one that belongs to the client, so the client gets the
blame. Then they fix the hash in the evidence table, in the latest custody
record and in its checksum, so our own database looks perfectly consistent.
Only the blockchain still knows what was sealed.

Usage: python demo/insider_tamper.py [INCIDENT] [--file auth.log]
Without an incident, the newest one is used.
"""

import argparse
import hashlib
import json
import sqlite3
from contextlib import closing

from common import ATTACKER_IP, DATA_DIR

CLIENT_IP = "10.0.0.32"  # mira, who works at the client


def canonical(record: dict) -> bytes:
    """The same canonical JSON the backend stores."""
    return json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def short(digest: str) -> str:
    return f"{digest[:8]}...{digest[-8:]}"


def tamper(conn: sqlite3.Connection, incident_id: str | None, file_name: str) -> None:
    if incident_id is None:
        newest = conn.execute("SELECT incident_id FROM incidents ORDER BY created_at DESC, incident_id DESC").fetchone()
        if newest is None:
            raise SystemExit("There is no incident yet. Start the agent and run demo/attack.py first.")
        incident_id = newest["incident_id"]
    latest = conn.execute(
        "SELECT version, record_json FROM versions WHERE incident_id = ? ORDER BY version DESC", (incident_id,)
    ).fetchone()
    if latest is None:
        raise SystemExit(f"There is no incident {incident_id}.")
    record = json.loads(latest["record_json"])

    changed = 0
    copies = conn.execute(
        "SELECT evidence_id, sha256, stored_path FROM evidence WHERE incident_id = ? AND name = ? ORDER BY evidence_id",
        (incident_id, file_name),
    ).fetchall()
    for copy in copies:
        path = DATA_DIR / copy["stored_path"]
        before = path.read_bytes()
        after = before.replace(ATTACKER_IP.encode(), CLIENT_IP.encode())
        if after == before:
            continue
        digest = hashlib.sha256(after).hexdigest()
        path.write_bytes(after)
        conn.execute(
            "UPDATE evidence SET sha256 = ?, size = ? WHERE incident_id = ? AND evidence_id = ?",
            (digest, len(after), incident_id, copy["evidence_id"]),
        )
        for entry in record["evidence"]:
            if entry["evidenceId"] == copy["evidence_id"]:
                entry.update(sha256=digest, size=len(after))
        changed += 1
        print(f"  {copy['evidence_id']} {file_name}: {before.count(ATTACKER_IP.encode())} lines now blame {CLIENT_IP}, not {ATTACKER_IP}")
        print(f"    hash in the database: {short(copy['sha256'])} -> {short(digest)}")
    if not changed:
        raise SystemExit(f"No copy of {file_name} in {incident_id} mentions {ATTACKER_IP}. Nothing was changed.")

    text = canonical(record)
    conn.execute(
        "UPDATE versions SET record_json = ?, checksum = ? WHERE incident_id = ? AND version = ?",
        (text.decode("utf-8"), "0x" + hashlib.sha256(text).hexdigest(), incident_id, latest["version"]),
    )
    print(f"  custody record v{latest['version']}: rewritten to match, checksum included")
    print(f"Our database now says that {CLIENT_IP} attacked srv01. Nothing in it looks wrong.")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("incident", nargs="?", help="for example INC-2026-0001 (default: the newest)")
    parser.add_argument("--file", default="auth.log", help="evidence file to change (default: auth.log)")
    args = parser.parse_args()
    database = DATA_DIR / "witness.db"
    if not database.is_file():
        raise SystemExit(f"{database} does not exist. Start the backend first.")
    with closing(sqlite3.connect(database, timeout=10)) as conn, conn:
        conn.row_factory = sqlite3.Row
        tamper(conn, args.incident, args.file)


if __name__ == "__main__":
    main()
