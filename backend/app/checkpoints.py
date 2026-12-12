"""How custody records and evidence packages refer to recorder checkpoints."""

import sqlite3

from .books import record_of


def host_id_of(org_id: str, hostname: str) -> str:
    return f"{org_id}.{hostname}"



def checkpoint_reference(conn: sqlite3.Connection, host_id: str, seq: int | None) -> dict | None:
    """How a seal names the checkpoint the agent had made just before it."""
    if seq is None:
        return None
    row = conn.execute(
        "SELECT c.*, h.tar_id FROM checkpoints c JOIN hosts h USING (host_id) WHERE host_id = ? AND version = ?",
        (host_id, seq),
    ).fetchone()
    if row is None or row["tar_id"] is None:
        return None
    return {"hostId": host_id, "tarId": row["tar_id"], "seq": seq, "checksum": row["checksum"]}


def referenced_checkpoints(conn: sqlite3.Connection, records: list[dict]) -> list[dict]:
    """The full checkpoints that these custody records name, for an evidence package."""
    found = {}
    for record in records:
        if (reference := record.get("recorder")) is None:
            continue
        row = conn.execute(
            "SELECT * FROM checkpoints WHERE host_id = ? AND version = ?", (reference["hostId"], reference["seq"])
        ).fetchone()
        if row is not None:
            found[reference["hostId"], reference["seq"]] = {
                "hostId": reference["hostId"],
                "tarId": reference["tarId"],
                "version": row["version"],
                "checksum": row["checksum"],
                "data": record_of(row),
            }
    return list(found.values())
