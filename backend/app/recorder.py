"""The recorder: regular signed checkpoints of every watched log.

Sealing on detection proves what a log said from that moment on. Checkpoints
cover the time before it: each one anchors the hash of the log so far. A log
may only grow, so if its first bytes no longer have an earlier checkpoint's
hash, somebody rewrote history. And if an attacker kills the agent to work
unseen, the checkpoints stop, and the silence itself becomes evidence.
"""

import asyncio
import json
import logging
import sqlite3
import time
from datetime import datetime

from .anchoring import Anchorer
from .books import HOSTS, next_link, record_of
from .checkpoints import host_id_of
from .clock import now_iso
from .db import Database
from .errors import ApiError
from .incidents import Incidents
from .orgs import Organizations
from .profiles import Profiles

log = logging.getLogger("witness.recorder")

WATCH_INTERVAL_S = 2
# A server counts as silent after this many missed checkpoints, and never sooner than the minimum
MISSED_CHECKPOINTS = 3
MIN_SILENCE_S = 10
# The detail page shows at most this many checkpoints, newest first in time
SHOWN_CHECKPOINTS = 240


def silence_limit(interval_s: int) -> int:
    return max(MISSED_CHECKPOINTS * interval_s, MIN_SILENCE_S)


def words(seconds: float) -> str:
    seconds = round(seconds)
    if seconds < 120:
        return f"{seconds} s"
    minutes = seconds // 60
    return f"{minutes} min" if minutes < 120 else f"{minutes // 60} h {minutes % 60} min"


def _seconds_between(earlier: str, later: str) -> int:
    return round((datetime.fromisoformat(later) - datetime.fromisoformat(earlier)).total_seconds())


def find_gaps(records: list[dict]) -> list[dict]:
    """Where recording stopped without the agent announcing it."""
    gaps = []
    for before, after in zip(records, records[1:]):
        seconds = _seconds_between(before["at"], after["at"])
        # STARTED without a STOPPED before it means that the silence had been reported
        missed = after["event"] == "STARTED" or seconds > silence_limit(before["intervalSeconds"])
        if before["event"] != "STOPPED" and missed:
            changed = [file["source"] for file in after["files"] if not file["intact"]]
            gaps.append({
                "fromSeq": before["seq"], "toSeq": after["seq"],
                "from": before["at"], "to": after["at"],
                "seconds": seconds, "changed": changed,
            })
    return gaps


def find_changes(records: list[dict]) -> list[dict]:
    """Every checkpoint that found a file different from what it had to be."""
    return [
        {"seq": record["seq"], "at": record["at"], "source": file["source"], "kind": file["kind"]}
        for record in records
        for file in record["files"]
        if not file["intact"]
    ]


class Recorder:
    def __init__(self, db: Database, orgs: Organizations, profiles: Profiles, anchorer: Anchorer, incidents: Incidents):
        self._db = db
        self._orgs = orgs
        self._profiles = profiles
        self._anchorer = anchorer
        self._incidents = incidents

    # --- From the agent -----------------------------------------------------

    async def checkpoint(
        self, org_id: str, hostname: str, interval_s: int, files: list[dict], incident_id: str | None, stopping: bool
    ) -> dict:
        """Save the next checkpoint. It is anchored in the background, so the agent never waits."""
        org = self._orgs.get(org_id)
        profile_tar, _ = self._profiles.registration("checkpoint")
        if not org["tar_id"] or not profile_tar:
            raise ApiError(503, "registry_not_ready", f"{org['name']} is not registered on the chain yet. Try again shortly.")
        host_id = host_id_of(org_id, hostname)
        with self._db.open() as conn:
            host = self._find(conn, host_id)
            last = HOSTS.last(conn, host_id)
            seq, previous = next_link(last)
            if last is None:  # nothing to compare with yet, for example after a demo reset
                files = [{**file, "intact": True} for file in files]
            resumed = host is None or not host["recording"] or host["silence_incident"] is not None
            record = {
                "@context": profile_tar,
                "type": "WitnessCheckpoint",
                "schema": 1,
                "hostId": host_id,
                "hostname": hostname,
                "seq": seq,
                "event": "STOPPED" if stopping else "STARTED" if resumed else "CHECKPOINT",
                "at": now_iso(),
                "actor": {"orgId": org_id, "orgTar": org["tar_id"], "by": f"agent@{hostname}"},
                "intervalSeconds": interval_s,
                "files": files,
                "prevChecksum": previous,
            }
            record = self._orgs.sign(record, org_id)
            conn.execute(
                "INSERT INTO hosts (host_id, org_id, hostname, interval_s, last_seen, recording, incident_id, created_at) "
                "VALUES (?,?,?,?,?,?,?,?) ON CONFLICT (host_id) DO UPDATE SET interval_s = excluded.interval_s, "
                "last_seen = excluded.last_seen, recording = excluded.recording, incident_id = excluded.incident_id, "
                "silence_incident = NULL",
                (host_id, org_id, hostname, interval_s, time.time(), int(not stopping), incident_id, record["at"]),
            )
            HOSTS.add(conn, host_id, record)
        self._anchorer.wake()
        if host is not None and host["silence_incident"]:
            await self._report_return(host, record_of(last), record)
        return {"hostId": host_id, "seq": seq, "at": record["at"], "tarId": host["tar_id"] if host else None}

    def last_files(self, org_id: str, hostname: str) -> dict:
        """What the last checkpoint said, so a restarted agent can check what happened meanwhile."""
        with self._db.open() as conn:
            last = HOSTS.last(conn, host_id_of(org_id, hostname))
        if last is None:
            return {"seq": None, "at": None, "files": []}
        record = record_of(last)
        return {"seq": record["seq"], "at": record["at"], "files": record["files"]}

    # --- Silence ------------------------------------------------------------

    async def watch(self) -> None:
        """Dead man's switch: a server that stops reporting gets a case of its own."""
        awake_since = checked = time.time()
        while True:
            await asyncio.sleep(WATCH_INTERVAL_S)
            now = time.time()
            if now - checked > MIN_SILENCE_S:
                awake_since = now  # this computer was asleep, not the server
            checked = now
            with self._db.open() as conn:
                hosts = conn.execute(
                    "SELECT * FROM hosts WHERE recording = 1 AND silence_incident IS NULL"
                ).fetchall()
            for host in hosts:
                if now - max(host["last_seen"], awake_since) > silence_limit(host["interval_s"]):
                    try:
                        await self._report_silence(host)
                    except Exception:
                        log.exception("Could not report that %s is silent, trying again", host["host_id"])

    async def _report_silence(self, host: sqlite3.Row) -> None:
        with self._db.open() as conn:
            last = record_of(HOSTS.last(conn, host["host_id"]))
        name = host["hostname"]
        incident_id = await self._incidents.record_silence(
            host["incident_id"],
            host["org_id"],
            title=f"{name} stopped recording",
            summary=f"{name} stopped sending checkpoints without announcing it. The last one was number {last['seq']}",
            silence={"hostId": host["host_id"], "tarId": host["tar_id"], "lastSeq": last["seq"], "lastAt": last["at"]},
        )
        with self._db.open() as conn:
            conn.execute(
                # Not if the server came back while we were writing
                "UPDATE hosts SET silence_incident = ? WHERE host_id = ? AND last_seen = ?",
                (incident_id, host["host_id"], host["last_seen"]),
            )
        log.warning("%s is silent, reported in %s", host["host_id"], incident_id)

    async def _report_return(self, host: sqlite3.Row, before: dict, after: dict) -> None:
        changed = [file["source"].rpartition("/")[2] for file in after["files"] if not file["intact"]]
        found = f"Changed in the meantime: {', '.join(changed)}" if changed else "The files it watches only grew in the meantime"
        away = words(_seconds_between(before["at"], after["at"]))
        try:
            await self._incidents.add_note(
                host["silence_incident"], host["org_id"],
                f"{host['hostname']} is recording again after {away} without a checkpoint. {found}.",
            )
        except ApiError as exc:  # closed or altered meanwhile. The gap is in the checkpoints anyway
            log.warning("Could not note in %s that %s is back: %s", host["silence_incident"], host["host_id"], exc.detail)

    # --- For the console ----------------------------------------------------

    @staticmethod
    def _find(conn: sqlite3.Connection, host_id: str) -> sqlite3.Row | None:
        return conn.execute("SELECT * FROM hosts WHERE host_id = ?", (host_id,)).fetchone()

    def list_all(self) -> list[dict]:
        with self._db.open() as conn:
            hosts = conn.execute("SELECT * FROM hosts ORDER BY host_id").fetchall()
            return [self._summary(host, HOSTS.all(conn, host["host_id"])) for host in hosts]

    def detail(self, host_id: str) -> dict:
        with self._db.open() as conn:
            host = self._find(conn, host_id)
            if host is None:
                raise ApiError(404, "host_not_found", f"There is no server {host_id}.")
            rows = HOSTS.all(conn, host_id)
        return {
            **self._summary(host, rows),
            "checkpoints": [
                {
                    "version": row["version"],
                    "checksum": row["checksum"],
                    "anchored": bool(row["anchored"]),
                    "record": json.loads(row["record_json"]),
                }
                for row in rows[-SHOWN_CHECKPOINTS:]
            ],
        }

    def rows_to_compare(self, host_id: str) -> tuple[str | None, list[sqlite3.Row], int]:
        with self._db.open() as conn:
            host = self._find(conn, host_id)
            if host is None:
                raise ApiError(404, "host_not_found", f"There is no server {host_id}.")
            rows = HOSTS.all(conn, host_id)
        return host["tar_id"], rows[-SHOWN_CHECKPOINTS:], len(rows)

    @staticmethod
    def _summary(host: sqlite3.Row, rows: list[sqlite3.Row]) -> dict:
        records = [record_of(row) for row in rows]
        quiet = time.time() - host["last_seen"]
        if not host["recording"]:
            state = "stopped"
        else:
            state = "silent" if quiet > silence_limit(host["interval_s"]) else "recording"
        return {
            "hostId": host["host_id"],
            "hostname": host["hostname"],
            "orgId": host["org_id"],
            "tarId": host["tar_id"],
            "state": state,
            "intervalSeconds": host["interval_s"],
            "checkpointCount": len(rows),
            "anchoredCount": sum(row["anchored"] for row in rows),
            "firstAt": records[0]["at"],
            "lastAt": records[-1]["at"],
            "secondsSinceLast": round(quiet),
            "files": records[-1]["files"],
            "gaps": find_gaps(records),
            "changes": find_changes(records),
            "incidentId": host["silence_incident"] or host["incident_id"],
        }
