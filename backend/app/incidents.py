"""Incidents, evidence and custody: the rules behind the REST API."""

import difflib
import json
import logging
import re
import sqlite3
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from . import packages
from .anchoring import Anchorer
from .chain import Chain, ChainError, NoContract, split_tar_id
from .clock import now_iso, utc_now
from .config import Settings
from .db import Database
from .errors import ApiError
from .jcs import canonicalize, checksum, same_checksum, sha256_hex
from .orgs import AGENT_ORG, Organizations, package_view
from .profiles import Profiles
from .registry import Registry, RegistryError

log = logging.getLogger("witness.incidents")


@dataclass(frozen=True)
class Upload:
    name: str
    content: bytes
    source: str


def base_name(name: str) -> str:
    return re.split(r"[/\\]", name)[-1] or "file"


def safe_file_name(name: str) -> str:
    """A name that is safe in a path on any system."""
    return re.sub(r"[^A-Za-z0-9._-]", "_", base_name(name))[-100:]


def evidence_status(registered: str, stored: str | None, append_only: bool) -> str:
    """Contract section 7. `stored` is the hash of our copy now, None if it is gone."""
    if stored is None:
        return "missing"
    if stored != registered:
        return "copy_altered"
    return "verified" if append_only else "source_modified"


def onchain_verdict(rows: list[dict], chain_total: int, db_total: int) -> str:
    """`rows` need dbChecksum, registryChecksum, chainChecksum and anchored."""
    # A version still on its way to the chain is not a contradiction
    settled = [row for row in rows if row["anchored"] or row["chainChecksum"]]
    if any(not same_checksum(row["dbChecksum"], row["chainChecksum"]) for row in settled):
        return "db_tampered"
    if any(not same_checksum(row["registryChecksum"], row["chainChecksum"]) for row in settled):
        return "registry_mismatch"
    return "chain_has_newer_versions" if chain_total > db_total else "consistent"


def duration(ms: int) -> str:
    return f"{ms} ms" if ms < 1000 else f"{ms / 1000:.1f} s"


def record_checksum(record_json: str) -> str:
    """Recompute a checksum from stored text, even if someone broke the JSON."""
    try:
        return checksum(json.loads(record_json))
    except ValueError:
        return "0x" + sha256_hex(record_json.encode("utf-8", "surrogatepass"))


def pending_handover(records: list[dict]) -> dict | None:
    """The offer that still waits for the receiver, if there is one."""
    for record in reversed(records):
        if record["event"] == "HANDOVER_ACCEPTED":
            return None
        if record["event"] == "HANDOVER_OFFERED":
            return {"from": record["handover"]["from"], "to": record["handover"]["to"], "offeredSeq": record["seq"]}
    return None


def evidence_entry(row: sqlite3.Row) -> dict:
    """An evidence item as it appears in a custody record."""
    return {
        "evidenceId": row["evidence_id"],
        "name": row["name"],
        "source": row["source"],
        "sha256": row["sha256"],
        "size": row["size"],
        "collectedAt": row["collected_at"],
        "collectedBy": row["collected_by"],
    }


def package_path(incident_id: str, version: int) -> Path:
    return Path("packages") / incident_id / packages.file_name(incident_id, version)


class Incidents:
    def __init__(
        self,
        settings: Settings,
        db: Database,
        orgs: Organizations,
        profiles: Profiles,
        registry: Registry,
        chain: Chain,
        anchorer: Anchorer,
    ):
        self._settings = settings
        self._db = db
        self._orgs = orgs
        self._profiles = profiles
        self._registry = registry
        self._chain = chain
        self._anchorer = anchorer

    # --- Reading ------------------------------------------------------------

    def list_all(self) -> list[dict]:
        with self._db.open() as conn:
            rows = conn.execute("SELECT * FROM incidents ORDER BY created_at DESC, incident_id DESC").fetchall()
            return [
                self._summary(row, self._records(conn, row["incident_id"]), self._evidence(conn, row["incident_id"]))
                for row in rows
            ]

    def detail(self, incident_id: str) -> dict:
        with self._db.open() as conn:
            incident = self._incident(conn, incident_id)
            versions = self._versions(conn, incident_id)
            evidence = self._evidence(conn, incident_id)
        records = [json.loads(row["record_json"]) for row in versions]
        return {
            **self._summary(incident, records, evidence),
            "description": incident["description"],
            "versions": [
                {
                    "version": row["version"],
                    "checksum": row["checksum"],
                    "anchored": bool(row["anchored"]),
                    "record": record,
                }
                for row, record in zip(versions, records)
            ],
            "evidence": evidence,
            "explorerUrl": self._explorer_url(incident["tar_id"]),
        }

    @staticmethod
    def _summary(incident: sqlite3.Row, records: list[dict], evidence: list[dict]) -> dict:
        verified = sum(item["status"] == "verified" for item in evidence)
        last = records[-1]
        return {
            "incidentId": incident["incident_id"],
            "title": incident["title"],
            "status": incident["status"],
            "tarId": incident["tar_id"],
            "versions": len(records),
            "lastEvent": {"event": last["event"], "at": last["at"], "orgId": last["actor"]["orgId"]},
            "counts": {"evidence": len(evidence), "verified": verified, "compromised": len(evidence) - verified},
            "holder": incident["holder"],
            "pendingHandover": pending_handover(records),
        }

    @staticmethod
    def _incident(conn: sqlite3.Connection, incident_id: str) -> sqlite3.Row:
        row = conn.execute("SELECT * FROM incidents WHERE incident_id = ?", (incident_id,)).fetchone()
        if row is None:
            raise ApiError(404, "incident_not_found", f"There is no incident {incident_id}.")
        return row

    @staticmethod
    def _versions(conn: sqlite3.Connection, incident_id: str) -> list[sqlite3.Row]:
        return conn.execute("SELECT * FROM versions WHERE incident_id = ? ORDER BY version", (incident_id,)).fetchall()

    def _records(self, conn: sqlite3.Connection, incident_id: str) -> list[dict]:
        return [json.loads(row["record_json"]) for row in self._versions(conn, incident_id)]

    @staticmethod
    def _evidence_rows(conn: sqlite3.Connection, incident_id: str) -> list[sqlite3.Row]:
        return conn.execute(
            "SELECT e.*, s.current_sha256, s.append_only, s.drift_path FROM evidence e "
            "LEFT JOIN source_state s ON s.incident_id = e.incident_id AND s.source = e.source "
            "WHERE e.incident_id = ? ORDER BY e.evidence_id",
            (incident_id,),
        ).fetchall()

    def _evidence(self, conn: sqlite3.Connection, incident_id: str) -> list[dict]:
        items = []
        for row in self._evidence_rows(conn, incident_id):
            content = self._stored(row["stored_path"])
            stored = sha256_hex(content) if content is not None else None
            # append_only is null until the agent reports: that counts as unchanged
            status = evidence_status(row["sha256"], stored, row["append_only"] != 0)
            items.append({**evidence_entry(row), "status": status, "currentSha256": row["current_sha256"]})
        return items

    def _explorer_url(self, tar_id: str | None) -> str | None:
        if not tar_id or not self._settings.explorer_url:
            return None
        return f"{self._settings.explorer_url}/address/{split_tar_id(tar_id)[1]}"

    # --- Files, always relative to the data folder --------------------------

    def _stored(self, relative: str | Path) -> bytes | None:
        try:
            return (self._settings.data_dir / relative).read_bytes()
        except OSError:
            return None

    def _store(self, relative: Path, content: bytes) -> str:
        path = self._settings.data_dir / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content)
        return relative.as_posix()

    # --- Writing records ----------------------------------------------------

    def _ready_org(self, org_id: str) -> dict:
        org = self._orgs.get(org_id)
        profile_tar, _ = self._profiles.registration("custody")
        if not org["tar_id"] or not profile_tar:
            raise ApiError(
                503, "registry_not_ready", f"{org['name']} is not registered on the chain yet. Try again shortly."
            )
        return org

    @staticmethod
    def _create_incident(conn: sqlite3.Connection, title: str, description: str, holder: str) -> str:
        prefix = f"INC-{utc_now().year}-"
        last = conn.execute(
            "SELECT MAX(incident_id) FROM incidents WHERE incident_id LIKE ?", (prefix + "%",)
        ).fetchone()[0]
        number = int(last.removeprefix(prefix)) + 1 if last else 1
        incident_id = f"{prefix}{number:04d}"
        conn.execute(
            "INSERT INTO incidents (incident_id, title, description, status, holder, created_at) VALUES (?,?,?,?,?,?)",
            (incident_id, title, description, "open", holder, now_iso()),
        )
        return incident_id

    def _add_evidence(self, conn: sqlite3.Connection, incident_id: str, uploads: list[Upload], org_id: str) -> None:
        count = conn.execute("SELECT COUNT(*) FROM evidence WHERE incident_id = ?", (incident_id,)).fetchone()[0]
        for number, upload in enumerate(uploads, start=count + 1):
            evidence_id = f"EV-{number:04d}"
            path = Path("evidence") / incident_id / f"{evidence_id}__{safe_file_name(upload.name)}"
            stored_path = self._store(path, upload.content)
            conn.execute(
                "INSERT INTO evidence (evidence_id, incident_id, name, source, sha256, size, stored_path, "
                "collected_at, collected_by) VALUES (?,?,?,?,?,?,?,?,?)",
                (
                    evidence_id,
                    incident_id,
                    upload.name,
                    upload.source,
                    sha256_hex(upload.content),
                    len(upload.content),
                    stored_path,
                    now_iso(),
                    org_id,
                ),
            )

    def _append(
        self,
        conn: sqlite3.Connection,
        incident_id: str,
        org: dict,
        event: str,
        summary: str,
        by: str = "console",
        trigger: dict | None = None,
        handover: dict | None = None,
    ) -> int:
        """Build, sign and save the next version. Anchoring happens afterwards."""
        versions = self._versions(conn, incident_id)
        evidence = [evidence_entry(row) for row in self._evidence_rows(conn, incident_id)]
        profile_tar, _ = self._profiles.registration("custody")
        record = {
            "@context": profile_tar,
            "type": "WitnessCustodyRecord",
            "schema": 1,
            "incidentId": incident_id,
            "title": self._incident(conn, incident_id)["title"],
            "seq": len(versions) + 1,
            "event": event,
            "at": now_iso(),
            "actor": {"orgId": org["org_id"], "orgTar": org["tar_id"], "by": by},
            "summary": summary,
            "trigger": trigger,
            "evidence": evidence,
            "evidenceSetSha256": sha256_hex(canonicalize(evidence)),
            "prevChecksum": versions[-1]["checksum"] if versions else None,
            "handover": handover,
        }
        record = self._orgs.sign(record, org["org_id"])
        conn.execute(
            "INSERT INTO versions (incident_id, version, record_json, checksum, created_at) VALUES (?,?,?,?,?)",
            (incident_id, record["seq"], canonicalize(record).decode("utf-8"), checksum(record), record["at"]),
        )
        return record["seq"]

    async def _refuse_if_tampered(self, incident_id: str) -> None:
        """Do not build on a record that no longer matches the chain.

        Otherwise the next version would anchor an insider's edit as if it were real.
        """
        with self._db.open() as conn:
            tar_id = self._incident(conn, incident_id)["tar_id"]
            anchored = [row for row in self._versions(conn, incident_id) if row["anchored"]]
        if not anchored:
            return
        latest = anchored[-1]
        try:
            found = await self._chain.checksum(tar_id, latest["version"])
        except ChainError as exc:
            log.warning("Could not check %s against the chain before writing: %s", incident_id, exc)
            return
        if not same_checksum(found, record_checksum(latest["record_json"])):
            raise ApiError(
                409,
                "db_tampered",
                f"Version {latest['version']} of {incident_id} no longer matches the blockchain. Nothing was written.",
            )

    @staticmethod
    def _require_not_closed(incident: sqlite3.Row) -> None:
        if incident["status"] == "closed":
            raise ApiError(409, "incident_closed", f"{incident['incident_id']} is closed.")

    def _require_free_holder(self, conn: sqlite3.Connection, incident_id: str, acting: str) -> None:
        """Only the holder may do this, and not while a hand-off is waiting."""
        incident = self._incident(conn, incident_id)
        self._require_not_closed(incident)
        if incident["holder"] != acting:
            holder = self._orgs.get(incident["holder"])["name"]
            raise ApiError(403, "not_holder", f"Only {holder} can do this, because it holds custody.")
        if pending_handover(self._records(conn, incident_id)):
            raise ApiError(409, "handover_pending", "A hand-off is waiting to be accepted.")

    async def _finish(self, incident_id: str) -> dict:
        await self._anchorer.anchor(incident_id)
        return self.detail(incident_id)

    # --- Custody events -----------------------------------------------------

    async def open(self, title: str, description: str, acting: str) -> dict:
        org = self._ready_org(acting)
        with self._db.open() as conn:
            incident_id = self._create_incident(conn, title, description, acting)
            self._append(conn, incident_id, org, "OPENED", f"Incident opened by {org['name']}")
        return await self._finish(incident_id)

    async def seal(
        self,
        incident_id: str | None,
        title: str,
        hostname: str,
        rule: str,
        line: str,
        detected_at: datetime,
        uploads: list[Upload],
    ) -> dict:
        org = self._ready_org(AGENT_ORG)
        if incident_id is not None:
            await self._refuse_if_tampered(incident_id)
        with self._db.open() as conn:
            if incident_id is None:
                description = f"Detected by the Witness agent on {hostname}, rule {rule}."
                incident_id = self._create_incident(conn, title, description, org["org_id"])
            else:
                self._require_not_closed(self._incident(conn, incident_id))
            self._add_evidence(conn, incident_id, uploads, org["org_id"])
            delay_ms = max(0, round((utc_now() - detected_at).total_seconds() * 1000))
            version = self._append(
                conn,
                incident_id,
                org,
                "SEALED",
                f"Auto-sealed {duration(delay_ms)} after detection: {title}",
                by=f"agent@{hostname}",
                trigger={"rule": rule, "line": line},
            )
        log.info("%s version %s sealed %s ms after detection", incident_id, version, delay_ms)
        detail = await self._finish(incident_id)
        sealed = detail["versions"][version - 1]
        return {
            "incidentId": incident_id,
            "tarId": detail["tarId"],
            "version": version,
            "checksum": sealed["checksum"],
            "anchored": sealed["anchored"],
            "msFromDetection": delay_ms,
        }

    async def add_evidence(self, incident_id: str, acting: str, summary: str, uploads: list[Upload]) -> dict:
        org = self._ready_org(acting)
        await self._refuse_if_tampered(incident_id)
        with self._db.open() as conn:
            self._require_free_holder(conn, incident_id, acting)
            self._add_evidence(conn, incident_id, uploads, acting)
            names = ", ".join(upload.name for upload in uploads)
            self._append(conn, incident_id, org, "SEALED", summary or f"Evidence added: {names}")
        return await self._finish(incident_id)

    async def add_note(self, incident_id: str, acting: str, text: str) -> dict:
        """Any of the organisations may add a note, not only the holder."""
        org = self._ready_org(acting)
        await self._refuse_if_tampered(incident_id)
        with self._db.open() as conn:
            self._require_not_closed(self._incident(conn, incident_id))
            self._append(conn, incident_id, org, "NOTE", text)
        return await self._finish(incident_id)

    async def close(self, incident_id: str, acting: str) -> dict:
        org = self._ready_org(acting)
        await self._refuse_if_tampered(incident_id)
        with self._db.open() as conn:
            self._require_free_holder(conn, incident_id, acting)
            self._append(conn, incident_id, org, "CLOSED", f"Incident closed by {org['name']}")
            conn.execute("UPDATE incidents SET status = 'closed' WHERE incident_id = ?", (incident_id,))
        return await self._finish(incident_id)

    # --- Hand-off -----------------------------------------------------------

    async def offer_handover(self, incident_id: str, acting: str, to: str) -> dict:
        if to == acting:
            raise ApiError(400, "same_org", "Choose a different organisation to hand over to.")
        org = self._ready_org(acting)
        receiver = self._ready_org(to)
        await self._refuse_if_tampered(incident_id)
        with self._db.open() as conn:
            self._require_free_holder(conn, incident_id, acting)
            versions = self._versions(conn, incident_id)
            if not all(row["anchored"] for row in versions):
                raise ApiError(409, "not_anchored", "Earlier events are still being anchored. Try again in a few seconds.")
            # The package holds everything up to the version before the offer
            content = self._build_package(conn, incident_id, created_by=acting)
            self._store(package_path(incident_id, versions[-1]["version"]), content)
            self._append(
                conn,
                incident_id,
                org,
                "HANDOVER_OFFERED",
                f"Hand-off offered to {receiver['name']}",
                handover={"from": acting, "to": to, "packageSha256": sha256_hex(content)},
            )
        return await self._finish(incident_id)

    async def accept_handover(self, incident_id: str, acting: str) -> dict:
        org = self._ready_org(acting)
        await self._refuse_if_tampered(incident_id)
        with self._db.open() as conn:
            records = self._records(conn, incident_id)
            pending = pending_handover(records)
            if pending is None:
                raise ApiError(409, "no_pending_handover", "There is no hand-off waiting to be accepted.")
            if pending["to"] != acting:
                raise ApiError(403, "not_recipient", "Only the receiving organisation can accept this hand-off.")
            offered = records[pending["offeredSeq"] - 1]["handover"]["packageSha256"]
            # The receiver signs for what it received, so hash the package again
            content = self._stored(package_path(incident_id, pending["offeredSeq"] - 1))
            if content is None or sha256_hex(content) != offered:
                raise ApiError(409, "package_altered", "The evidence package is not the one that was offered.")
            sender = self._orgs.get(pending["from"])
            self._append(
                conn,
                incident_id,
                org,
                "HANDOVER_ACCEPTED",
                f"{org['name']} accepted custody from {sender['name']}",
                handover={
                    "from": pending["from"],
                    "to": acting,
                    "offeredSeq": pending["offeredSeq"],
                    "packageSha256": sha256_hex(content),
                },
            )
            conn.execute(
                "UPDATE incidents SET holder = ?, status = 'handed_over' WHERE incident_id = ?", (acting, incident_id)
            )
        return await self._finish(incident_id)

    # --- Packages -----------------------------------------------------------

    def _build_package(self, conn: sqlite3.Connection, incident_id: str, created_by: str) -> bytes:
        """Export exactly what the database says now, tampered or not."""
        tar_id = self._incident(conn, incident_id)["tar_id"]
        if not tar_id:
            raise ApiError(409, "not_anchored", "This incident is still being anchored. Try again in a few seconds.")
        files = []
        for row in self._evidence_rows(conn, incident_id):
            content = self._stored(row["stored_path"])
            if content is not None:  # the verifier reports what is missing
                path = f"evidence/{row['evidence_id']}__{safe_file_name(row['name'])}"
                files.append((row["evidence_id"], path, content))
        return packages.build(
            incident_id=incident_id,
            tar_id=tar_id,
            created_by=created_by,
            versions=[
                {"version": row["version"], "checksum": row["checksum"], "data": json.loads(row["record_json"])}
                for row in self._versions(conn, incident_id)
            ],
            organizations=[package_view(org) for org in self._orgs.all()],
            chain={
                "chainId": split_tar_id(tar_id)[0],
                "rpcHint": self._settings.chain_rpc,
                "explorer": self._settings.explorer_url,
            },
            files=files,
        )

    def package(self, incident_id: str, offered_seq: int | None = None) -> tuple[str, bytes]:
        """Everything up to now, or the exact package of an earlier hand-off offer."""
        with self._db.open() as conn:
            holder = self._incident(conn, incident_id)["holder"]
            if offered_seq is None:
                last = self._versions(conn, incident_id)[-1]["version"]
                return packages.file_name(incident_id, last), self._build_package(conn, incident_id, holder)
        path = package_path(incident_id, offered_seq - 1)
        content = self._stored(path)
        if content is None:
            raise ApiError(404, "package_not_found", f"Version {offered_seq} of {incident_id} is not a hand-off offer.")
        return path.name, content

    # --- Reports from the agent ---------------------------------------------

    def heartbeat(self, incident_id: str, files: list[dict]) -> None:
        with self._db.open() as conn:
            self._incident(conn, incident_id)
            for file in files:
                self._save_source(
                    conn, incident_id, file["source"], file["sha256"].lower(), file["size"], file["appendOnly"]
                )

    def drift(self, incident_id: str, source: str, content: bytes) -> None:
        with self._db.open() as conn:
            self._incident(conn, incident_id)
            rows = [row for row in self._evidence_rows(conn, incident_id) if row["source"] == source]
            if not rows:
                raise ApiError(404, "evidence_not_found", f"{incident_id} has no evidence from {source}.")
            latest = rows[-1]
            sealed = self._stored(latest["stored_path"])
            append_only = sealed is not None and content.startswith(sealed)
            name = f"{latest['evidence_id']}__{safe_file_name(latest['name'])}"
            path = self._store(Path("drift") / incident_id / name, content)
            self._save_source(conn, incident_id, source, sha256_hex(content), len(content), append_only, path)

    @staticmethod
    def _save_source(
        conn: sqlite3.Connection,
        incident_id: str,
        source: str,
        sha256: str,
        size: int,
        append_only: bool,
        drift_path: str | None = None,
    ) -> None:
        conn.execute(
            "INSERT INTO source_state (incident_id, source, current_sha256, current_size, reported_at, append_only, "
            "drift_path) VALUES (?,?,?,?,?,?,?) ON CONFLICT (incident_id, source) DO UPDATE SET "
            "current_sha256 = excluded.current_sha256, current_size = excluded.current_size, "
            "reported_at = excluded.reported_at, append_only = excluded.append_only, "
            "drift_path = COALESCE(excluded.drift_path, drift_path)",
            (incident_id, source, sha256, size, now_iso(), int(append_only), drift_path),
        )

    def diff(self, incident_id: str, evidence_id: str) -> dict:
        with self._db.open() as conn:
            self._incident(conn, incident_id)
            row = next((r for r in self._evidence_rows(conn, incident_id) if r["evidence_id"] == evidence_id), None)
        if row is None:
            raise ApiError(404, "evidence_not_found", f"{incident_id} has no evidence {evidence_id}.")
        sealed = self._stored(row["stored_path"])
        current = self._stored(row["drift_path"]) if row["drift_path"] else None
        if sealed is None or current is None:
            raise ApiError(404, "no_drift", f"There is no changed copy of {row['name']} to compare with.")
        before = sealed.decode("utf-8", "replace").splitlines()
        after = current.decode("utf-8", "replace").splitlines()
        removed, added = [], []
        for tag, i1, i2, j1, j2 in difflib.SequenceMatcher(None, before, after, autojunk=False).get_opcodes():
            if tag != "equal":
                removed += before[i1:i2]
                added += after[j1:j2]
        unified = difflib.unified_diff(before, after, f"{row['name']} (sealed)", f"{row['name']} (now)", lineterm="")
        return {
            "evidenceId": evidence_id,
            "name": row["name"],
            "removed": removed,
            "added": added,
            "unifiedDiff": "\n".join(unified),
        }

    # --- Check against the blockchain ---------------------------------------

    async def onchain(self, incident_id: str) -> dict:
        """Compare our database, the Registry and the chain, all read now.

        Our side is recomputed from the stored records. The checksum column is
        not used, because an insider could have rewritten that too.
        """
        with self._db.open() as conn:
            tar_id = self._incident(conn, incident_id)["tar_id"]
            versions = self._versions(conn, incident_id)
        if not tar_id:
            raise ApiError(409, "not_anchored", "This incident is still being anchored. Try again in a few seconds.")
        try:
            chain_id = await self._chain.chain_id()
            if chain_id != split_tar_id(tar_id)[0]:
                raise ApiError(409, "wrong_chain", f"{tar_id} is not on chain {chain_id}.")
            try:
                chain_total = await self._chain.total_versions(tar_id)
            except NoContract:
                chain_total = 0
            rows = []
            for row in versions:
                version = row["version"]
                stored = await self._registry.get(tar_id, row["registry_version"] or version)
                rows.append({
                    "version": version,
                    "dbChecksum": record_checksum(row["record_json"]),
                    "registryChecksum": stored["checksum"].lower() if stored else None,
                    "chainChecksum": await self._chain.checksum(tar_id, version) if version <= chain_total else None,
                    "anchored": bool(row["anchored"]),
                })
        except ChainError as exc:
            raise ApiError(503, "chain_unreachable", str(exc)) from exc
        except RegistryError as exc:
            raise ApiError(503, "registry_unreachable", str(exc)) from exc
        verdict = onchain_verdict(rows, chain_total, len(versions))
        for row in rows:
            del row["anchored"]
            row["match"] = same_checksum(row["dbChecksum"], row["registryChecksum"]) and same_checksum(
                row["dbChecksum"], row["chainChecksum"]
            )
        return {
            "tarId": tar_id,
            "chainId": chain_id,
            "rpc": self._settings.chain_rpc,
            "checkedAt": now_iso(),
            "chainTotalVersions": chain_total,
            "dbVersions": len(versions),
            "rows": rows,
            "verdict": verdict,
        }
