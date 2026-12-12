"""Warn the others: share what an attack left behind through Compellio's BCBCTI.

BCBCTI speaks STIX and TAXII 2.1, so any security tool can read along. It
registers each object as a TAR, which proves that a warning was not changed and
when it existed. It has no login, so a TAR alone does not prove who wrote the
warning. Somebody could plant a false one, for example to make a clinic block
its own laboratory. So every warning also carries the signature of the
organisation behind it, and agents only get warnings that pass all checks:

1. content    the object has the hash that its TAR names
2. chain      the TAR's exact bytes have the checksum that the blockchain holds
3. signature  an organisation we know signed it
"""

import asyncio
import base64
import json
import logging
import sqlite3
import uuid
from datetime import datetime

from . import indicators
from .chain import Chain, ChainError, NoContract
from .clock import iso, now_iso
from .db import Database
from .errors import ApiError
from .incidents import Incidents
from .jcs import canonicalize, same_checksum, sha256_hex
from .orgs import Organizations
from .registry import Registry, RegistryError
from .taxii import ExchangeError, Taxii

log = logging.getLogger("witness.exchange")

SYNC_INTERVAL_S = 3
NAMESPACE = uuid.UUID("5d7c1f52-6d0b-4c3e-9b57-0f6a4c2e8d11")  # ours, made up once
# Defined by the STIX 2.1 standard: only for the receivers and those they must tell
TLP_AMBER = "marking-definition--f88d31f6-486f-44da-b317-01333bde0b82"
SIGNATURE = "x_witness_signature"


def stix_id(kind: str, *parts: str) -> str:
    """The same facts always get the same id, so nothing is shared twice."""
    return f"{kind}--{uuid.uuid5(NAMESPACE, '|'.join(parts))}"


def stix_time(text: str) -> str:
    return f"{text.removesuffix('Z')}.000Z"


class Exchange:
    def __init__(
        self, db: Database, orgs: Organizations, incidents: Incidents, registry: Registry, chain: Chain, taxii: Taxii
    ):
        self._db = db
        self._orgs = orgs
        self._incidents = incidents
        self._registry = registry
        self._chain = chain
        self._taxii = taxii
        self._syncing = asyncio.Lock()

    async def is_up(self) -> bool:
        return await self._taxii.is_up()

    # --- Sharing ------------------------------------------------------------

    def candidates(self, incident_id: str) -> list[dict]:
        """What the sealed evidence of this incident could warn others about."""
        detail = self._incidents.detail(incident_id)
        files = []
        for item in detail["evidence"]:
            try:
                _, content = self._incidents.evidence_content(incident_id, item["evidenceId"])
                files.append((item["evidenceId"], content.decode("utf-8")))
            except (ApiError, UnicodeDecodeError):
                continue  # altered copies and binary files warn nobody
        shared = {
            (item["kind"], item["value"]): item
            for version in detail["versions"]
            for item in version["record"].get("share", {}).get("indicators", [])
        }
        return [
            {
                "kind": item.kind,
                "value": item.value,
                "pattern": indicators.stix_pattern(item.kind, item.value),
                "suggested": item.suggested,
                "lines": item.lines,
                "example": item.example,
                "evidence": sorted(item.evidence),
                "shared": shared.get((item.kind, item.value)),
            }
            for item in indicators.find(files)
        ]

    async def share(self, incident_id: str, acting: str, chosen: list[tuple[str, str]], note: str) -> dict:
        await self._incidents.require_open(incident_id, acting)
        known = {(item["kind"], item["value"]): item for item in self.candidates(incident_id)}
        for kind, value in chosen:
            if (kind, value) not in known:
                raise ApiError(400, "unknown_indicator", f"{value} does not appear in the sealed evidence of {incident_id}.")
            if known[kind, value]["shared"]:
                raise ApiError(409, "already_shared", f"{value} was already shared.")
        detail = self._incidents.detail(incident_id)
        if not detail["tarId"]:
            raise ApiError(409, "not_anchored", "This incident is still being anchored. Try again in a few seconds.")
        org = self._orgs.get(acting)
        objects = [self._indicator(detail, org, kind, value, note) for kind, value in chosen]
        try:
            await self._publish(objects)
            await self.sync()
        except ExchangeError as exc:
            raise ApiError(503, "exchange_unreachable", str(exc)) from exc
        shared = [self._shared_entry(kind, value, item) for (kind, value), item in zip(chosen, objects)]
        values = ", ".join(value for _, value in chosen)
        return await self._incidents.add_event(
            incident_id,
            acting,
            "SHARED",
            f"{org['name']} warned the other organisations about {values}",
            {"share": {"via": "BCBCTI", "indicators": shared}},
        )

    def _indicator(self, detail: dict, org: dict, kind: str, value: str, note: str) -> dict:
        now = stix_time(now_iso())
        return self._sign({
            "type": "indicator",
            "spec_version": "2.1",
            "id": stix_id("indicator", detail["tarId"], org["org_id"], kind, value),
            "created_by_ref": stix_id("identity", org["public_key"]),
            "created": now,
            "modified": now,
            "name": indicators.NAMES[kind].format(value),
            "description": note or detail["title"],
            "indicator_types": ["malicious-activity"],
            "pattern": indicators.stix_pattern(kind, value),
            "pattern_type": "stix",
            "valid_from": now,
            "object_marking_refs": [TLP_AMBER],
            # Whoever may see the incident can follow the warning back to the sealed evidence
            "x_witness_incident_tar": detail["tarId"],
            "x_witness_org_tar": org["tar_id"],
        }, org["org_id"])

    def _shared_entry(self, kind: str, value: str, item: dict) -> dict:
        with self._db.open() as conn:
            row = conn.execute("SELECT * FROM threats WHERE stix_id = ?", (item["id"],)).fetchone()
        if row is None:
            raise ApiError(503, "exchange_unreachable", "The threat exchange did not list what we sent. Try again.")
        return {
            "kind": kind,
            "value": value,
            "stixId": item["id"],
            "sha256": sha256_hex(canonicalize(item)),
            "tarId": row["tar_id"],
            "version": row["tar_version"],
        }

    async def _publish(self, objects: list[dict]) -> None:
        # BCBCTI writes to the same Registry, which breaks on parallel writes
        async with self._registry.exclusive():
            await self._taxii.publish(objects)

    def _sign(self, item: dict, org_id: str) -> dict:
        return {**item, SIGNATURE: self._orgs.sign(item, org_id)["signature"]}

    # --- Receiving ----------------------------------------------------------

    async def run_forever(self) -> None:
        while True:
            try:
                await self.sync()
                await self._publish_sightings()
            except ExchangeError as exc:
                log.debug("%s", exc)
            except Exception:
                log.exception("Reading the threat exchange failed, trying again")
            await asyncio.sleep(SYNC_INTERVAL_S)

    async def sync(self) -> None:
        """Fetch new objects and check each one before anybody sees it."""
        async with self._syncing:
            with self._db.open() as conn:
                marker = conn.execute("SELECT value FROM markers WHERE name = 'exchange_read_until'").fetchone()
                known = {tuple(row) for row in conn.execute("SELECT stix_id, modified FROM threats")}
            since = marker["value"] if marker else None
            for item, entry in await self._taxii.added_after(since):
                if (entry["id"], entry["version"]) not in known:
                    tar_id, version = entry["x_bcbcti_registry_tar_id"], entry.get("x_bcbcti_registry_version_id") or 1
                    checks = await self._check(item, tar_id, version)
                    if checks["chain"] is None:
                        return  # cannot be judged now, so read it again later
                    self._save(item, entry, tar_id, version, checks)
                since = max(since or "", entry["date_added"])
            if since:
                with self._db.open() as conn:
                    conn.execute("INSERT OR REPLACE INTO markers VALUES ('exchange_read_until', ?)", (since,))

    def _save(self, item: dict, entry: dict, tar_id: str, version: int, checks: dict) -> None:
        with self._db.open() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO threats VALUES (?,?,?,?,?,?,?)",
                (entry["id"], entry["version"], json.dumps(item, ensure_ascii=False), entry["date_added"], tar_id,
                 version, json.dumps(checks)),
            )
        if item["type"] == "indicator":
            log.info("%s: %s", item["id"], "accepted" if all(checks.values()) else f"not trusted, {checks}")

    async def _check(self, item: dict, tar_id: str, version: int) -> dict:
        """`chain` is None if the Registry or the chain cannot be asked right now."""
        try:
            digest = sha256_hex(canonicalize(item))
        except ValueError:
            digest = None  # holds something our JCS cannot write down exactly
        content = chain = False
        try:
            registered = await self._registry.raw(tar_id, version)
            if registered is not None:
                content = digest is not None and digest in _hashes_in(registered)
                chain = same_checksum("0x" + sha256_hex(registered), await self._chain.checksum(tar_id, version))
        except NoContract:
            pass
        except (RegistryError, ChainError) as exc:
            log.warning("Cannot check %s now: %s", tar_id, exc)
            chain = None
        return {"content": content, "chain": chain, "signature": self._signer(item) is not None}

    def _signer(self, item: dict) -> str | None:
        """The organisation that signed this object, if its signature is genuine."""
        signature = item.get(SIGNATURE)
        record = {key: value for key, value in item.items() if key != SIGNATURE} | {"signature": signature}
        try:
            valid = "signature" not in item and self._orgs.signature_is_valid(record)
        except ValueError:
            valid = False
        return signature["orgId"] if valid else None

    # --- Sightings: somebody else met the same attacker ---------------------

    def report_sighting(self, org_id: str, hostname: str, threat_id: str, line: str, action: str, seen_at: datetime) -> dict:
        threat = next((item for item in self.threats() if item["stixId"] == threat_id), None)
        if threat is None or not threat["trusted"]:
            raise ApiError(404, "threat_not_found", f"There is no trusted warning {threat_id}.")
        org = self._orgs.get(org_id)
        seen, now = stix_time(iso(seen_at)), stix_time(now_iso())
        item = self._sign({
            "type": "sighting",
            "spec_version": "2.1",
            "id": stix_id("sighting", threat_id, org_id, hostname),
            "created_by_ref": stix_id("identity", org["public_key"]),
            "created": now,
            "modified": now,
            "first_seen": seen,
            "last_seen": seen,
            "count": 1,
            "sighting_of_ref": threat_id,
            "object_marking_refs": [TLP_AMBER],
            "x_witness_action": action,
            "x_witness_org_tar": org["tar_id"],
        }, org_id)
        with self._db.open() as conn:
            added = conn.execute(
                "INSERT OR IGNORE INTO sightings VALUES (?,?,?,?,?,?,?,?,0)",
                (item["id"], threat_id, org_id, hostname, line, action, iso(seen_at), json.dumps(item)),
            ).rowcount
        return {"stixId": item["id"], "new": bool(added)}

    async def _publish_sightings(self) -> None:
        with self._db.open() as conn:
            rows = conn.execute("SELECT * FROM sightings WHERE submitted = 0").fetchall()
        for row in rows:
            await self._publish([json.loads(row["object_json"])])
            with self._db.open() as conn:
                conn.execute("UPDATE sightings SET submitted = 1 WHERE stix_id = ?", (row["stix_id"],))

    # --- For the console and the agents -------------------------------------

    def threats(self) -> list[dict]:
        """Every indicator in the exchange, newest first, also those nobody should trust."""
        with self._db.open() as conn:
            rows = conn.execute("SELECT * FROM threats ORDER BY added_at DESC").fetchall()
            sightings = conn.execute(
                "SELECT s.*, t.tar_id FROM sightings s LEFT JOIN threats t USING (stix_id) ORDER BY s.seen_at"
            ).fetchall()
            incidents = {row["tar_id"]: row["incident_id"] for row in conn.execute("SELECT * FROM incidents")}
        by_id: dict[str, list[dict]] = {}
        for row in rows:
            if row["stix_id"].startswith("indicator--"):
                by_id.setdefault(row["stix_id"], []).append(self._view(row, sightings, incidents))
        return [self._current(versions) for versions in by_id.values()]

    @staticmethod
    def _current(versions: list[dict]) -> dict:
        """A false newer version must not push a genuine warning aside."""
        best = max(versions, key=lambda view: (view["trusted"], view["stix"].get("modified", "")))
        return {**best, "rejectedVersions": sum(not view["trusted"] for view in versions if view is not best)}

    def _view(self, row: sqlite3.Row, sightings: list[sqlite3.Row], incidents: dict[str, str]) -> dict:
        item, checks = json.loads(row["object_json"]), json.loads(row["checks_json"])
        signer = self._signer(item) if checks["signature"] else None
        known = indicators.parse_pattern(str(item.get("pattern", "")))
        problems = [
            text for ok, text in (
                (checks["content"], "The warning is not the one that its TAR describes."),
                (checks["chain"], "The TAR does not match the blockchain."),
                (checks["signature"], "No organisation we know signed this warning."),
                (known is not None, "Our agents do not understand this kind of pattern."),
            ) if not ok
        ]
        return {
            "stixId": row["stix_id"],
            "name": item.get("name", ""),
            "description": item.get("description", ""),
            "kind": known[0] if known else None,
            "value": known[1] if known else None,
            "pattern": item.get("pattern", ""),
            "sharedBy": signer,
            "sharedAt": row["added_at"],
            "tarId": row["tar_id"],
            "version": row["tar_version"],
            "incidentId": incidents.get(item.get("x_witness_incident_tar")),
            "checks": checks,
            "trusted": not problems,
            "problem": problems[0] if problems else None,
            "sightings": [
                {
                    "orgId": s["org_id"], "hostname": s["hostname"], "at": s["seen_at"],
                    "action": s["action"], "line": s["line"], "tarId": s["tar_id"],
                }
                for s in sightings if s["threat_id"] == row["stix_id"]
            ],
            "stix": item,
        }

    async def check_again(self, threat_id: str) -> dict:
        """Repeat all checks now, against the blockchain as it is now."""
        with self._db.open() as conn:
            rows = conn.execute("SELECT * FROM threats WHERE stix_id = ?", (threat_id,)).fetchall()
        if not rows:
            raise ApiError(404, "threat_not_found", f"There is no warning {threat_id}.")
        for row in rows:
            checks = await self._check(json.loads(row["object_json"]), row["tar_id"], row["tar_version"])
            if checks["chain"] is None:
                raise ApiError(503, "chain_unreachable", "The Registry or the blockchain does not answer.")
            with self._db.open() as conn:
                conn.execute(
                    "UPDATE threats SET checks_json = ? WHERE stix_id = ? AND modified = ?",
                    (json.dumps(checks), threat_id, row["modified"]),
                )
        return next(item for item in self.threats() if item["stixId"] == threat_id)

    def trusted_for(self, org_id: str) -> list[dict]:
        """What the agents of this organisation should look out for: trusted warnings from the others."""
        keep = ("stixId", "kind", "value", "name", "sharedBy", "sharedAt", "tarId")
        return [
            {key: threat[key] for key in keep}
            for threat in self.threats()
            if threat["trusted"] and threat["sharedBy"] != org_id
        ]

    def stix_object(self, digest: str) -> dict | None:
        """The private object that a TAR points to, by its hash."""
        with self._db.open() as conn:
            rows = conn.execute("SELECT object_json FROM threats").fetchall()
        for row in rows:
            item = json.loads(row["object_json"])
            try:
                if sha256_hex(canonicalize(item)) == digest:
                    return item
            except ValueError:
                continue
        return None


def _hashes_in(registered: bytes) -> set[str]:
    """The hashes of the private objects that a StixBundle TAR points to, as hex."""
    try:
        hashes = [item["hashes"]["SHA-256"] for item in json.loads(registered)["bundle"]["objects"]]
        # BCBCTI's documentation shows hex, but version 1.0.0-rc.3 writes base64
        return {value.lower() if len(value) == 64 else base64.b64decode(value).hex() for value in hashes}
    except (KeyError, TypeError, ValueError):
        return set()
