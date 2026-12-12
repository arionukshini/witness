"""Takes signed records from our database to the Registry and onto the chain.

A version is saved locally first and anchored second, so evidence is sealed even
while the Registry is slow or down. `anchored` is set only after the checksum
has been read from the chain: a 201 from the Registry does not prove anything.
"""

import asyncio
import json
import logging
import sqlite3
import time

from . import profiles
from .chain import Chain, ChainError, NoContract, split_tar_id
from .db import Database
from .jcs import checksum, same_checksum
from .orgs import Organizations
from .profiles import Profiles
from .registry import Registry, RegistryError

log = logging.getLogger("witness.anchoring")

CONFIRM_TIMEOUT_S = 30
CONFIRM_INTERVAL_S = 0.25
# Send a version again if the chain still does not have it after this long
RESUBMIT_AFTER_S = 30
RETRY_INTERVAL_S = 5


class AnchorError(Exception):
    """This version must not be anchored, or the chain disagrees with it."""


class ChecksumMismatch(AnchorError):
    """The chain holds a different checksum for this version."""


class Anchorer:
    def __init__(self, db: Database, registry: Registry, chain: Chain, orgs: Organizations, profiles: Profiles):
        self._db = db
        self._registry = registry
        self._chain = chain
        self._orgs = orgs
        self._profiles = profiles
        self._busy = asyncio.Lock()

    # --- Profiles and organisations -----------------------------------------

    async def register_identities(self) -> None:
        """Make sure our profiles and organisations exist as TARs on this chain."""
        async with self._busy:
            root = await self._ensure(self._profiles, "root", profiles.ROOT)
            await self._ensure(self._profiles, "custody", profiles.custody_profile(root))
            organization = await self._ensure(self._profiles, "organization", profiles.organization_profile(root))
            for org in self._orgs.all():
                org_id = org["org_id"]
                await self._ensure(self._orgs, org_id, self._orgs.record(org_id, organization))

    async def _ensure(self, store: Profiles | Organizations, name: str, data: dict) -> str:
        """Register this data once and return its TAR id."""
        expected = checksum(data)
        tar_id, known = store.registration(name)
        if tar_id and same_checksum(known, expected):
            try:
                await self._check(tar_id, 1, expected)
                return tar_id
            except (NoContract, ChecksumMismatch):
                # Local chains hand out the same addresses again after a reset
                log.warning("The chain does not know %s any more: registering it again", name)
        tar = await self._registry.create(data)
        if not await self._confirm(tar["id"], 1, expected):
            raise AnchorError(f"{name} is not on the chain yet")
        store.save_registration(name, tar["id"], data)
        log.info("Registered %s as %s", name, tar["id"])
        return tar["id"]

    # --- Incidents ----------------------------------------------------------

    async def anchor(self, incident_id: str) -> bool:
        """Anchor everything still open on this incident, oldest first."""
        async with self._busy:
            while row := self._next_unanchored(incident_id):
                try:
                    done = await self._anchor_version(row)
                except (AnchorError, ChainError, RegistryError) as exc:
                    log.warning("%s version %s is not anchored: %s", incident_id, row["version"], exc)
                    return False
                if not done:
                    log.warning("%s version %s is not on the chain yet", incident_id, row["version"])
                    return False
                log.info("%s version %s is anchored", incident_id, row["version"])
        return True

    def _next_unanchored(self, incident_id: str) -> sqlite3.Row | None:
        with self._db.open() as conn:
            return conn.execute(
                "SELECT v.*, i.tar_id FROM versions v JOIN incidents i USING (incident_id) "
                "WHERE v.incident_id = ? AND v.anchored = 0 ORDER BY v.version LIMIT 1",
                (incident_id,),
            ).fetchone()

    async def _anchor_version(self, row: sqlite3.Row) -> bool:
        incident_id, version, tar_id = row["incident_id"], row["version"], row["tar_id"]
        record = json.loads(row["record_json"])
        expected = checksum(record)
        # Never put a record on the chain that was edited after it was signed
        if not same_checksum(expected, row["checksum"]) or not self._orgs.signature_is_valid(record):
            raise AnchorError("the stored record was changed after it was signed")

        if tar_id is None:
            await self._chain.chain_id()  # no point in asking the Registry if the chain is down
            tar = await self._registry.create(record)
            tar_id = tar["id"]
            self._save_submission(incident_id, version, tar)
        else:
            on_chain = await self._chain.total_versions(tar_id)
            if on_chain < version - 1:
                raise AnchorError(f"the chain has {on_chain} versions, expected at least {version - 1}")
            if on_chain == version - 1 and self._should_submit(row):
                self._save_submission(incident_id, version, await self._registry.add_version(tar_id, record))
            elif row["registry_version"] is None:
                # We stopped between sending it and writing that down
                known = await self._registry.find(record, tar_id)
                if known:
                    self._save_submission(incident_id, version, known)

        if not await self._confirm(tar_id, version, expected):
            return False
        with self._db.open() as conn:
            conn.execute(
                "UPDATE versions SET anchored = 1 WHERE incident_id = ? AND version = ?", (incident_id, version)
            )
        return True

    @staticmethod
    def _should_submit(row: sqlite3.Row) -> bool:
        return row["submitted_at"] is None or time.time() - row["submitted_at"] > RESUBMIT_AFTER_S

    def _save_submission(self, incident_id: str, version: int, tar: dict) -> None:
        with self._db.open() as conn:
            conn.execute("UPDATE incidents SET tar_id = ? WHERE incident_id = ?", (tar["id"], incident_id))
            conn.execute(
                "UPDATE versions SET registry_version = ?, submitted_at = ? WHERE incident_id = ? AND version = ?",
                (tar["version"], time.time(), incident_id, version),
            )

    # --- Chain --------------------------------------------------------------

    async def _check(self, tar_id: str, version: int, expected: str) -> None:
        """Raise unless the chain holds this checksum for this version."""
        chain_id, _ = split_tar_id(tar_id)
        actual_id = await self._chain.chain_id()
        if actual_id != chain_id:
            raise AnchorError(f"{tar_id} belongs to chain {chain_id}, but we are connected to {actual_id}")
        found = await self._chain.checksum(tar_id, version)
        if not same_checksum(found, expected):
            raise ChecksumMismatch(f"the chain holds {found} as version {version} of {tar_id}, expected {expected}")

    async def _confirm(self, tar_id: str, version: int, expected: str) -> bool:
        deadline = time.monotonic() + CONFIRM_TIMEOUT_S
        while await self._chain.total_versions(tar_id) < version:
            if time.monotonic() > deadline:
                return False
            await asyncio.sleep(CONFIRM_INTERVAL_S)
        await self._check(tar_id, version, expected)
        return True

    # --- Background ---------------------------------------------------------

    async def run_forever(self) -> None:
        """Keep trying whatever could not be anchored while a request waited."""
        while True:
            try:
                # Every time, because a local chain can be reset under us
                await self.register_identities()
                with self._db.open() as conn:
                    rows = conn.execute("SELECT DISTINCT incident_id FROM versions WHERE anchored = 0").fetchall()
                for row in rows:
                    await self.anchor(row["incident_id"])
            except (AnchorError, ChainError, RegistryError) as exc:
                log.warning("Registry or chain not ready: %s", exc)
            except Exception:
                log.exception("Background anchoring failed, trying again")
            await asyncio.sleep(RETRY_INTERVAL_S)
