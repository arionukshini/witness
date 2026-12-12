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
from contextlib import suppress

from . import profiles
from .books import ALL_BOOKS, INCIDENTS, Book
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
        self._work = asyncio.Event()

    def wake(self) -> None:
        """There is something new to anchor, and nobody waits for it."""
        self._work.set()

    # --- Profiles and organisations -----------------------------------------

    async def register_identities(self) -> None:
        """Make sure our profiles and organisations exist as TARs on this chain."""
        async with self._busy:
            root = await self._ensure(self._profiles, "root", profiles.ROOT)
            await self._ensure(self._profiles, "custody", profiles.custody_profile(root))
            await self._ensure(self._profiles, "checkpoint", profiles.checkpoint_profile(root))
            await self._ensure(self._profiles, "line_seal", profiles.line_seal_profile(root))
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

    # --- Incidents, checkpoints and line seals ------------------------------

    async def anchor(self, owner: str, book: Book = INCIDENTS) -> bool:
        """Anchor everything still open on this TAR, oldest first."""
        async with self._busy:
            while row := self._next_unanchored(book, owner):
                try:
                    done = await self._anchor_version(book, owner, row)
                except (AnchorError, ChainError, RegistryError) as exc:
                    log.warning("%s of %s version %s is not anchored: %s", book.what, owner, row["version"], exc)
                    return False
                if not done:
                    log.warning("%s of %s version %s is not on the chain yet", book.what, owner, row["version"])
                    return False
                log.log(book.log_level, "%s of %s version %s is anchored", book.what, owner, row["version"])
        return True

    def _next_unanchored(self, book: Book, owner: str) -> sqlite3.Row | None:
        with self._db.open() as conn:
            return conn.execute(
                f"SELECT v.*, o.tar_id FROM {book.entries} v JOIN {book.owners} o USING ({book.key}) "
                f"WHERE v.{book.key} = ? AND v.anchored = 0 ORDER BY v.version LIMIT 1",
                (owner,),
            ).fetchone()

    async def _anchor_version(self, book: Book, owner: str, row: sqlite3.Row) -> bool:
        version, tar_id = row["version"], row["tar_id"]
        record = json.loads(row["record_json"])
        expected = checksum(record)
        # Never put a record on the chain that was edited after it was signed
        if not same_checksum(expected, row["checksum"]) or not self._orgs.signature_is_valid(record):
            raise AnchorError("the stored record was changed after it was signed")

        if tar_id is None:
            await self._chain.chain_id()  # no point in asking the Registry if the chain is down
            tar = await self._registry.create(record)
            tar_id = tar["id"]
            self._save_submission(book, owner, version, tar)
        else:
            on_chain = await self._chain.total_versions(tar_id)
            if on_chain < version - 1:
                raise AnchorError(f"the chain has {on_chain} versions, expected at least {version - 1}")
            if on_chain == version - 1 and self._should_submit(row):
                self._save_submission(book, owner, version, await self._registry.add_version(tar_id, record))
            elif row["registry_version"] is None:
                # We stopped between sending it and writing that down
                known = await self._registry.find(record, tar_id)
                if known:
                    self._save_submission(book, owner, version, known)

        if not await self._confirm(tar_id, version, expected):
            return False
        with self._db.open() as conn:
            conn.execute(
                f"UPDATE {book.entries} SET anchored = 1 WHERE {book.key} = ? AND version = ?", (owner, version)
            )
        return True

    @staticmethod
    def _should_submit(row: sqlite3.Row) -> bool:
        return row["submitted_at"] is None or time.time() - row["submitted_at"] > RESUBMIT_AFTER_S

    def _save_submission(self, book: Book, owner: str, version: int, tar: dict) -> None:
        with self._db.open() as conn:
            conn.execute(f"UPDATE {book.owners} SET tar_id = ? WHERE {book.key} = ?", (tar["id"], owner))
            conn.execute(
                f"UPDATE {book.entries} SET registry_version = ?, submitted_at = ? WHERE {book.key} = ? AND version = ?",
                (tar["version"], time.time(), owner, version),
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
        """Anchor whatever no request waits for, and whatever failed before."""
        while True:
            try:
                # Every time, because a local chain can be reset under us
                await self.register_identities()
                for book in ALL_BOOKS:
                    with self._db.open() as conn:
                        rows = conn.execute(f"SELECT DISTINCT {book.key} FROM {book.entries} WHERE anchored = 0").fetchall()
                    for row in rows:
                        await self.anchor(row[0], book)
            except (AnchorError, ChainError, RegistryError) as exc:
                log.warning("Registry or chain not ready: %s", exc)
            except Exception:
                log.exception("Background anchoring failed, trying again")
            with suppress(TimeoutError):
                await asyncio.wait_for(self._work.wait(), RETRY_INTERVAL_S)
            self._work.clear()
