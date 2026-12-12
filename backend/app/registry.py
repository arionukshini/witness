"""Client for the Compellio Registry API.

Three things we observed shape this file (docs/compellio-notes.md):
the Registry hashes the exact bytes it is sent, it breaks on parallel writes,
and a failed request may still have gone through.
"""

import asyncio
import logging

import httpx

from .jcs import canonicalize, checksum, same_checksum

log = logging.getLogger("witness.registry")


class RegistryError(Exception):
    """The Registry did not answer, or answered with an error."""


class Registry:
    def __init__(self, url: str, client: httpx.AsyncClient):
        self._url = f"{url}/api/v1/TAR"
        self._client = client
        self._write_lock = asyncio.Lock()

    async def _request(self, method: str, path: str, body: bytes | None = None, timeout: float = 120) -> httpx.Response:
        headers = {"Content-Type": "application/json"} if body is not None else {}
        try:
            return await self._client.request(
                method, f"{self._url}{path}", content=body, headers=headers, timeout=timeout
            )
        except httpx.HTTPError as exc:
            raise RegistryError(f"{method} {path or '/'} failed: {exc!r}") from exc

    @staticmethod
    def _json(response: httpx.Response):
        if response.is_error:
            request = response.request
            raise RegistryError(f"{request.method} {request.url.path} returned {response.status_code}: {response.text[:300]}")
        try:
            return response.json()
        except ValueError as exc:
            raise RegistryError("The Registry sent something that is not JSON") from exc

    def exclusive(self) -> asyncio.Lock:
        """Hold this while another program writes to the same Registry."""
        return self._write_lock

    async def is_up(self) -> bool:
        try:
            # Any TAR that does not exist: a healthy Registry says 404
            return (await self._request("GET", "/urn:tar:health", timeout=3)).status_code == 404
        except RegistryError:
            return False

    async def get(self, tar_id: str, version: int | None = None) -> dict | None:
        path = f"/{tar_id}" if version is None else f"/version/{tar_id}:{version}"
        response = await self._request("GET", path, timeout=15)
        return None if response.status_code == 404 else self._json(response)

    async def raw(self, tar_id: str, version: int) -> bytes | None:
        """The exact bytes that were registered. Not everybody sends canonical JSON."""
        response = await self._request("GET", f"/version/raw/{tar_id}:{version}", timeout=15)
        if response.status_code == 404:
            return None
        if response.is_error:
            raise RegistryError(f"Reading {tar_id} version {version} returned {response.status_code}")
        return response.content

    async def find(self, data: dict, tar_id: str | None = None) -> dict | None:
        """Find the newest version that holds exactly this data."""
        # `find` matches text anywhere in what is stored, so the whole record works
        body = canonicalize({"data": canonicalize(data).decode("utf-8")})
        response = await self._request("POST", "/find", body, timeout=15)
        if response.status_code == 404:
            return None
        matches = [
            tar for tar in self._json(response)
            if same_checksum(tar["checksum"], checksum(data)) and tar_id in (None, tar["id"])
        ]
        return max(matches, key=lambda tar: tar["version"], default=None)

    async def create(self, data: dict) -> dict:
        """Register a new TAR. Never makes a second one for the same data."""
        async with self._write_lock:
            known = await self.find(data)
            if known:
                log.info("Already registered as %s", known["id"])
                return known
            try:
                written = self._json(await self._request("POST", "", canonicalize(data)))
            except RegistryError:
                written = await self.find(data)
                if not written:
                    raise
                log.warning("The Registry reported an error but had registered %s", written["id"])
            return await self._confirm(written, data)

    async def add_version(self, tar_id: str, data: dict) -> dict:
        async with self._write_lock:
            before = await self.get(tar_id)
            if before is None:
                raise RegistryError(f"The Registry does not know {tar_id}")
            try:
                written = self._json(await self._request("PUT", f"/{tar_id}", canonicalize(data)))
            except RegistryError:
                written = await self.find(data, tar_id)
                if not written or written["version"] <= before["version"]:
                    raise
                log.warning("The Registry reported an error but had stored version %s", written["version"])
            return await self._confirm(written, data)

    async def _confirm(self, written: dict, data: dict) -> dict:
        """Read the version back: is it what we sent?"""
        stored = await self.get(written["id"], written["version"])
        if not stored or not same_checksum(stored["checksum"], checksum(data)):
            raise RegistryError(f"The Registry stored something else as {written['id']} version {written['version']}")
        return stored
