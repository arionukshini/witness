"""Client for Compellio's BCBCTI, a TAXII 2.1 server that registers every STIX object as a TAR."""

import asyncio
import time

import httpx

MEDIA_TYPE = "application/taxii+json;version=2.1"
COLLECTION = "/api/collections/default"
PAGE = 1000  # infra/docker-compose.yml allows this many

POLL_INTERVAL_S = 0.5
REGISTER_TIMEOUT_S = 90


class ExchangeError(Exception):
    """BCBCTI did not answer, or refused what we sent."""


class Taxii:
    def __init__(self, url: str, client: httpx.AsyncClient):
        self._url = url
        self._client = client

    async def _request(self, method: str, path: str, *, timeout: float = 60, **kwargs) -> dict:
        headers = {"Accept": MEDIA_TYPE}
        if "json" in kwargs:
            headers["Content-Type"] = MEDIA_TYPE
        try:
            response = await self._client.request(
                method, f"{self._url}{path}", headers=headers, timeout=timeout, **kwargs
            )
        except httpx.HTTPError as exc:
            raise ExchangeError(f"The threat exchange does not answer: {exc!r}") from exc
        if response.is_error:
            raise ExchangeError(f"{method} {path} returned {response.status_code}: {response.text[:300]}")
        try:
            return response.json()
        except ValueError as exc:
            raise ExchangeError("The threat exchange sent something that is not JSON") from exc

    async def is_up(self) -> bool:
        try:
            await self._request("GET", COLLECTION, timeout=3)
            return True
        except ExchangeError:
            return False

    async def publish(self, objects: list[dict]) -> None:
        """Returns when every object is registered as a TAR. Objects it already has are fine."""
        status = await self._request("POST", f"{COLLECTION}/objects", json={"objects": objects})
        deadline = time.monotonic() + REGISTER_TIMEOUT_S
        while status["status"] != "complete":
            if time.monotonic() > deadline:
                raise ExchangeError("The threat exchange did not finish registering in time")
            await asyncio.sleep(POLL_INTERVAL_S)
            status = await self._request("GET", f"/api/status/{status['id']}")
        problems = [f["message"] for f in status.get("failures", []) if f["message"] != "duplicate object"]
        if problems:
            raise ExchangeError(f"The threat exchange refused an object: {problems[0]}")

    async def added_after(self, moment: str | None) -> list[tuple[dict, dict]]:
        """New objects, each with the manifest entry that names its TAR."""
        params = {"limit": PAGE} | ({"added_after": moment} if moment else {})
        manifest = (await self._request("GET", f"{COLLECTION}/manifest", params=params)).get("objects", [])
        if not manifest:
            return []
        objects = (await self._request("GET", f"{COLLECTION}/objects", params=params)).get("objects", [])
        by_version = {(item["id"], item.get("modified") or item.get("created")): item for item in objects}
        return [
            (by_version[key], entry)
            for entry in manifest
            if (key := (entry["id"], entry["version"])) in by_version and entry.get("x_bcbcti_registry_tar_id")
        ]
