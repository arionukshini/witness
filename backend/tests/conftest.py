"""A stand-in for the Registry, the chain and BCBCTI, with the faults we saw in the real ones.

It sits behind the HTTP client, so the tests also cover registry.py and chain.py.
"""

import base64
import hashlib
import json
import time

import httpx
import pytest
from fastapi.testclient import TestClient

from app import anchoring, exchange, recorder
from app.chain import GET_CHECKSUM, TOTAL_VERSIONS, Chain
from app.config import Settings
from app.jcs import canonicalize
from app.main import create_app
from app.registry import Registry
from app.taxii import Taxii


class FakeCompellio:
    def __init__(self):
        self.contracts: dict[str, list[str]] = {}
        self.stored: list[dict] = []
        self.chain_up = True
        self.registry_up = True
        # The next PUT returns 201 but never reaches the chain
        self.lose_next_put = False
        # The next write succeeds but the Registry answers 500
        self.fail_after_next_write = False
        self.exchange_up = True
        self.collection: list[tuple[dict, dict]] = []  # STIX object and manifest entry

    def handle(self, request: httpx.Request) -> httpx.Response:
        if request.url.host == "chain":
            return self._chain(json.loads(request.content))
        if request.url.host == "exchange":
            return self._exchange(request)
        if not self.registry_up:
            raise httpx.ConnectError("Registry is down")
        return self._registry(request)

    def _registry(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path.removeprefix("/api/v1/TAR").removeprefix("/")
        if request.method == "GET":
            raw = path.startswith("version/raw/")
            path = path.replace("raw/", "", 1)
            tar_id, version = path, None
            if path.startswith("version/"):
                tar_id, _, number = path.removeprefix("version/").rpartition(":")
                version = int(number)
            found = [t for t in self.stored if t["id"] == tar_id and version in (None, t["version"])]
            if not found:
                return httpx.Response(404)
            return httpx.Response(200, text=found[-1]["raw"]) if raw else httpx.Response(200, json=self._view(found[-1]))
        if path == "find":
            needles = json.loads(request.content).values()
            found = [self._view(t) for t in self.stored if any(needle in t["raw"] for needle in needles)]
            return httpx.Response(200, json=found) if found else httpx.Response(404)

        digest = hashlib.sha256(request.content).hexdigest()
        if request.method == "POST":
            if not self.chain_up:
                return httpx.Response(500, text="Contract deployment failed")
            address = f"0x{len(self.contracts) + 1:040x}"
            self.contracts[address] = [digest]
            tar_id, version = f"urn:tar:eip155.31337:{address}", 1
        else:
            tar_id = path
            version = sum(t["id"] == tar_id for t in self.stored) + 1
            if self.chain_up and not self.lose_next_put:
                self.contracts[tar_id.rpartition(":")[2]].append(digest)
            self.lose_next_put = False
        tar = {"id": tar_id, "version": version, "checksum": "0x" + digest.upper(), "raw": request.content.decode()}
        self.stored.append(tar)
        if self.fail_after_next_write:
            self.fail_after_next_write = False
            return httpx.Response(500, text="Receipt was null")
        return httpx.Response(201, json=self._view(tar))

    @staticmethod
    def _view(tar: dict) -> dict:
        return {"id": tar["id"], "version": tar["version"], "checksum": tar["checksum"], "data": json.loads(tar["raw"])}

    def _chain(self, call: dict) -> httpx.Response:
        if not self.chain_up:
            raise httpx.ConnectError("Chain is down")
        if call["method"] == "eth_chainId":
            return self._result(hex(31337))
        target = call["params"][0]
        checksums = self.contracts.get(target["to"])
        if checksums is None:
            return self._result("0x")
        if target["data"] == TOTAL_VERSIONS:
            return self._result(f"0x{len(checksums):064x}")
        index = int(target["data"].removeprefix(GET_CHECKSUM), 16)
        return self._result("0x" + checksums[index])

    def _exchange(self, request: httpx.Request) -> httpx.Response:
        if not self.exchange_up:
            raise httpx.ConnectError("BCBCTI is down")
        assert request.headers["accept"] == "application/taxii+json;version=2.1"
        path = request.url.path.removeprefix("/api/collections/default")
        if request.method == "GET":
            after = request.url.params.get("added_after", "")
            found = [pair for pair in self.collection if pair[1]["date_added"] >= after]
            return httpx.Response(200, json={"objects": [pair[path == "/manifest"] for pair in found]} if found else {})
        objects = json.loads(request.content)["objects"]
        for item in objects:
            self.publish(item)
        return httpx.Response(202, json={"id": "1", "status": "complete", "success_count": len(objects)})

    def publish(self, item: dict, described: dict | None = None) -> None:
        """Register an object. `described` lets the TAR describe a different one, as after tampering.

        Like the real BCBCTI, the TAR is not canonical JSON and names the hash in base64.
        """
        digest = hashlib.sha256(canonicalize(described or item)).digest()
        bundle = {"objects": [{"type": "artifact", "hashes": {"SHA-256": base64.b64encode(digest).decode()}}]}
        body = json.dumps({"bundle": bundle, "@type": "stixBundle", "n": len(self.collection)}).encode()
        tar = json.loads(self._registry(httpx.Request("POST", "http://registry/api/v1/TAR", content=body)).content)
        self.collection.append((item, {
            "id": item["id"],
            "version": item["modified"],
            "date_added": f"2026-12-13T10:00:00.{len(self.collection):06d}Z",
            "x_bcbcti_registry_tar_id": tar["id"],
            "x_bcbcti_registry_version_id": 1,
        }))

    @staticmethod
    def _result(value: str) -> httpx.Response:
        return httpx.Response(200, json={"jsonrpc": "2.0", "id": 1, "result": value})


@pytest.fixture
def compellio() -> FakeCompellio:
    return FakeCompellio()


@pytest.fixture
def settings(tmp_path) -> Settings:
    return Settings(
        registry_url="http://registry",
        chain_rpc="http://chain",
        chain_id=31337,
        agent_token="test-token",
        explorer_url=None,
        data_dir=tmp_path / "data",
        keys_dir=tmp_path / "keys",
        exchange_url="http://exchange",
    )


@pytest.fixture
def api(compellio, settings, monkeypatch):
    """A running backend with its three organisations registered."""
    monkeypatch.setattr(anchoring, "CONFIRM_TIMEOUT_S", 0.1)
    monkeypatch.setattr(anchoring, "CONFIRM_INTERVAL_S", 0.01)
    monkeypatch.setattr(anchoring, "RESUBMIT_AFTER_S", 0)
    monkeypatch.setattr(anchoring, "RETRY_INTERVAL_S", 0.05)
    monkeypatch.setattr(exchange, "SYNC_INTERVAL_S", 0.05)
    monkeypatch.setattr(recorder, "WATCH_INTERVAL_S", 0.05)
    client = httpx.AsyncClient(transport=httpx.MockTransport(compellio.handle))
    app = create_app(
        settings,
        Registry(settings.registry_url, client),
        Chain(settings.chain_rpc, client),
        Taxii(settings.exchange_url, client),
    )
    with TestClient(app) as test_client:
        wait_until(lambda: all(org["tarId"] for org in test_client.get("/api/orgs").json()))
        yield test_client


def wait_until(condition, timeout: float = 5) -> None:
    deadline = time.monotonic() + timeout
    while not condition():
        assert time.monotonic() < deadline, "Timed out waiting"
        time.sleep(0.02)
