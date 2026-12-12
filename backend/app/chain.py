"""Read-only access to TAR contracts, straight over JSON-RPC."""

import re

import httpx

# First 4 bytes of keccak256 of each signature, checked by scripts/smoke.py
TOTAL_VERSIONS = "0x0644f83a"  # totalVersions()
GET_CHECKSUM = "0x4c9c2757"  # getChecksum(uint256)

TAR_ID = re.compile(r"urn:tar:eip155\.(\d+):(0x[0-9a-fA-F]{40})")


class ChainError(Exception):
    """The chain did not answer, or not with what a TAR contract would say."""


class NoContract(ChainError):
    """The chain works but has no contract at this address."""


def split_tar_id(tar_id: str) -> tuple[int, str]:
    match = TAR_ID.fullmatch(tar_id)
    if not match:
        raise ChainError(f"Not a TAR id: {tar_id}")
    return int(match[1]), match[2]


class Chain:
    def __init__(self, rpc_url: str, client: httpx.AsyncClient):
        self.rpc_url = rpc_url
        self._client = client

    async def _rpc(self, method: str, params: list, timeout: float = 15) -> str:
        payload = {"jsonrpc": "2.0", "id": 1, "method": method, "params": params}
        try:
            response = await self._client.post(self.rpc_url, json=payload, timeout=timeout)
            answer = response.json()
        except (httpx.HTTPError, ValueError) as exc:
            raise ChainError(f"{method} failed: {exc!r}") from exc
        if not isinstance(answer, dict) or not isinstance(answer.get("result"), str):
            raise ChainError(f"{method} failed: {str(answer)[:300]}")
        return answer["result"]

    async def _call(self, tar_id: str, data: str) -> str:
        _, address = split_tar_id(tar_id)
        result = await self._rpc("eth_call", [{"to": address, "data": data}, "latest"])
        if result == "0x":
            raise NoContract(f"No contract at {address}")
        if len(result) != 66:
            raise ChainError(f"Unexpected answer from {address}: {result[:100]}")
        return result

    async def chain_id(self, timeout: float = 15) -> int:
        return int(await self._rpc("eth_chainId", [], timeout), 16)

    async def total_versions(self, tar_id: str) -> int:
        return int(await self._call(tar_id, TOTAL_VERSIONS), 16)

    async def checksum(self, tar_id: str, version: int) -> str:
        """Version n lives at index n - 1."""
        return await self._call(tar_id, GET_CHECKSUM + f"{version - 1:064x}")
