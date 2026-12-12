"""Compare our database, the Registry and the chain for one TAR, all read now.

Our side is recomputed from the stored records. The checksum column is not
used, because an insider could have rewritten that too.
"""

import json
import sqlite3

from .chain import Chain, ChainError, NoContract, split_tar_id
from .clock import now_iso
from .errors import ApiError
from .jcs import checksum, same_checksum, sha256_hex
from .registry import Registry, RegistryError


def record_checksum(record_json: str) -> str:
    """Recompute a checksum from stored text, even if someone broke the JSON."""
    try:
        return checksum(json.loads(record_json))
    except ValueError:
        return "0x" + sha256_hex(record_json.encode("utf-8", "surrogatepass"))


def onchain_verdict(rows: list[dict], chain_total: int, db_total: int) -> str:
    """`rows` need dbChecksum, registryChecksum, chainChecksum and anchored."""
    # A version still on its way to the chain is not a contradiction
    settled = [row for row in rows if row["anchored"] or row["chainChecksum"]]
    if any(not same_checksum(row["dbChecksum"], row["chainChecksum"]) for row in settled):
        return "db_tampered"
    if any(not same_checksum(row["registryChecksum"], row["chainChecksum"]) for row in settled):
        return "registry_mismatch"
    return "chain_has_newer_versions" if chain_total > db_total else "consistent"


async def onchain_report(
    registry: Registry, chain: Chain, tar_id: str | None, versions: list[sqlite3.Row], db_total: int
) -> dict:
    """`versions` may leave out old ones. `db_total` counts them all."""
    if not tar_id:
        raise ApiError(409, "not_anchored", "This is still being anchored. Try again in a few seconds.")
    try:
        chain_id = await chain.chain_id()
        if chain_id != split_tar_id(tar_id)[0]:
            raise ApiError(409, "wrong_chain", f"{tar_id} is not on chain {chain_id}.")
        try:
            chain_total = await chain.total_versions(tar_id)
        except NoContract:
            chain_total = 0
        rows = []
        for row in versions:
            version = row["version"]
            stored = await registry.get(tar_id, row["registry_version"] or version)
            rows.append({
                "version": version,
                "dbChecksum": record_checksum(row["record_json"]),
                "registryChecksum": stored["checksum"].lower() if stored else None,
                "chainChecksum": await chain.checksum(tar_id, version) if version <= chain_total else None,
                "anchored": bool(row["anchored"]),
            })
    except ChainError as exc:
        raise ApiError(503, "chain_unreachable", str(exc)) from exc
    except RegistryError as exc:
        raise ApiError(503, "registry_unreachable", str(exc)) from exc
    verdict = onchain_verdict(rows, chain_total, db_total)
    for row in rows:
        del row["anchored"]
        row["match"] = same_checksum(row["dbChecksum"], row["registryChecksum"]) and same_checksum(
            row["dbChecksum"], row["chainChecksum"]
        )
    return {
        "tarId": tar_id,
        "chainId": chain_id,
        "rpc": chain.rpc_url,
        "checkedAt": now_iso(),
        "chainTotalVersions": chain_total,
        "dbVersions": db_total,
        "rows": rows,
        "verdict": verdict,
    }
