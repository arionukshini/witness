"""Registry round trip: do our checksums equal the Registry's and the chain's?

Registers our TAR profiles, an organisation and an incident, adds a second
version to the incident, then reads everything back from the Registry and straight from the
chain over JSON-RPC.

Usage: python backend/scripts/smoke.py [--write-vector]
Exit codes: 0 all match, 1 something does not match, 2 a service failed.
"""

import argparse
import base64
import json
import os
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import httpx
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "backend"))

from app import profiles  # noqa: E402
from app.jcs import canonicalize, checksum, sha256_hex  # noqa: E402

REGISTRY_URL = os.environ.get("REGISTRY_URL", "http://127.0.0.1:6060").rstrip("/")
CHAIN_RPC = os.environ.get("CHAIN_RPC", "http://127.0.0.1:8545")
VECTOR_PATH = ROOT / "docs" / "jcs-test-vector.json"

# First 4 bytes of keccak256 of the signature
SELECTORS = {
    "totalVersions()": "0x0644f83a",
    "getChecksum(uint256)": "0x4c9c2757",
}

CHAIN_TIMEOUT_S = 30


class ServiceError(Exception):
    """The Registry or the chain could not answer."""


def now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def same(a: str | None, b: str | None) -> bool:
    return a is not None and b is not None and a.lower() == b.lower()


# --- Registry -------------------------------------------------------------


def registry(client: httpx.Client, method: str, path: str, data: dict | None = None) -> dict:
    """Call the Registry. Bodies go out as the exact canonical bytes."""
    body = canonicalize(data) if data is not None else None
    headers = {"Content-Type": "application/json"} if body is not None else {}
    started = time.perf_counter()
    try:
        response = client.request(method, f"{REGISTRY_URL}{path}", content=body, headers=headers)
    except httpx.HTTPError as exc:
        raise ServiceError(f"Registry at {REGISTRY_URL} did not answer: {exc}") from exc
    elapsed = time.perf_counter() - started
    print(f"  {method:<4} {path}  ->  {response.status_code} in {elapsed:.2f} s")
    if response.is_error:
        raise ServiceError(f"{method} {path} returned {response.status_code}: {response.text[:800]}")
    return response.json()


def register_profile(client: httpx.Client, data: dict) -> str:
    """Profiles never change, so use the one that is already there."""
    body = canonicalize({"data": canonicalize(data).decode("utf-8")})
    try:
        found = client.post(f"{REGISTRY_URL}/api/v1/TAR/find", content=body, headers={"Content-Type": "application/json"})
    except httpx.HTTPError as exc:
        raise ServiceError(f"Registry at {REGISTRY_URL} did not answer: {exc}") from exc
    if found.status_code == 200:
        return found.json()[0]["id"]
    return registry(client, "POST", "/api/v1/TAR", data)["id"]


# --- Chain ----------------------------------------------------------------


def rpc(client: httpx.Client, method: str, params: list) -> str:
    payload = {"jsonrpc": "2.0", "id": 1, "method": method, "params": params}
    try:
        response = client.post(CHAIN_RPC, json=payload)
        response.raise_for_status()
        answer = response.json()
    except (httpx.HTTPError, ValueError) as exc:
        raise ServiceError(f"Chain RPC at {CHAIN_RPC} failed on {method}: {exc}") from exc
    if "error" in answer:
        raise ServiceError(f"{method} failed: {answer['error']}")
    return answer["result"]


def check_selectors(client: httpx.Client) -> bool:
    """Let the node hash the signatures, so we need no keccak package."""
    good = True
    for signature, selector in SELECTORS.items():
        try:
            digest = rpc(client, "web3_sha3", ["0x" + signature.encode().hex()])
        except ServiceError as exc:
            print(f"  {signature:<22} {selector}  not checked, node has no web3_sha3 ({exc})")
            continue
        ok = digest[:10] == selector
        good &= ok
        print(f"  {signature:<22} {selector}  {'ok' if ok else 'WRONG, keccak256 says ' + digest[:10]}")
    return good


def eth_call(client: httpx.Client, address: str, data: str) -> str:
    return rpc(client, "eth_call", [{"to": address, "data": data}, "latest"])


def total_versions(client: httpx.Client, address: str) -> int:
    result = eth_call(client, address, SELECTORS["totalVersions()"])
    if result == "0x":
        raise ServiceError(f"No TAR contract at {address}")
    return int(result, 16)


def get_checksum(client: httpx.Client, address: str, index: int) -> str:
    """Read one checksum. A bytes32 return value is exactly 32 bytes."""
    result = eth_call(client, address, SELECTORS["getChecksum(uint256)"] + f"{index:064x}")
    if len(result) != 66:
        raise ServiceError(f"getChecksum({index}) is not a bytes32: {result}")
    return result


def wait_for_versions(client: httpx.Client, address: str, expected: int) -> int:
    """Give a slow chain time to show the version. Returns what it ends up with."""
    deadline = time.monotonic() + CHAIN_TIMEOUT_S
    while True:
        count = total_versions(client, address)
        if count >= expected or time.monotonic() > deadline:
            return count
        time.sleep(0.5)


# --- Sample data (contract sections 4 and 5) --------------------------------


def organization(key: Ed25519PrivateKey, profile: str) -> dict:
    return {
        "@context": profile,
        "type": "WitnessOrganization",
        "schema": 1,
        "orgId": "northpeak",
        "name": "NorthPeak IT",
        "role": "msp",
        "alg": "Ed25519",
        "publicKey": base64.b64encode(key.public_key().public_bytes_raw()).decode(),
        "createdAt": now(),
    }


def custody_record(key: Ed25519PrivateKey, profile: str, org_tar: str, seq: int, event: str, summary: str,
                   trigger: dict | None, evidence: list, prev: str | None) -> dict:
    record = {
        "@context": profile,
        "type": "WitnessCustodyRecord",
        "schema": 1,
        "incidentId": "INC-2026-0042",
        "title": "Unauthorized root login on srv01",
        "seq": seq,
        "event": event,
        "at": now(),
        "actor": {"orgId": "northpeak", "orgTar": org_tar, "by": "agent@srv01"},
        "summary": summary,
        "trigger": trigger,
        "evidence": evidence,
        "evidenceSetSha256": sha256_hex(canonicalize(evidence)),
        "prevChecksum": prev,
        "handover": None,
    }
    signature = key.sign(canonicalize(record))
    record["signature"] = {
        "alg": "Ed25519",
        "orgId": "northpeak",
        "value": base64.b64encode(signature).decode(),
    }
    return record


# --- Round trip -------------------------------------------------------------


def contract_address(tar_id: str, chain_id: int) -> str:
    prefix = f"urn:tar:eip155.{chain_id}:"
    if not tar_id.startswith(prefix):
        raise ServiceError(f"TAR id {tar_id} does not belong to chain {chain_id}")
    address = tar_id.removeprefix(prefix)
    return address if address.lower().startswith("0x") else "0x" + address


def compare(client: httpx.Client, label: str, tar_id: str, chain_id: int, sent: list[dict]) -> bool:
    """Print one line per version and say whether all three sources agree."""
    address = contract_address(tar_id, chain_id)
    on_chain = wait_for_versions(client, address, len(sent))
    good = on_chain == len(sent)
    rows = []
    for version, data in enumerate(sent, start=1):
        stored = registry(client, "GET", f"/api/v1/TAR/version/{tar_id}:{version}")
        local = checksum(data)
        chain = get_checksum(client, address, version - 1) if version <= on_chain else None
        data_ok = canonicalize(stored["data"]) == canonicalize(data)
        ok = stored["version"] == version and data_ok and same(local, stored["checksum"]) and same(local, chain)
        good &= ok
        rows.append((version, local, stored["checksum"], chain, ok))

    latest = registry(client, "GET", f"/api/v1/TAR/{tar_id}")
    latest_ok = latest["version"] == len(sent) and same(latest["checksum"], checksum(sent[-1]))
    good &= latest_ok

    print(f"\n{label}  {tar_id}")
    print(f"  totalVersions() = {on_chain}, expected {len(sent)}")
    print(f"  Registry latest = version {latest['version']} {'ok' if latest_ok else 'WRONG'}")
    for version, local, stored_checksum, chain, ok in rows:
        print(f"  version {version}: {'MATCH' if ok else 'MISMATCH'}")
        print(f"    local     {local}")
        print(f"    registry  {stored_checksum.lower()}")
        print(f"    chain     {chain or 'missing'}")
    print()
    return good


def run(client: httpx.Client, write_vector: bool) -> bool:
    chain_id = int(rpc(client, "eth_chainId", []), 16)
    print(f"Chain {chain_id} at {CHAIN_RPC}, Registry at {REGISTRY_URL}\n\nFunction selectors")
    good = check_selectors(client)

    print("\nRegistry calls")
    root = register_profile(client, profiles.ROOT)
    custody = register_profile(client, profiles.custody_profile(root))
    organizations = register_profile(client, profiles.organization_profile(root))

    key = Ed25519PrivateKey.generate()
    org = organization(key, organizations)
    org_tar = registry(client, "POST", "/api/v1/TAR", org)["id"]

    line = "Dec 13 09:14:05 srv01 sshd[812]: Accepted password for root from 185.220.101.7 port 51122 ssh2"
    content = (line + "\n").encode()
    evidence = [{
        "evidenceId": "EV-0001",
        "name": "auth.log",
        "source": "srv01:/var/log/auth.log",
        "sha256": sha256_hex(content),
        "size": len(content),
        "collectedAt": now(),
        "collectedBy": "northpeak",
    }]
    first = custody_record(key, custody, org_tar, 1, "SEALED", "Auto-sealed after detection: root login from 185.220.101.7",
                           {"rule": "root-login", "line": line}, evidence, None)
    incident = registry(client, "POST", "/api/v1/TAR", first)["id"]
    # Quotes, a backslash, a tab and non-ASCII text, to exercise the canonicaliser
    second = custody_record(key, custody, org_tar, 2, "NOTE", 'Prishtinë office confirms: "not us" \\ ticket\t#42 → isolate srv01',
                            None, evidence, checksum(first))
    registry(client, "PUT", f"/api/v1/TAR/{incident}", second)

    good &= compare(client, "Organisation", org_tar, chain_id, [org])
    good &= compare(client, "Incident", incident, chain_id, [first, second])

    if write_vector and good:
        vector = {
            "input": second,
            "canonical": canonicalize(second).decode("utf-8"),
            "sha256": sha256_hex(canonicalize(second)),
        }
        VECTOR_PATH.write_bytes((json.dumps(vector, indent=2, ensure_ascii=False) + "\n").encode("utf-8"))
        print(f"Wrote {VECTOR_PATH.relative_to(ROOT).as_posix()}")
    return good


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--write-vector", action="store_true",
                        help="save the incident's second version as docs/jcs-test-vector.json")
    args = parser.parse_args()
    # Windows consoles may not be UTF-8
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")

    try:
        # A deploy takes the Registry several seconds
        with httpx.Client(timeout=120) as client:
            good = run(client, args.write_vector)
    except ServiceError as exc:
        print(f"\nFAILED: {exc}", file=sys.stderr)
        return 2
    print("All checksums match." if good else "MISMATCH: see the rows above.")
    return 0 if good else 1


if __name__ == "__main__":
    sys.exit(main())
