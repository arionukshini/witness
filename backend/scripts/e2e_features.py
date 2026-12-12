"""Walk through the recorder, the threat exchange, redaction and reports, for real.

Plays two servers: srv01 at NorthPeak, which is attacked, and clinic01 at Lumen,
which is warned. Also plants a false warning straight into BCBCTI, and goes
silent like an agent that was killed.

The backend, Registry, BCBCTI and chain must be running, on this machine.
Usage: python backend/scripts/e2e_features.py
Exit codes: 0 everything behaved, 1 something did not.
"""

import base64
import hashlib
import io
import json
import os
import sys
import time
import zipfile
from datetime import datetime, timezone
from pathlib import Path

import httpx

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.config import load_settings  # noqa: E402
from app.jcs import checksum, same_checksum  # noqa: E402
from e2e import Failed, expect, ok, sha256  # noqa: E402

HOST = "e2e01"
SOURCE = f"{HOST}:/var/log/auth.log"
ATTACKER = "185.220.101.7"
QUIET = [
    f"Dec 13 09:10:00 {HOST} clinic-app[300]: patient Arta Hoxha opened by dr.krasniqi@lumen.example",
    f"Dec 13 09:12:00 {HOST} CRON[820]: pam_unix(cron:session): session opened for user backup",
]
ATTACK = [
    f"Dec 13 09:13:58 {HOST} sshd[809]: Failed password for root from {ATTACKER} port 51090 ssh2",
    f"Dec 13 09:14:05 {HOST} sshd[812]: Accepted password for root from {ATTACKER} port 51122 ssh2",
    f"Dec 13 09:14:09 {HOST} useradd[871]: new user: name=backdoor, UID=1004, GID=1004",
]
TAXII = {"Accept": "application/taxii+json;version=2.1", "Content-Type": "application/taxii+json;version=2.1"}


def text(*lines: str) -> bytes:
    return "".join(f"{line}\n" for line in lines).encode()


def until(what: str, condition, timeout: float = 90):
    start = time.monotonic()
    while not (result := condition()):
        if time.monotonic() - start > timeout:
            raise Failed(f"{what} (waited {timeout:.0f} s)")
        time.sleep(0.5)
    print(f"  ok  {what} ({time.monotonic() - start:.1f} s)")
    return result


def on_chain(settings, tar_id: str, version: int) -> str:
    call = {"to": tar_id.rpartition(":")[2], "data": f"0x4c9c2757{version - 1:064x}"}
    payload = {"jsonrpc": "2.0", "id": 1, "method": "eth_call", "params": [call, "latest"]}
    return httpx.post(settings.chain_rpc, json=payload, timeout=15).json()["result"]


def run(client: httpx.Client) -> None:
    settings = load_settings()
    agent = {"X-Witness-Agent-Token": settings.agent_token}

    print("Services")
    expect(ok(client.get("/api/health")).json()["exchange"] == "ok", "the threat exchange is up")

    def checkpoint(content: bytes, intact: bool = True, **extra) -> dict:
        file = {"source": SOURCE, "sha256": sha256(content), "size": len(content), "intact": intact}
        body = {"hostname": HOST, "intervalSeconds": 60, "files": [file], **extra}
        return ok(client.post("/api/agent/checkpoint", headers=agent, json=body)).json()

    print("Recorder")
    quiet = text(*QUIET)
    checkpoint(quiet)
    seq = checkpoint(quiet)["seq"]

    def host() -> dict:
        return ok(client.get(f"/api/hosts/northpeak.{HOST}")).json()

    until("the checkpoints are anchored", lambda: host()["anchoredCount"] == host()["checkpointCount"])
    expect(ok(client.get(f"/api/hosts/northpeak.{HOST}/onchain")).json()["verdict"] == "consistent",
           "database, Registry and chain agree on every checkpoint")

    print("Seal")
    sealed = quiet + text(*ATTACK)
    meta = {
        "incidentId": None, "title": f"Unauthorized root login on {HOST}", "hostname": HOST, "rule": "root-login",
        "line": ATTACK[1], "detectedAt": datetime.now(timezone.utc).isoformat(), "sources": {"auth.log": SOURCE},
        "checkpointSeq": seq,
    }
    seal = ok(client.post(
        "/api/agent/seal", headers=agent, data={"meta": json.dumps(meta)}, files=[("files[]", ("auth.log", sealed))]
    )).json()
    url = f"/api/incidents/{seal['incidentId']}"
    manifest = read(ok(client.get(f"{url}/package")).content, "witness-package.json")
    [proof] = manifest["recorder"]
    [file] = proof["data"]["files"]
    expect(sha256(sealed[: file["size"]]) == file["sha256"], "the sealed log starts with what the checkpoint recorded")
    expect(same_checksum(on_chain(settings, proof["tarId"], proof["version"]), checksum(proof["data"])),
           "and that checkpoint is on the chain")

    print("Share the attacker with the other organisations")
    found = {item["value"]: item for item in ok(client.get(f"{url}/indicators")).json()}
    expect(found[ATTACKER]["suggested"] and found["backdoor"]["suggested"], "the attacker and the back door are suggested")
    started = time.monotonic()
    chosen = [{"kind": "ip", "value": ATTACKER}, {"kind": "user", "value": "backdoor"}]
    detail = ok(client.post(f"{url}/share", json={"actingOrg": "northpeak", "indicators": chosen})).json()
    shared = detail["versions"][-1]["record"]["share"]["indicators"]
    expect(len(shared) == 2, f"two warnings registered through BCBCTI in {time.monotonic() - started:.1f} s")
    bundle = httpx.get(f"{settings.registry_url}/api/v1/TAR/{shared[0]['tarId']}", timeout=15).json()["data"]
    expect(base64.b64decode(bundle["bundle"]["objects"][0]["hashes"]["SHA-256"]).hex() == shared[0]["sha256"],
           "its TAR holds the hash, not the warning")
    private = ok(client.get(bundle["bundle"]["objects"][0]["url"])).json()
    expect(private["id"] == shared[0]["stixId"], "the address in the TAR leads to the private STIX object")

    warnings = ok(client.get("/api/agent/threats", params={"orgId": "lumen"}, headers=agent)).json()
    mine = next((item for item in warnings if item["stixId"] == shared[0]["stixId"]), None)
    expect(mine is not None and mine["value"] == ATTACKER, "Lumen's agents now look out for the attacker")

    print("Somebody plants a false warning in BCBCTI")
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")
    fake_id = f"indicator--00000000-0000-4000-8000-{int(time.time()):012d}"
    fake = {
        "type": "indicator", "spec_version": "2.1", "id": fake_id, "created": now, "modified": now, "valid_from": now,
        "name": "Attacks from 10.20.0.5", "pattern": "[ipv4-addr:value = '10.20.0.5']", "pattern_type": "stix",
        "x_witness_signature": {"alg": "Ed25519", "orgId": "northpeak", "value": "AAAA"},
    }
    httpx.post(f"{settings.exchange_url}/api/collections/default/objects", headers=TAXII, json={"objects": [fake]},
               timeout=60).raise_for_status()
    planted = until("it appears in the exchange", lambda: next(
        (item for item in ok(client.get("/api/threats")).json() if item["stixId"] == fake_id), None))
    expect(planted["checks"] == {"content": True, "chain": True, "signature": False} and not planted["trusted"],
           "its TAR is genuine, but nobody we know signed it")
    warnings = ok(client.get("/api/agent/threats", params={"orgId": "lumen"}, headers=agent)).json()
    expect(all(item["stixId"] != fake_id for item in warnings), "no agent gets it")

    print("The attacker tries the next victim")
    body = {"orgId": "lumen", "hostname": "clinic01", "stixId": shared[0]["stixId"], "action": "blocked",
            "line": f"Failed password for root from {ATTACKER}", "seenAt": datetime.now(timezone.utc).isoformat()}
    ok(client.post("/api/agent/sighting", headers=agent, json=body))
    until("Lumen's sighting is registered as a TAR too", lambda: any(
        item["stixId"] == shared[0]["stixId"] and item["sightings"] and item["sightings"][0]["tarId"]
        for item in ok(client.get("/api/threats")).json()))

    print("Redacted copy for the insurer")
    lines = ok(client.get(f"{url}/evidence/EV-0001/lines")).json()["lines"]
    hide = [line["n"] for line in lines if line["personal"]]
    expect(hide == [1], "the line with the patient is suggested")
    body = {"actingOrg": "lumen", "recipient": "Insurer", "reason": "Patient data", "files": {"EV-0001": hide}}
    detail = ok(client.post(f"{url}/redacted", json=body)).json()
    content = ok(client.get(f"{url}/redacted/{detail['versions'][-1]['version']}")).content
    copy = read(content, "witness-redacted.json")
    leaves = b"".join(
        bytes.fromhex(line["leaf"]) if "leaf" in line
        else hashlib.sha256(bytes.fromhex(line["salt"]) + line["text"].encode()).digest()
        for line in copy["files"][0]["lines"]
    )
    expect(sha256(leaves) == copy["seal"]["data"]["files"][0]["root"], "all visible lines are proven original")
    expect(same_checksum(on_chain(settings, copy["seal"]["tarId"], copy["seal"]["version"]), checksum(copy["seal"]["data"])),
           "against the blockchain")
    expect("Hoxha" not in json.dumps(copy) and sha256(sealed) not in json.dumps(copy), "the patient's name is nowhere in it")

    print("Report to the authority")
    draft = ok(client.get(f"{url}/reports/early_warning/draft")).json()
    fields = {field["key"]: field["value"] for field in draft["fields"]}
    body = {"actingOrg": "lumen", "stage": "early_warning", "recipient": "Cyber Security Agency", "fields": fields}
    record = ok(client.post(f"{url}/reports", json=body)).json()["versions"][-1]["record"]
    document = ok(client.get(f"{url}/reports/early_warning")).content
    expect(record["report"]["onTime"] and sha256(document) == record["report"]["documentSha256"],
           "the early warning is on record, on time")
    expect(ok(client.get(f"{url}/onchain")).json()["verdict"] == "consistent", "the whole case matches the chain")

    print("The attacker kills the agent")
    checkpoint(sealed, incidentId=seal["incidentId"], intervalSeconds=3)
    until("the silence is on record in the same case", lambda: ok(client.get(url)).json()["lastEvent"]["event"] == "SILENCE")
    checkpoint(quiet, intact=False, incidentId=seal["incidentId"])
    expect(host()["gaps"][-1]["changed"] == [SOURCE], "the next checkpoint shows what changed in the dark")
    checkpoint(quiet, stopping=True, incidentId=seal["incidentId"])
    expect(host()["state"] == "stopped", "a planned stop is announced")


def read(content: bytes, name: str) -> dict:
    with zipfile.ZipFile(io.BytesIO(content)) as archive:
        return json.loads(archive.read(name))


def main() -> int:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    api = os.environ.get("WITNESS_API", "http://localhost:8000")
    try:
        with httpx.Client(base_url=api, timeout=120) as client:
            run(client)
    except (Failed, httpx.HTTPError) as exc:
        print(f"\nFAILED: {exc}", file=sys.stderr)
        return 1
    print("\nEverything behaved. Run reset_demo.py to clear this incident.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
