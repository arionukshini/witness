"""Walk through the whole demo story against a running backend.

Seals evidence, reports a cleaned-up log, hands the case over, then plays the
insider who edits both the evidence and the database. Only the chain notices.

The backend, Registry and chain must be running, on this machine.
Usage: python backend/scripts/e2e.py
Exit codes: 0 everything behaved, 1 something did not.
"""

import hashlib
import io
import json
import os
import sys
import zipfile
from datetime import datetime, timezone
from pathlib import Path

import httpx

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.config import load_settings  # noqa: E402
from app.db import Database  # noqa: E402
from app.jcs import canonicalize, checksum, same_checksum  # noqa: E402

SOURCE = "srv01:/var/log/auth.log"
ATTACK = "Dec 13 09:14:05 srv01 sshd[812]: Accepted password for root from 185.220.101.7 port 51122 ssh2"
LOG = [
    "Dec 13 09:13:58 srv01 sshd[809]: Failed password for root from 185.220.101.7 port 51090 ssh2",
    ATTACK,
    "Dec 13 09:14:09 srv01 sudo: root : COMMAND=/usr/sbin/useradd backdoor",
    "Dec 13 09:15:00 srv01 CRON[820]: pam_unix(cron:session): session opened for user backup",
]


class Failed(Exception):
    pass


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def expect(condition: bool, what: str) -> None:
    if not condition:
        raise Failed(what)
    print(f"  ok  {what}")


def ok(response: httpx.Response) -> httpx.Response:
    if response.is_error:
        raise Failed(f"{response.request.method} {response.request.url.path} -> {response.status_code}: {response.text}")
    return response


def read_package(content: bytes) -> tuple[dict, dict[str, bytes]]:
    with zipfile.ZipFile(io.BytesIO(content)) as archive:
        manifest = json.loads(archive.read("witness-package.json"))
        return manifest, {item["evidenceId"]: archive.read(item["path"]) for item in manifest["files"]}


def insider_edit(incident_id: str) -> None:
    """Rewrite the evidence and make our own database agree with it."""
    settings = load_settings()
    with Database(settings.db_path).open() as conn:
        row = conn.execute(
            "SELECT * FROM evidence WHERE incident_id = ? AND evidence_id = 'EV-0001'", (incident_id,)
        ).fetchone()
        if row is None:
            raise Failed(f"{settings.db_path} is not the database the backend uses")
        path = settings.data_dir / row["stored_path"]
        content = path.read_bytes().replace(b"185.220.101.7", b"10.0.0.14")
        path.write_bytes(content)
        conn.execute(
            "UPDATE evidence SET sha256 = ?, size = ? WHERE incident_id = ? AND evidence_id = 'EV-0001'",
            (sha256(content), len(content), incident_id),
        )
        latest = conn.execute(
            "SELECT * FROM versions WHERE incident_id = ? ORDER BY version DESC LIMIT 1", (incident_id,)
        ).fetchone()
        record = json.loads(latest["record_json"])
        record["evidence"][0].update(sha256=sha256(content), size=len(content))
        conn.execute(
            # A thorough insider also fixes the checksum column
            "UPDATE versions SET record_json = ?, checksum = ? WHERE incident_id = ? AND version = ?",
            (canonicalize(record).decode("utf-8"), checksum(record), incident_id, latest["version"]),
        )


def run(client: httpx.Client) -> None:
    settings = load_settings()
    agent = {"X-Witness-Agent-Token": settings.agent_token}

    print("Services")
    health = ok(client.get("/api/health")).json()
    expect(health["registry"] == "ok" and health["chain"] == "ok", f"Registry and chain {health['chainId']} are up")

    print("Seal")
    sealed_log = ("\n".join(LOG) + "\n").encode()
    meta = {
        "incidentId": None,
        "title": "Unauthorized root login on srv01",
        "hostname": "srv01",
        "rule": "root-login",
        "line": ATTACK,
        "detectedAt": datetime.now(timezone.utc).isoformat(),
        "sources": {"auth.log": SOURCE},
    }
    seal = ok(client.post(
        "/api/agent/seal", headers=agent, data={"meta": json.dumps(meta)}, files=[("files[]", ("auth.log", sealed_log))]
    )).json()
    incident_id = seal["incidentId"]
    url = f"/api/incidents/{incident_id}"
    expect(seal["version"] == 1 and seal["anchored"], f"{incident_id} sealed after {seal['msFromDetection']} ms, anchored")

    print("The log keeps growing, then the attacker cleans it up")
    grown = sealed_log + b"Dec 13 09:16:00 srv01 CRON[821]: normal line\n"
    cleaned = ("\n".join([LOG[0], LOG[3]]) + "\n").encode()
    for content, append_only, status in ((grown, True, "verified"), (cleaned, False, "source_modified")):
        report = {"source": SOURCE, "sha256": sha256(content), "size": len(content), "appendOnly": append_only}
        ok(client.post(
            "/api/agent/heartbeat", headers=agent,
            json={"hostname": "srv01", "incidentId": incident_id, "files": [report]},
        ))
        found = ok(client.get(url)).json()["evidence"][0]
        expect(found["status"] == status and found["currentSha256"] == sha256(content), f"evidence shows as {status}")
    ok(client.post(
        "/api/agent/drift", headers=agent,
        data={"meta": json.dumps({"hostname": "srv01", "incidentId": incident_id, "source": SOURCE})},
        files={"file": ("auth.log", cleaned)},
    ))
    diff = ok(client.get(f"{url}/evidence/EV-0001/diff")).json()
    expect(diff["removed"] == LOG[1:3] and diff["added"] == [], "the two removed lines are shown")

    print("Hand-off")
    refused = client.post(f"{url}/handover", json={"actingOrg": "sentinel", "to": "lumen"})
    expect(refused.status_code == 403, "only the holder can offer a hand-off")
    offered = ok(client.post(f"{url}/handover", json={"actingOrg": "northpeak", "to": "sentinel"})).json()
    offer = offered["versions"][-1]["record"]
    expect(offered["holder"] == "northpeak" and offered["pendingHandover"]["to"] == "sentinel", "offered to sentinel")
    refused = client.post(f"{url}/handover/accept", json={"actingOrg": "lumen"})
    expect(refused.status_code == 403, "only the receiver can accept")
    accepted = ok(client.post(f"{url}/handover/accept", json={"actingOrg": "sentinel"})).json()
    expect(accepted["holder"] == "sentinel" and accepted["versions"][-1]["anchored"], "sentinel accepted, anchored")
    expect(accepted["versions"][-1]["record"]["signature"]["orgId"] == "sentinel", "signed by the receiver")

    received = ok(client.get(f"{url}/package", params={"offeredSeq": offer["seq"]})).content
    expect(sha256(received) == offer["handover"]["packageSha256"], "the received package is the one that was offered")
    manifest, files = read_package(received)
    expect(len(manifest["incident"]["versions"]) == offer["seq"] - 1, "it holds every version before the offer")
    expect(files["EV-0001"] == sealed_log, "it holds the original log")

    report = ok(client.get(f"{url}/onchain")).json()
    expect(report["verdict"] == "consistent" and all(row["match"] for row in report["rows"]),
           f"database, Registry and chain agree on all {report['dbVersions']} versions")

    print("An insider edits the evidence and the database")
    insider_edit(incident_id)
    detail = ok(client.get(url)).json()
    expect(detail["evidence"][0]["status"] != "copy_altered", "our own database sees nothing wrong with the copy")
    report = ok(client.get(f"{url}/onchain")).json()
    expect(report["verdict"] == "db_tampered", "the chain check says db_tampered")
    expect([row["match"] for row in report["rows"]] == [True] * (len(report["rows"]) - 1) + [False],
           f"it names version {len(report['rows'])}")
    refused = client.post(f"{url}/notes", json={"actingOrg": "sentinel", "text": "Carry on"})
    expect(refused.status_code == 409 and refused.json()["error"] == "db_tampered", "no new event can hide the edit")

    manifest, files = read_package(ok(client.get(f"{url}/package")).content)
    latest = manifest["incident"]["versions"][-1]
    expect(files["EV-0001"] != sealed_log
           and not same_checksum(checksum(latest["data"]), report["rows"][-1]["chainChecksum"]),
           "a package exported now fails against the chain")


def main() -> int:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    api = os.environ.get("WITNESS_API", "http://localhost:8000")
    try:
        with httpx.Client(base_url=api, timeout=90) as client:
            run(client)
    except (Failed, httpx.HTTPError) as exc:
        print(f"\nFAILED: {exc}", file=sys.stderr)
        return 1
    print("\nEverything behaved. Run reset_demo.py to clear this incident.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
