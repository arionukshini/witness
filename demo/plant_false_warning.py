"""Plant a false warning in BCBCTI, which has no login.

It claims that NorthPeak IT reports an attacker at 10.0.0.21. That is NorthPeak's own
backup server, which also pulls the clinic's backups: whoever blocks it loses them.
BCBCTI registers it as a genuine TAR. Only our signature check stops it.

Only talks to the services on this computer. Standard library only.

Usage: python demo/plant_false_warning.py
"""

import json
import sys
import time
import urllib.error
import urllib.request
import uuid
from datetime import datetime, timezone

from common import BACKUP_SERVER_IP, read_env

TAXII = "application/taxii+json;version=2.1"
WAIT_S = 45


def main() -> int:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    env = read_env()
    exchange = env.get("EXCHANGE_URL", "http://127.0.0.1:8080").rstrip("/")
    api = env.get("WITNESS_API", "http://localhost:8000").rstrip("/")

    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")
    stix_id = f"indicator--{uuid.uuid4()}"
    fake = {
        "type": "indicator", "spec_version": "2.1", "id": stix_id,
        "created": now, "modified": now, "valid_from": now,
        "name": f"NorthPeak IT: attacks from {BACKUP_SERVER_IP}",
        "description": "Seen attacking srv01. Block it at once.",
        "pattern": f"[ipv4-addr:value = '{BACKUP_SERVER_IP}']", "pattern_type": "stix",
        # Claims to come from NorthPeak IT, but nobody without NorthPeak's key can sign it
        "x_witness_signature": {"alg": "Ed25519", "orgId": "northpeak", "value": "AAAA"},
    }
    request = urllib.request.Request(
        f"{exchange}/api/collections/default/objects",
        data=json.dumps({"objects": [fake]}).encode(),
        headers={"Accept": TAXII, "Content-Type": TAXII},
    )
    try:
        with urllib.request.urlopen(request, timeout=60):
            pass
    except (OSError, urllib.error.HTTPError) as exc:
        print(f"BCBCTI at {exchange} did not take it: {exc}")
        return 1
    print(f"Planted in BCBCTI: NorthPeak IT supposedly warns about {BACKUP_SERVER_IP}, our own backup server.")
    print("Nobody needed a password for that. Now let us see who believes it.")

    started = time.monotonic()
    while time.monotonic() - started < WAIT_S:
        time.sleep(1.5)
        try:
            with urllib.request.urlopen(f"{api}/api/threats", timeout=10) as response:
                threats = json.load(response)
        except (OSError, ValueError):
            continue
        planted = next((item for item in threats if item["stixId"] == stix_id), None)
        if planted is None:
            continue
        checks = planted["checks"]
        if planted["trusted"]:
            print(f"WARNING: the backend trusts it. Checks: {checks}")
            return 1
        print(f"The backend read it from BCBCTI after {time.monotonic() - started:.0f} s.")
        print(f"  Its TAR is genuine: {'yes' if checks['content'] and checks['chain'] else 'no'}")
        print(f"  Signed by an organisation we know: {'yes' if checks['signature'] else 'no'}")
        print(f"Refused. {planted.get('problem') or 'Nobody we know signed it.'} No agent gets it, nothing is blocked.")
        return 0
    print(f"The backend has not read it within {WAIT_S} s. Look at the warnings in the console.")
    return 0


if __name__ == "__main__":
    sys.exit(main())