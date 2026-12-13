"""Stand-in for console buttons that may not exist yet. Talks only to our backend on this computer.

  share   NorthPeak IT warns the others about what the backend suggests from the sealed evidence
  redact  Lumen Clinic makes a copy for its insurer, with the lines hidden that look like patient data
  report  Lumen Clinic puts the NIS2 early warning on record

Downloads go to demo/server/downloads/, inside the repository.

Usage: python demo/stand_in.py share|redact|report [--incident INC-2026-0001]
"""

import argparse
import json
import sys
import urllib.error
import urllib.request

from common import ATTACKER_IP, SERVER_DIR, read_env

DOWNLOADS = SERVER_DIR / "downloads"


class Refused(Exception):
    pass


def call(api: str, path: str, body: dict | None = None):
    request = urllib.request.Request(
        f"{api}{path}",
        data=json.dumps(body).encode() if body is not None else None,
        headers={"Content-Type": "application/json"} if body is not None else {},
    )
    try:
        with urllib.request.urlopen(request, timeout=120) as response:
            content = response.read()
            return json.loads(content) if response.headers.get_content_type() == "application/json" else content
    except urllib.error.HTTPError as exc:
        try:
            raise Refused(json.load(exc).get("detail", exc.reason)) from exc
        except ValueError:
            raise Refused(f"{exc.code} {exc.reason}") from exc
    except OSError as exc:
        raise Refused(f"nothing answers at {api}: {exc}") from exc


def share(api: str, incident: str) -> None:
    found = call(api, f"/api/incidents/{incident}/indicators")
    chosen = [{"kind": item["kind"], "value": item["value"]} for item in found if item["suggested"] and not item["shared"]]
    if not chosen:
        print("Nothing new to share. Was the attacker shared already?")
        return
    print(f"NorthPeak IT warns the others about {', '.join(item['value'] for item in chosen)}. Each warning becomes a TAR, this takes a few seconds")
    detail = call(api, f"/api/incidents/{incident}/share", {"actingOrg": "northpeak", "indicators": chosen})
    for item in detail["versions"][-1]["record"]["share"]["indicators"]:
        print(f"  {item['value']}: shared through BCBCTI, {item['tarId']}")


def redact(api: str, incident: str) -> None:
    lines = call(api, f"/api/incidents/{incident}/evidence/EV-0001/lines")
    hide = [line["n"] for line in lines["lines"] if line["personal"]]
    print(f"Lumen Clinic hides {len(hide)} of {len(lines['lines'])} lines of {lines['name']} for its insurer")
    body = {"actingOrg": "lumen", "recipient": "Insurer", "reason": "Patient data", "files": {"EV-0001": hide}}
    version = call(api, f"/api/incidents/{incident}/redacted", body)["versions"][-1]["version"]
    content = call(api, f"/api/incidents/{incident}/redacted/{version}")
    DOWNLOADS.mkdir(parents=True, exist_ok=True)
    path = DOWNLOADS / f"WITNESS-{incident}-redacted-v{version}.zip"
    path.write_bytes(content)
    print(f"  on record as version {version}. The copy is {path}")


def report(api: str, incident: str) -> None:
    draft = call(api, f"/api/incidents/{incident}/reports/early_warning/draft")
    fields = {
        field["key"]: field["value"] or (field["choices"][0] if field["choices"] else f"Unauthorized root login from {ATTACKER_IP}")
        for field in draft["fields"]
    }
    body = {"actingOrg": "lumen", "stage": "early_warning", "recipient": "Cyber Security Agency", "fields": fields}
    record = call(api, f"/api/incidents/{incident}/reports", body)["versions"][-1]["record"]
    timing = "on time" if record["report"]["onTime"] else "late"
    print(f"Lumen Clinic's {draft['title'].lower()} is on record as version {record['seq']}, filed {timing}")


def main() -> int:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("step", choices=["share", "redact", "report"])
    parser.add_argument("--incident", default="INC-2026-0001")
    args = parser.parse_args()
    api = read_env().get("WITNESS_API", "http://localhost:8000").rstrip("/")
    try:
        {"share": share, "redact": redact, "report": report}[args.step](api, args.incident)
    except Refused as exc:
        print(f"The backend said no: {exc}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())