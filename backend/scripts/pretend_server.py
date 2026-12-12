"""A pretend server that sends checkpoints, so the console has something live to show.

For work on the console without the real agent. Every few seconds its log grows a
little and a checkpoint goes to the backend. Type a letter and press Enter:

  t  somebody rewrites the log, so the next checkpoint finds it changed
  q  stop, and announce it
  k  die without a word. The backend notices the silence after 10 to 15 seconds

Usage: python backend/scripts/pretend_server.py [--org northpeak] [--host srv01] [--every 3]
"""

import argparse
import hashlib
import os
import sys
import threading
import time
from datetime import datetime
from pathlib import Path

import httpx

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.config import load_settings  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--org", default="northpeak", choices=["northpeak", "lumen", "sentinel"])
    parser.add_argument("--host", default="srv01")
    parser.add_argument("--every", type=int, default=3, help="seconds between checkpoints")
    args = parser.parse_args()
    client = httpx.Client(
        base_url=os.environ.get("WITNESS_API", "http://localhost:8000"),
        headers={"X-Witness-Agent-Token": load_settings().agent_token},
        timeout=15,
    )
    log = f"{datetime.now():%b %d %H:%M:%S} {args.host} sshd[1200]: Server listening on 0.0.0.0 port 22.\n".encode()
    recorded = log
    keys: list[str] = []
    threading.Thread(target=lambda: keys.extend(line.strip() for line in sys.stdin), daemon=True).start()
    print(__doc__.split("\n\n")[2])

    while True:
        key = keys.pop(0) if keys else ""
        if key == "k":
            os._exit(1)
        log += f"{datetime.now():%b %d %H:%M:%S} {args.host} systemd[1]: Started Daily Cleanup.\n".encode()
        if key == "t":
            log = log.replace(b"Server listening", b"Nothing to see")
        file = {
            "source": f"{args.host}:/var/log/auth.log",
            "kind": "log",
            "size": len(log),
            "sha256": hashlib.sha256(log).hexdigest(),
            "intact": log.startswith(recorded),
        }
        body = {"orgId": args.org, "hostname": args.host, "intervalSeconds": args.every, "files": [file], "stopping": key == "q"}
        try:
            answer = client.post("/api/agent/checkpoint", json=body)
            answer.raise_for_status()
        except httpx.HTTPError as exc:
            print(f"Not sent: {exc}")
        else:
            recorded = log
            print(f"{answer.json()['hostId']} checkpoint {answer.json()['seq']}{'' if file['intact'] else ', log was CHANGED'}")
        if key == "q":
            return 0
        time.sleep(args.every)


if __name__ == "__main__":
    sys.exit(main())
