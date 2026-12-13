"""The attacker kills the Witness agent of srv01, so that nothing is sent anymore.

The agent writes its process number into agent/state.<host>.pid and refreshes it
every few seconds. This script only kills if that file is fresh, so that an old
number never hits another program.

os.kill with SIGTERM ends the process on Windows and Linux without a goodbye: the
agent does not handle that signal, so its last checkpoint never goes out.

Usage: python demo/kill_agent.py [--host srv01]
"""

import argparse
import json
import os
import signal
import sys
import time

from common import HOST, REPO

FRESH_S = 15


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--host", default=HOST, help=f"default: {HOST}")
    host = parser.parse_args().host
    path = REPO / "agent" / f"state.{host}.pid"
    try:
        saved = json.loads(path.read_text(encoding="utf-8"))
        pid, at = int(saved["pid"]), float(saved["at"])
    except FileNotFoundError:
        print(f"The agent of {host} is not running: {path.name} does not exist.")
        return 1
    except (ValueError, KeyError, TypeError):
        print(f"{path.name} cannot be read. Is the agent of {host} running?")
        return 1
    age = time.time() - at
    if age > FRESH_S:
        print(f"{path.name} is {age:.0f} s old, so the agent of {host} is not running. Nothing was killed.")
        return 1
    try:
        os.kill(pid, signal.SIGTERM)
    except OSError as exc:
        print(f"Could not kill process {pid}: {exc}")
        return 1
    path.unlink(missing_ok=True)  # that number means nothing anymore
    print(f"The attacker killed the Witness agent of {host} (process {pid}). It could not say goodbye.")
    print("From now on nothing is recorded. The backend notices the silence after about 10 seconds.")
    return 0


if __name__ == "__main__":
    sys.exit(main())