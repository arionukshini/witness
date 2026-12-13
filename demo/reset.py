"""Back to the start, for the next take.

Removes all incidents, restores the normal logs and clears what the agent
remembers. The services, the backend and the agent can keep running.

Usage: python demo/reset.py
"""

import shutil
import subprocess
import sys

import make_baseline
from common import REPO


def backend_python() -> str:
    """The backend's own Python if it is set up, otherwise this one."""
    venv = REPO / "backend" / ".venv"
    for candidate in (venv / "Scripts" / "python.exe", venv / "bin" / "python"):
        if candidate.is_file():
            return str(candidate)
    return sys.executable


def main() -> int:
    # The new logs first. The other way round, a checkpoint of the old logs could land
    # in the empty database, and the next take would start with a rewritten log
    make_baseline.main()
    result = subprocess.run([backend_python(), str(REPO / "backend" / "scripts" / "reset_demo.py")])
    if result.returncode:
        return result.returncode
    # What the agents remember. The .pid files stay: they belong to agents that are running
    agent = REPO / "agent"
    for path in [*agent.glob("state.json"), *agent.glob("state.*.json")]:
        path.unlink(missing_ok=True)
    for folder in agent.glob("outbox*"):
        if folder.is_dir():
            shutil.rmtree(folder, ignore_errors=True)
    shutil.rmtree(REPO / "demo" / "server" / "downloads", ignore_errors=True)  # copies made by stand_in.py
    return 0


if __name__ == "__main__":
    sys.exit(main())