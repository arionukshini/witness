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
    # Incidents first: a running agent then notices that its incident is gone
    result = subprocess.run([backend_python(), str(REPO / "backend" / "scripts" / "reset_demo.py")])
    if result.returncode:
        return result.returncode
    (REPO / "agent" / "state.json").unlink(missing_ok=True)
    shutil.rmtree(REPO / "agent" / "outbox", ignore_errors=True)
    make_baseline.main()
    return 0


if __name__ == "__main__":
    sys.exit(main())
