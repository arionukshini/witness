"""Set up and run all of Witness: Registry, threat exchange, chain, backend, console and verifier.

Needs Docker, Python 3.11 or newer, and Node 20.19 or newer. Nothing is installed
outside this folder. Press Ctrl+C to stop everything except the Docker containers.

Usage: python start.py
"""

import json
import shutil
import socket
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent
VENV = ROOT / "backend" / ".venv"
VENV_PYTHON = VENV / ("Scripts/python.exe" if sys.platform == "win32" else "bin/python")
LOGS = ROOT / "demo" / "server" / "var" / "log"
BACKEND = "http://localhost:8000"
CHAIN = "http://127.0.0.1:8545"
PORTS = {8000: "backend", 5173: "console", 5174: "verifier"}


def run(*command: str | Path, cwd: Path = ROOT) -> None:
    if subprocess.run([str(part) for part in command], cwd=cwd).returncode:
        raise SystemExit(f"This step failed: {' '.join(map(str, command))}")


def find(tool: str, why: str) -> str:
    path = shutil.which(tool)
    if not path:
        raise SystemExit(f"{tool} was not found. {why}")
    return path


def check_ports() -> None:
    for port, name in PORTS.items():
        try:
            socket.create_connection(("localhost", port), timeout=0.3).close()
        except OSError:
            continue
        raise SystemExit(f"Port {port} is in use, but the {name} needs it. Is Witness already running?")


def wait_for_chain() -> None:
    """Anvil refuses to start if the computer went down while it was saving its state."""
    question = urllib.request.Request(
        CHAIN,
        data=b'{"jsonrpc":"2.0","id":1,"method":"eth_chainId","params":[]}',
        headers={"Content-Type": "application/json"},
    )
    for _ in range(30):
        try:
            urllib.request.urlopen(question, timeout=2).close()
            return
        except OSError:
            time.sleep(1)
    raise SystemExit(
        "The local chain does not start. Its file is probably damaged, for example by a power cut.\n"
        "Delete the local chain and Registry, which only hold demo data, and start again:\n"
        "  docker compose -f infra/docker-compose.yml down -v"
    )


def prepare() -> None:
    docker = find("docker", "Install Docker, or see infra/README.md to run without it, and start the parts by hand.")
    npm = find("npm", "Install Node.js 20.19 or newer from https://nodejs.org")

    print("1/4  Compellio Registry, BCBCTI and local chain", flush=True)
    run(docker, "compose", "-f", "infra/docker-compose.yml", "up", "-d")
    wait_for_chain()

    print("2/4  Backend packages", flush=True)
    if not VENV_PYTHON.is_file():
        run(sys.executable, "-m", "venv", VENV)
    run(VENV_PYTHON, "-m", "pip", "install", "-q", "--disable-pip-version-check", "-r", "backend/requirements.txt")

    print("3/4  Console packages", flush=True)
    if not (ROOT / "console" / "node_modules").is_dir():
        run(npm, "ci", "--no-fund", "--no-audit", cwd=ROOT / "console")

    if not LOGS.is_dir():
        run(sys.executable, "demo/make_baseline.py")


def ready() -> bool:
    """True once the backend has registered every organisation on the chain."""
    try:
        with urllib.request.urlopen(f"{BACKEND}/api/orgs", timeout=5) as response:
            return all(org["tarId"] for org in json.load(response))
    except (OSError, ValueError):
        return False


def main() -> None:
    check_ports()
    prepare()
    print("4/4  Starting. The first start registers the organisations, which takes about 30 seconds", flush=True)
    services = {
        "backend": ([VENV_PYTHON, "-m", "uvicorn", "app.main:app", "--host", "localhost", "--port", "8000", "--log-level", "warning"], "backend"),
        "console": ([find("node", ""), "node_modules/vite/bin/vite.js", "--logLevel", "warn"], "console"),
        "verifier": ([sys.executable, "verify/serve.py"], "."),
    }
    running = {
        name: subprocess.Popen([str(part) for part in command], cwd=ROOT / folder)
        for name, (command, folder) in services.items()
    }
    announced = False
    try:
        while True:
            for name, process in running.items():
                if process.poll() is not None:
                    raise SystemExit(f"The {name} stopped. Its message is above.")
            if not announced and ready():
                announced = True
                python = "py -3" if sys.platform == "win32" else "python3"
                print(
                    "\nWitness is running."
                    "\n  Console    http://localhost:5173"
                    "\n  Verifier   http://localhost:5174"
                    f"\n  API docs   {BACKEND}/docs"
                    "\n\nTo see it work, open two more terminals here:"
                    f"\n  {python} agent/witness_agent.py    watches the demo server"
                    f"\n  {python} demo/attack.py            breaks into it"
                    "\n\nCtrl+C stops everything.",
                    flush=True,
                )
            time.sleep(1)
    except KeyboardInterrupt:
        print("\nStopping. The Docker containers keep running: docker compose -f infra/docker-compose.yml stop")
    finally:
        for process in running.values():
            process.terminate()
        for process in running.values():
            process.wait()


if __name__ == "__main__":
    main()
