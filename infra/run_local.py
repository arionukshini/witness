"""Run the Compellio Registry and the local chain without Docker.

Does the same as docker-compose.yml, with the Registry built from Compellio's
source at the same version. The first run downloads and builds, which takes a
few minutes. Everything is kept in infra/.local.

Needs: git, the .NET SDK 8 or newer with the ASP.NET Core 8 runtime, and npm.
Usage: python infra/run_local.py [--reset]
Stop it with Ctrl+C.
"""

import argparse
import os
import platform
import shutil
import subprocess
import sys
import time
import urllib.request
from contextlib import suppress
from pathlib import Path

LOCAL = Path(__file__).resolve().parent / ".local"
SOURCE = LOCAL / "source"
REGISTRY = LOCAL / "registry"
ANVIL = LOCAL / "anvil"
STATE = LOCAL / "state"

REGISTRY_REPO = "https://github.com/compellio/DCAP.Web.git"
REGISTRY_TAG = "v0.0.9"
ANVIL_VERSION = "1.7.1"

# Anvil's first public test key. Never use it on a live network.
TEST_KEY = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"


def tool(name: str) -> str:
    path = shutil.which(name)
    if not path:
        sys.exit(f"{name} is not installed or not on PATH.")
    return path


def run(*command: str | Path) -> None:
    print(">", *command)
    if subprocess.run(command).returncode:
        sys.exit("That step failed, see above.")


def anvil_package() -> str:
    system = {"Windows": "win32", "Linux": "linux", "Darwin": "darwin"}.get(platform.system())
    machine = {"amd64": "amd64", "x86_64": "amd64", "arm64": "arm64", "aarch64": "arm64"}.get(platform.machine().lower())
    if not system or not machine:
        sys.exit(f"There is no Anvil build for {platform.system()} {platform.machine()}.")
    return f"anvil-{system}-{machine}"


def install() -> tuple[Path, Path]:
    """Build and download what is missing. Returns the Registry and Anvil programs."""
    registry = REGISTRY / "Compellio.DCAP.Web.dll"
    if not registry.is_file():
        if not SOURCE.is_dir():
            run(tool("git"), "clone", "--quiet", "--depth", "1", "--branch", REGISTRY_TAG, REGISTRY_REPO, SOURCE)
        project = SOURCE / "Compellio.DCAP.Web.csproj"
        run(tool("dotnet"), "publish", project, "-o", REGISTRY, "--nologo", "-v", "q", "-clp:ErrorsOnly")
    # The platform package directly: the main one has an install script that fails on Windows
    package = anvil_package()
    folder = ANVIL / "node_modules" / "@foundry-rs" / package / "bin"
    anvil = folder / ("anvil.exe" if os.name == "nt" else "anvil")
    if not anvil.is_file():
        run(tool("npm"), "install", "--prefix", ANVIL, "--no-fund", "--no-audit", f"@foundry-rs/{package}@{ANVIL_VERSION}")
    return registry, anvil


def wait_for(url: str, process: subprocess.Popen, body: bytes | None = None) -> None:
    deadline = time.monotonic() + 60
    while process.poll() is None and time.monotonic() < deadline:
        try:
            request = urllib.request.Request(url, body, {"Content-Type": "application/json"})
            urllib.request.urlopen(request, timeout=3).close()
            return
        except OSError:
            time.sleep(0.5)
    raise RuntimeError(f"{url} did not come up. Is the port already in use?")


def serve(registry: Path, anvil: Path) -> int:
    data = STATE / "registry"
    data.mkdir(parents=True, exist_ok=True)
    environment = {
        **os.environ,
        "ASPNETCORE_URLS": "http://localhost:6060",
        "ASPNETCORE_ENVIRONMENT": "Development",
        "DCAP__PrivateKey": TEST_KEY,
        "DCAP__BlockchainUrl": "http://127.0.0.1:8545/",
        "DCAP__BlockchainId": "31337",
        "DCAP__UriPrefix": "https://registry.example.com/",
        # The Registry glues file names straight onto this, so it has to end in a slash
        "DCAP__StoragePath": data.as_posix() + "/",
    }
    processes = []
    try:
        chain = subprocess.Popen([
            anvil, "--quiet", "--host", "127.0.0.1", "--host", "::1",
            "--state", STATE / "anvil.json", "--state-interval", "5", "--preserve-historical-states",
        ])
        processes.append(chain)
        wait_for("http://127.0.0.1:8545", chain, b'{"jsonrpc":"2.0","id":1,"method":"eth_chainId","params":[]}')
        api = subprocess.Popen([tool("dotnet"), registry], cwd=REGISTRY, env=environment)
        processes.append(api)
        wait_for("http://localhost:6060/swagger/v1/swagger.json", api)
        print("\nRegistry  http://localhost:6060/swagger\nChain     http://localhost:8545\nStop with Ctrl+C.\n", flush=True)
        while all(process.poll() is None for process in processes):
            time.sleep(1)
        print("One of the services stopped, shutting down.", file=sys.stderr)
        return 1
    except RuntimeError as exc:
        print(exc, file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        # Both got the Ctrl+C too: let Anvil finish saving the chain
        for process in processes:
            with suppress(subprocess.TimeoutExpired):
                process.wait(timeout=10)
        return 0
    finally:
        for process in processes:
            if process.poll() is None:
                process.terminate()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--reset", action="store_true", help="start with an empty Registry and a new chain")
    args = parser.parse_args()
    programs = install()
    if args.reset and STATE.exists():
        shutil.rmtree(STATE)
        print("Registry and chain data deleted.")
    return serve(*programs)


if __name__ == "__main__":
    sys.exit(main())
