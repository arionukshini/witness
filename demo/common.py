"""What the demo scripts share: where the fake servers live and who attacks them."""

import os
import time
from datetime import datetime
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
SERVER_DIR = REPO / "demo" / "server"
DATA_DIR = Path(os.environ.get("WITNESS_DATA_DIR") or REPO / "backend" / "data")

# srv01: NorthPeak IT runs it for Lumen Clinic. It is attacked
HOST = "srv01"
LOG_DIR = SERVER_DIR / "var" / "log"
SSHD_CONFIG = SERVER_DIR / "etc" / "ssh" / "sshd_config"

# clinic01: Lumen Clinic's own server, with its own agent. It is warned
CLINIC = "clinic01"
CLINIC_DIR = SERVER_DIR / CLINIC
BLOCKLIST = CLINIC_DIR / "etc" / "witness-blocklist"

LOG_DIRS = {HOST: LOG_DIR, CLINIC: CLINIC_DIR / "var" / "log"}

ATTACKER_IP = "185.220.101.7"
BACKDOOR_USER = "backdoor"
BACKUP_SERVER_IP = "10.0.0.21"  # NorthPeak's backup server, which also pulls the clinic's backups


def syslog_line(at: datetime, process: str, message: str, host: str = HOST) -> str:
    """One line as rsyslog writes it, with the day padded by a space."""
    return f"{at:%b} {at.day:>2} {at:%H:%M:%S} {host} {process}: {message}"


def write_log(name: str, lines: list[str], host: str = HOST) -> Path:
    """Replace a whole log. Bytes, so Windows does not change the line endings."""
    folder = LOG_DIRS[host]
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / name
    path.write_bytes("".join(line + "\n" for line in lines).encode("utf-8"))
    return path


def write_bytes(path: Path, content: bytes) -> None:
    """Replace a file in one step, so the agent never reads half of it."""
    path.parent.mkdir(parents=True, exist_ok=True)
    partial = path.with_name(path.name + ".partial")
    partial.write_bytes(content)
    for attempt in range(20):
        try:
            partial.replace(path)
            return
        except PermissionError:  # Windows: somebody is reading it at this very moment
            if attempt == 19:
                raise
            time.sleep(0.05)


def append_log(name: str, line: str, host: str = HOST) -> None:
    with (LOG_DIRS[host] / name).open("ab") as log:
        log.write((line + "\n").encode("utf-8"))


def require_logs(host: str = HOST) -> None:
    if not (LOG_DIRS[host] / "auth.log").is_file():
        raise SystemExit(f"{host} has no logs yet. Run demo/make_baseline.py first.")


def blocked_addresses() -> set[str]:
    """What the clinic's firewall would block: the first word of every line of the block list."""
    try:
        text = BLOCKLIST.read_text(encoding="utf-8")
    except FileNotFoundError:
        return set()
    return {line.split()[0] for line in text.splitlines() if line.strip() and not line.startswith("#")}


def read_env() -> dict[str, str]:
    """The environment, with the root .env file filling the gaps."""
    values = {}
    env_file = REPO / ".env"
    if env_file.is_file():
        for line in env_file.read_text(encoding="utf-8").splitlines():
            key, separator, value = line.partition("=")
            if separator and not key.lstrip().startswith("#"):
                values[key.strip()] = value.strip().strip("\"'")
    return values | {key: value for key, value in os.environ.items() if value}