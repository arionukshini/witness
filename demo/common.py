"""What the demo scripts share: where the fake server lives and who attacks it."""

import os
import time
from datetime import datetime
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
SERVER_DIR = REPO / "demo" / "server"
LOG_DIR = SERVER_DIR / "var" / "log"
SSHD_CONFIG = SERVER_DIR / "etc" / "ssh" / "sshd_config"
DATA_DIR = Path(os.environ.get("WITNESS_DATA_DIR") or REPO / "backend" / "data")

HOST = "srv01"
ATTACKER_IP = "185.220.101.7"
BACKDOOR_USER = "backdoor"


def syslog_line(at: datetime, process: str, message: str) -> str:
    """One line as rsyslog writes it, with the day padded by a space."""
    return f"{at:%b} {at.day:>2} {at:%H:%M:%S} {HOST} {process}: {message}"


def write_log(name: str, lines: list[str]) -> Path:
    """Replace a whole log. Bytes, so Windows does not change the line endings."""
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    path = LOG_DIR / name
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


def append_log(name: str, line: str) -> None:
    with (LOG_DIR / name).open("ab") as log:
        log.write((line + "\n").encode("utf-8"))


def require_logs() -> None:
    if not (LOG_DIR / "auth.log").is_file():
        raise SystemExit("There are no logs yet. Run demo/make_baseline.py first.")