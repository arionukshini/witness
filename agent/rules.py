"""Detection rules: which log lines mean that somebody is breaking in.

Each rule gets one complete log line and answers with a title if it fires.
"""

import re
from collections import deque
from dataclasses import dataclass
from datetime import datetime, timedelta


@dataclass(frozen=True)
class Match:
    rule: str
    title: str
    line: str


class BruteForce:
    """Five failed logins from one address within a minute."""

    id = "brute-force"
    failed = re.compile(r"sshd\[\d+\]: Failed password for (?:invalid user )?\S+ from (\S+)")
    limit = 5
    window = timedelta(seconds=60)

    def __init__(self) -> None:
        self._seen: dict[str, deque[datetime]] = {}

    def check(self, line: str, host: str) -> str | None:
        found = self.failed.search(line)
        if not found:
            return None
        address, at = found[1], log_time(line)
        seen = self._seen.setdefault(address, deque())
        seen.append(at)
        while at - seen[0] > self.window:
            seen.popleft()
        if len(seen) < self.limit:
            return None
        del self._seen[address]  # start counting again, so one attack fires once
        return f"Password attack on {host} from {address}"


class RootLogin:
    """Somebody logged in directly as root over SSH."""

    id = "root-login"
    accepted = re.compile(r"sshd\[\d+\]: Accepted (?:password|publickey) for root from (\S+)")

    def check(self, line: str, host: str) -> str | None:
        found = self.accepted.search(line)
        return f"Unauthorized root login on {host} from {found[1]}" if found else None


class PrivilegeChange:
    """A command that creates users, changes rights or runs a script from the internet."""

    id = "priv-change"
    command = re.compile(
        r"sudo(?:\[\d+\])?: .*COMMAND=(?P<command>.*\b(?:useradd|usermod|passwd|visudo)\b.*"
        r"|.*\bchmod 777\b.*|.*\bcurl .*\|\s*(?:ba)?sh\b.*)"
    )

    def check(self, line: str, host: str) -> str | None:
        found = self.command.search(line)
        return f"Suspicious root command on {host}: {found['command'].strip()}" if found else None


def log_time(line: str) -> datetime:
    """The time at the start of a syslog line, which has no year. Now, if there is none."""
    now = datetime.now()
    try:
        at = datetime.strptime(f"{now.year} {' '.join(line.split()[:3])}", "%Y %b %d %H:%M:%S")
    except ValueError:
        return now
    # In January, a line from December belongs to last year
    return at.replace(year=now.year - 1) if at > now + timedelta(days=1) else at


def all_rules() -> list[BruteForce | RootLogin | PrivilegeChange]:
    return [BruteForce(), RootLogin(), PrivilegeChange()]
