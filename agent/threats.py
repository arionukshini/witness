"""Warnings from other organisations: what to block, and how to recognise the attacker in a log line.

The backend hands an agent only warnings that passed all three checks: the content
fits its TAR, the TAR is on the chain, and an organisation we know signed it.
"""

import json
import re
import time
from pathlib import Path

ORG_NAMES = {"northpeak": "NorthPeak IT", "lumen": "Lumen Clinic", "sentinel": "Sentinel Forensics"}
# A firewall line that says the packet was stopped
FIREWALL = re.compile(r"\b(BLOCK|DROP|REJECT)\b")


def org_name(org_id: str | None) -> str:
    return ORG_NAMES.get(org_id or "", org_id or "somebody unknown")


def short_tar(tar_id: str | None) -> str:
    return f"urn:tar:…{tar_id[-4:]}" if tar_id else "no TAR"


def pattern(value: str) -> re.Pattern:
    """The whole value only: 10.0.0.5 is not 10.0.0.50, and backdoor is not backdoor2."""
    return re.compile(rf"(?<![\w.]){re.escape(value)}(?!\w|\.\w)")


def action_of(line: str) -> str:
    return "blocked" if FIREWALL.search(line) else "seen"


def replace_file(path: Path, content: bytes) -> None:
    """In one step, so that nobody ever reads half of it."""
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


class Warnings:
    """The warnings this server acts on. Kept on disk, so they still protect when the network is gone."""

    def __init__(self, path: Path | None, blocklist: Path, host: str):
        self._path = path
        self.blocklist = blocklist
        self._host = host
        self.items: dict[str, dict] = {}  # by STIX id
        self.sighted: set[str] = set()  # reported once, the backend ignores repeats anyway
        if path and path.is_file():
            try:
                saved = json.loads(path.read_text(encoding="utf-8"))
                self.items = {item["stixId"]: item for item in saved["warnings"]}
                self.sighted = set(saved["sighted"])
            except (ValueError, KeyError, TypeError) as exc:
                raise SystemExit(f"{path} cannot be read ({exc}). Delete it to start over.") from exc
        self._compile()

    def _compile(self) -> None:
        self._patterns = {stix_id: pattern(item["value"]) for stix_id, item in self.items.items()}

    def update(self, current: list[dict]) -> tuple[list[dict], list[dict]]:
        """Take the backend's list as it is now. Returns what is new and what was withdrawn."""
        now = {item["stixId"]: item for item in current if item.get("value")}
        added = [item for stix_id, item in now.items() if stix_id not in self.items]
        removed = [item for stix_id, item in self.items.items() if stix_id not in now]
        if added or removed:
            self.items = now
            self.sighted &= set(now)
            self._compile()
            self.save()
            self.write_blocklist()
        return added, removed

    def found_in(self, line: str) -> list[dict]:
        return [self.items[stix_id] for stix_id, found in self._patterns.items() if found.search(line)]

    def matches(self, item: dict, line: str) -> bool:
        return bool(self._patterns[item["stixId"]].search(line))

    def addresses(self) -> list[dict]:
        return sorted((item for item in self.items.values() if item.get("kind") == "ip"), key=lambda item: item["value"])

    def write_blocklist(self) -> None:
        lines = [
            f"# Witness block list of {self._host}, written by the agent from trusted warnings.",
            "# A real server feeds this into its firewall. In the demo the firewall is simulated.",
            *(f"{item['value']}  # {org_name(item.get('sharedBy'))}, {item.get('tarId')}" for item in self.addresses()),
        ]
        replace_file(self.blocklist, "".join(line + "\n" for line in lines).encode())

    def save(self) -> None:
        if self._path:
            data = {"warnings": list(self.items.values()), "sighted": sorted(self.sighted)}
            replace_file(self._path, json.dumps(data, indent=2).encode())