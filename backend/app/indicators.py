"""Finds what is worth warning others about in sealed evidence.

Only facts that stand in the logs, found with plain patterns. A person decides
what is shared: these are suggestions.
"""

import ipaddress
import re
from dataclasses import dataclass, field

IPV4 = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
NEW_USER = re.compile(r"new user: name=([\w.-]+)")
URL = re.compile(r"\bhttps?://[^\s'\"<>]+")
# Lines like these make an address suspicious. Others may be normal traffic
HOSTILE = re.compile(r"Failed password|Invalid user|authentication failure|Accepted \w+ for root", re.IGNORECASE)

STIX_PATTERNS = {
    "ip": "[ipv4-addr:value = '{}']",
    "user": "[user-account:account_login = '{}']",
    "url": "[url:value = '{}']",
}
NAMES = {
    "ip": "Attacks from {}",
    "user": "Back door account {}",
    "url": "Suspicious download from {}",
}
PATTERN = re.compile(r"\[(ipv4-addr:value|user-account:account_login|url:value) = '((?:[^'\\]|\\.)*)'\]")
KINDS = {"ipv4-addr:value": "ip", "user-account:account_login": "user", "url:value": "url"}


@dataclass
class Candidate:
    kind: str
    value: str
    suggested: bool = False
    lines: int = 0
    example: str = ""
    evidence: set[str] = field(default_factory=set)


def find(files: list[tuple[str, str]]) -> list[Candidate]:
    """`files` holds (evidence id, text). Later copies of a log repeat its lines, so each line counts once."""
    found: dict[tuple[str, str], Candidate] = {}
    seen = set()
    for evidence_id, text in files:
        for line in text.splitlines():
            for kind, value in _values(line):
                item = found.setdefault((kind, value), Candidate(kind, value))
                item.evidence.add(evidence_id)
                if (kind, value, line) in seen:
                    continue
                seen.add((kind, value, line))
                item.lines += 1
                hostile = kind != "ip" or bool(HOSTILE.search(line))
                if hostile and not item.suggested:
                    item.suggested, item.example = True, line
                item.example = item.example or line
    return sorted(found.values(), key=lambda item: (not item.suggested, -item.lines, item.value))


def _values(line: str):
    for text in IPV4.findall(line):
        try:
            address = ipaddress.ip_address(text)
        except ValueError:
            continue
        if address.is_global:  # our own network is nobody else's business
            yield "ip", text
    for match in NEW_USER.finditer(line):
        yield "user", match[1]
    for match in URL.finditer(line):
        yield "url", match[0]


def stix_pattern(kind: str, value: str) -> str:
    escaped = value.replace("\\", "\\\\").replace("'", "\\'")
    return STIX_PATTERNS[kind].format(escaped)


def parse_pattern(pattern: str) -> tuple[str, str] | None:
    """The kind and value of a pattern we understand. STIX allows far more than this."""
    match = PATTERN.fullmatch(pattern)
    return (KINDS[match[1]], re.sub(r"\\(.)", r"\1", match[2])) if match else None
