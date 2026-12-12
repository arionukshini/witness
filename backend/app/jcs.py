"""JSON canonicalisation (RFC 8785) for the data Witness puts in TARs.

Our records hold only strings, integers, booleans, null, lists and objects, so
sorted keys with no whitespace is all that JCS asks for. Anything that Python
and JavaScript could write differently is rejected instead of guessed at.
"""

import hashlib
import json
from typing import Any

# Largest integer a JavaScript number holds exactly
MAX_SAFE_INTEGER = 2**53 - 1


def _check(value: Any, path: str) -> None:
    if value is None or isinstance(value, (bool, str)):
        return
    if isinstance(value, int):
        if abs(value) > MAX_SAFE_INTEGER:
            raise ValueError(f"{path}: integer is too large for JavaScript")
        return
    if isinstance(value, dict):
        for key, item in value.items():
            # Non-ASCII keys sort differently by code point and by UTF-16 unit
            if not isinstance(key, str) or not key.isascii():
                raise ValueError(f"{path}: keys must be ASCII strings, got {key!r}")
            _check(item, f"{path}.{key}")
        return
    if isinstance(value, list):
        for index, item in enumerate(value):
            _check(item, f"{path}[{index}]")
        return
    raise ValueError(f"{path}: {type(value).__name__} is not allowed in TAR data")


def canonicalize(value: Any) -> bytes:
    """Return the canonical UTF-8 bytes of a JSON value."""
    _check(value, "$")
    text = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return text.encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def checksum(value: Any) -> str:
    """The checksum the Registry and the chain hold for this TAR data."""
    return "0x" + sha256_hex(canonicalize(value))


def same_checksum(a: str | None, b: str | None) -> bool:
    """The Registry answers in uppercase hex, the chain in lowercase."""
    return a is not None and b is not None and a.lower() == b.lower()
