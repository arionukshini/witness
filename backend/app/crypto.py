"""Ed25519 signatures over the canonical bytes of a record.

PoC simplification: the backend holds every organisation's private key. In
production each party would sign on its own device.
"""

import base64
import binascii
import os
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from .jcs import canonicalize


def load_or_create_key(path: Path) -> Ed25519PrivateKey:
    if path.is_file():
        key = serialization.load_pem_private_key(path.read_bytes(), password=None)
        if not isinstance(key, Ed25519PrivateKey):
            raise ValueError(f"{path} is not an Ed25519 key")
        return key
    key = Ed25519PrivateKey.generate()
    pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    path.parent.mkdir(parents=True, exist_ok=True)
    # Owner-only from the start. Windows ignores the mode.
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as file:
        file.write(pem)
    return key


def public_key_b64(key: Ed25519PrivateKey) -> str:
    return base64.b64encode(key.public_key().public_bytes_raw()).decode()


def _signed_bytes(record: dict) -> bytes:
    return canonicalize({k: v for k, v in record.items() if k != "signature"})


def sign(record: dict, org_id: str, key: Ed25519PrivateKey) -> dict:
    """Return the record with its signature added."""
    value = base64.b64encode(key.sign(_signed_bytes(record))).decode()
    return {**record, "signature": {"alg": "Ed25519", "orgId": org_id, "value": value}}


def verify(record: dict, public_key: str) -> bool:
    try:
        value = base64.b64decode(record["signature"]["value"], validate=True)
        key = Ed25519PublicKey.from_public_bytes(base64.b64decode(public_key, validate=True))
        key.verify(value, _signed_bytes(record))
    except (InvalidSignature, KeyError, TypeError, ValueError, binascii.Error):
        return False
    return True
