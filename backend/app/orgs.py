"""The three demo organisations, their keys and their identity records."""

import json
import logging

from . import crypto
from .clock import now_iso
from .config import Settings
from .db import Database
from .jcs import canonicalize, checksum

log = logging.getLogger("witness.orgs")

DEMO_ORGS = [
    ("northpeak", "NorthPeak IT", "msp"),
    ("lumen", "Lumen Clinic", "client"),
    ("sentinel", "Sentinel Forensics", "investigator"),
]
# An agent belongs to this organisation unless it says otherwise
AGENT_ORG = "northpeak"


class Organizations:
    def __init__(self, settings: Settings, db: Database):
        self._db = db
        self._keys = {
            org_id: crypto.load_or_create_key(settings.keys_dir / f"{org_id}.pem") for org_id, _, _ in DEMO_ORGS
        }

    def create_missing(self) -> None:
        with self._db.open() as conn:
            known = {row["org_id"]: row["public_key"] for row in conn.execute("SELECT org_id, public_key FROM orgs")}
            for org_id, name, role in DEMO_ORGS:
                public_key = crypto.public_key_b64(self._keys[org_id])
                if org_id in known:
                    if known[org_id] != public_key:
                        raise RuntimeError(
                            f"The key file of {org_id} does not match the registered key. "
                            "Restore backend/keys, or delete backend/data to start over."
                        )
                    continue
                record = {
                    "type": "WitnessOrganization",
                    "schema": 1,
                    "orgId": org_id,
                    "name": name,
                    "role": role,
                    "alg": "Ed25519",
                    "publicKey": public_key,
                    "createdAt": now_iso(),
                }
                conn.execute(
                    "INSERT INTO orgs (org_id, name, role, public_key, record_json) VALUES (?,?,?,?,?)",
                    (org_id, name, role, public_key, canonicalize(record).decode("utf-8")),
                )

    def all(self) -> list[dict]:
        with self._db.open() as conn:
            rows = {row["org_id"]: dict(row) for row in conn.execute("SELECT * FROM orgs")}
        return [rows[org_id] for org_id, _, _ in DEMO_ORGS]

    def get(self, org_id: str) -> dict:
        return next(org for org in self.all() if org["org_id"] == org_id)

    def record(self, org_id: str, profile_tar: str) -> dict:
        """The identity record to register, pointing at its profile."""
        return {**json.loads(self.get(org_id)["record_json"]), "@context": profile_tar}

    def registration(self, org_id: str) -> tuple[str | None, str | None]:
        org = self.get(org_id)
        return org["tar_id"], org["tar_checksum"]

    def save_registration(self, org_id: str, tar_id: str, data: dict) -> None:
        with self._db.open() as conn:
            conn.execute(
                "UPDATE orgs SET tar_id = ?, tar_checksum = ?, record_json = ? WHERE org_id = ?",
                (tar_id, checksum(data), canonicalize(data).decode("utf-8"), org_id),
            )

    def sign(self, record: dict, org_id: str) -> dict:
        return crypto.sign(record, org_id, self._keys[org_id])

    def signature_is_valid(self, record: dict) -> bool:
        """Checks against the key in memory, not against one the database could supply."""
        signature = record.get("signature")
        key = self._keys.get(signature.get("orgId")) if isinstance(signature, dict) else None
        return key is not None and crypto.verify(record, crypto.public_key_b64(key))


def public_view(org: dict) -> dict:
    return {
        "orgId": org["org_id"],
        "name": org["name"],
        "role": org["role"],
        "tarId": org["tar_id"],
        "publicKey": org["public_key"],
    }


def package_view(org: dict) -> dict:
    return {
        "orgId": org["org_id"],
        "tarId": org["tar_id"],
        "version": 1,
        "checksum": org["tar_checksum"],
        "data": json.loads(org["record_json"]),
    }
