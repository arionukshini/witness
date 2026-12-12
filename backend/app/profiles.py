"""TAR profiles: what the fields in our records mean.

In the Compellio model a record names a profile in its @context, so a reader who
only has the TAR knows how to interpret it. Our profiles build on the root
asset schema from the DCAP.Web README ("Data initialization"). All of them are
TARs themselves.

They are JSON-LD contexts. The README's "@version": 1.1 is left out: it is the
default anyway, and Witness data never contains floating-point numbers.
"""

from .db import Database
from .jcs import canonicalize, checksum

NAMESPACE = "https://github.com/arionukshini/witness#"
INTEGER = "http://www.w3.org/2001/XMLSchema#integer"
DATE_TIME = "http://www.w3.org/2001/XMLSchema#dateTime"

ROOT = {
    "@context": {
        "foaf": "http://xmlns.com/foaf/0.1/",
        "schema": "http://schema.org/",
        "skos": "http://www.w3.org/2004/02/skos/core#",
        "xsd": "http://www.w3.org/2001/XMLSchema#",
        "rdf": "http://www.w3.org/1999/02/22-rdf-syntax-ns#",
        "organization_key": {
            "@id": "https://gateway.satp.ietf.org/asset_schema_org_key",
            "@context": {
                "public_key": {
                    "@id": "https://gateway.satp.ietf.org/asset_schema_pub_key",
                    "@type": "schema:string",
                },
                "issued": {
                    "@id": "https://gateway.satp.ietf.org/asset_schema_key_issued",
                    "@type": "schema:string",
                },
            },
        },
        "qualities": {"@id": "https://gateway.satp.ietf.org/asset_schema_qualities"},
    },
    "@id": "https://gateway.satp.ietf.org/asset_schema/",
}


def _terms(plain: str, **typed: str) -> dict:
    """Map field names to full IRIs, with a type where it is not text."""
    terms = {name: NAMESPACE + name for name in plain.split()}
    return terms | {name: {"@id": NAMESPACE + name, "@type": kind} for name, kind in typed.items()}


def _profile(root_tar: str, name: str, title: str, description: str, terms: dict) -> dict:
    return {
        # Our field "schema" replaces the root's prefix of the same name, so only full IRIs below
        "@context": [root_tar, {"type": "@type", name: NAMESPACE + name, **terms}],
        "@id": f"{NAMESPACE}{name}Profile",
        "http://schema.org/name": title,
        "http://schema.org/description": description,
        "http://schema.org/version": "1",
    }


def custody_profile(root_tar: str) -> dict:
    return _profile(
        root_tar,
        "WitnessCustodyRecord",
        "Witness custody record",
        "One custody event of a security incident. Each version of the TAR is the next event, names the checksum "
        "of the version before it, and is signed by the organisation that acted.",
        _terms(
            "incidentId title event summary actor orgId by trigger rule line evidenceId name source sha256 "
            "collectedBy evidenceSetSha256 prevChecksum handover from to packageSha256 signature alg value "
            # The recorder: which checkpoint came before a seal, and when a server fell silent
            "recorder silence hostId checksum "
            # What was shared, hidden or reported
            "share via indicators stixId kind redaction files reason recipient report framework stage documentSha256",
            schema=INTEGER,
            seq=INTEGER,
            size=INTEGER,
            offeredSeq=INTEGER,
            lastSeq=INTEGER,
            version=INTEGER,
            hidden=INTEGER,
            lines=INTEGER,
            onTime="http://www.w3.org/2001/XMLSchema#boolean",
            at=DATE_TIME,
            collectedAt=DATE_TIME,
            lastAt=DATE_TIME,
            dueAt=DATE_TIME,
            orgTar="@id",
            tarId="@id",
        )
        | {"evidence": {"@id": NAMESPACE + "evidence", "@container": "@list"}},
    )


def checkpoint_profile(root_tar: str) -> dict:
    return _profile(
        root_tar,
        "WitnessCheckpoint",
        "Witness recorder checkpoint",
        "What the watched files of one server looked like at one moment. Each version of the TAR is the next "
        "checkpoint. A log may only grow, so its first bytes must still have the hash of every earlier checkpoint.",
        _terms(
            "hostId hostname event actor orgId by files source kind sha256 prevChecksum signature alg value",
            schema=INTEGER,
            seq=INTEGER,
            intervalSeconds=INTEGER,
            size=INTEGER,
            intact="http://www.w3.org/2001/XMLSchema#boolean",
            at=DATE_TIME,
            orgTar="@id",
        ),
    )


def line_seal_profile(root_tar: str) -> dict:
    return _profile(
        root_tar,
        "WitnessLineSeal",
        "Witness line seal",
        "Commits to every line of the evidence of one incident, each with its own secret salt. A redacted copy can "
        "then leave lines out and still prove that all the others are original.",
        _terms(
            "incidentId actor orgId by files evidenceId name source root prevChecksum signature alg value",
            schema=INTEGER,
            seq=INTEGER,
            lines=INTEGER,
            at=DATE_TIME,
            orgTar="@id",
        ),
    )


def organization_profile(root_tar: str) -> dict:
    return _profile(
        root_tar,
        "WitnessOrganization",
        "Witness organisation",
        "The public identity of an organisation that signs custody records, with its Ed25519 public key.",
        _terms("orgId name role alg publicKey", schema=INTEGER, createdAt=DATE_TIME),
    )


class Profiles:
    """Remembers which TARs hold the profiles."""

    def __init__(self, db: Database):
        self._db = db

    def registration(self, name: str) -> tuple[str | None, str | None]:
        """TAR id and checksum, or nothing if it is not registered yet."""
        with self._db.open() as conn:
            row = conn.execute("SELECT tar_id, checksum FROM profiles WHERE name = ?", (name,)).fetchone()
        return (row["tar_id"], row["checksum"]) if row else (None, None)

    def save_registration(self, name: str, tar_id: str, data: dict) -> None:
        with self._db.open() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO profiles (name, tar_id, checksum, record_json) VALUES (?,?,?,?)",
                (name, tar_id, checksum(data), canonicalize(data).decode("utf-8")),
            )
