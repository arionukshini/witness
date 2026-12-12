"""Evidence packages: everything a verifier needs, in one zip (contract section 8)."""

import io
import json
import zipfile

from .clock import now_iso

HOW_TO_VERIFY = """\
HOW TO VERIFY THIS PACKAGE

Easiest: open the Witness verifier page and drop this zip on it. It works in
your browser and asks the blockchain directly. It never contacts Witness.

By hand, with any SHA-256 tool and any JSON-RPC client:

1. Files. The SHA-256 of each file in evidence/ must equal the "sha256" listed
   for it in the last entry of incident.versions in witness-package.json.

2. Records. For each entry in incident.versions, write its "data" as canonical
   JSON (RFC 8785) and take the SHA-256. With 0x in front it must equal the
   checksum on the blockchain.

3. Blockchain. The contract address is the last part of the TAR id. Call
   getChecksum(version - 1), selector 0x4c9c2757, with eth_call.
   totalVersions(), selector 0x0644f83a, says how many versions exist. If there
   are more than in this package, something happened that you were not shown.

4. Signatures. Each record is signed with Ed25519 over its canonical JSON
   without the "signature" field. The public keys are under "organizations",
   and each of those is anchored on the blockchain in the same way.

Use a blockchain node you trust. The one named in this package is only a hint.
"""


def build(
    *,
    incident_id: str,
    tar_id: str,
    created_by: str,
    versions: list[dict],
    organizations: list[dict],
    chain: dict,
    files: list[tuple[str, str, bytes]],
) -> bytes:
    """Build the zip. `files` holds (evidence id, path in the zip, content)."""
    manifest = {
        "format": "witness-package/1",
        "createdAt": now_iso(),
        "createdBy": created_by,
        "incident": {"incidentId": incident_id, "tarId": tar_id, "versions": versions},
        "organizations": organizations,
        "chain": chain,
        "files": [{"evidenceId": evidence_id, "path": path} for evidence_id, path, _ in files],
    }
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("witness-package.json", json.dumps(manifest, indent=2, ensure_ascii=False))
        for _, path, content in files:
            archive.writestr(path, content)
        archive.writestr("HOW-TO-VERIFY.txt", HOW_TO_VERIFY)
    return buffer.getvalue()


def file_name(incident_id: str, version: int) -> str:
    return f"WITNESS-{incident_id}-v{version}.zip"
