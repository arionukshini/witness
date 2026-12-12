"""Making and handing out redacted copies of evidence (see redaction.py)."""

from pathlib import Path

from . import packages, redaction
from .books import LINE_SEALS, record_of
from .clock import now_iso
from .db import Database
from .errors import ApiError
from .incidents import Incidents, safe_file_name
from .jcs import sha256_hex
from .orgs import Organizations, package_view


def copy_path(incident_id: str, package_sha256: str) -> Path:
    return Path("redacted") / incident_id / f"{package_sha256}.zip"


def count(number: int, what: str) -> str:
    return f"{number} {what}{'' if number == 1 else 's'}"


class RedactedCopies:
    def __init__(self, db: Database, orgs: Organizations, incidents: Incidents):
        self._db = db
        self._orgs = orgs
        self._incidents = incidents

    def _sealed_lines(self, incident_id: str, evidence_id: str) -> tuple[dict, bytes, list[bytes]] | None:
        """Item, secret and lines, or nothing if this file was not sealed line by line."""
        item, content = self._incidents.evidence_content(incident_id, evidence_id)
        with self._db.open() as conn:
            row = conn.execute(
                "SELECT secret FROM line_keys WHERE incident_id = ? AND evidence_id = ?", (incident_id, evidence_id)
            ).fetchone()
        lines = redaction.split_lines(content)
        return (item, bytes.fromhex(row["secret"]), lines) if row and lines is not None else None

    def lines(self, incident_id: str, evidence_id: str) -> dict:
        """The evidence line by line, with suggestions for what to hide."""
        found = self._sealed_lines(incident_id, evidence_id)
        if found is None:
            raise ApiError(409, "not_redactable", "Only text files can be shared with lines hidden.")
        item, _, lines = found
        text = [line.decode("utf-8") for line in lines]
        return {
            "evidenceId": evidence_id,
            "name": item["name"],
            "source": item["source"],
            "lines": [
                {"n": n, "text": line, "personal": redaction.personal_data_in(line)} for n, line in enumerate(text, 1)
            ],
        }

    async def create(
        self, incident_id: str, acting: str, recipient: str, reason: str, hide: dict[str, set[int]]
    ) -> dict:
        """Build the copy, then record in the chain of custody what was hidden, for whom and why."""
        await self._incidents.require_open(incident_id, acting)
        org = self._orgs.get(acting)
        with self._db.open() as conn:
            tar = conn.execute("SELECT tar_id FROM line_seals WHERE incident_id = ?", (incident_id,)).fetchone()
            rows = [row for row in LINE_SEALS.all(conn, incident_id) if row["anchored"]]
        seal = record_of(rows[-1]) if rows else {"files": []}
        roots = {file["evidenceId"]: file["root"] for file in seal["files"]}

        files, readable, summary = [], [], []
        for evidence_id, hidden in sorted(hide.items()):
            found = self._sealed_lines(incident_id, evidence_id)
            if found is None:
                raise ApiError(409, "not_redactable", f"{evidence_id} is not a text file that can be redacted.")
            item, secret, lines = found
            if evidence_id not in roots:
                raise ApiError(409, "not_anchored", "The line seal is still being anchored. Try again in a few seconds.")
            if redaction.root_of(secret, lines) != roots[evidence_id]:
                raise ApiError(409, "copy_altered", f"Our copy of {item['name']} is no longer what was sealed.")
            if not all(1 <= n <= len(lines) for n in hidden):
                raise ApiError(422, "invalid_request", f"{item['name']} has {len(lines)} lines.")
            path = f"evidence/{evidence_id}__{safe_file_name(item['name'])}"
            files.append({
                "evidenceId": evidence_id,
                "path": path,
                "hidden": len(hidden),
                "lines": redaction.redact(secret, lines, hidden),
            })
            readable.append((path, redaction.readable(lines, hidden, org["name"])))
            summary.append({"evidenceId": evidence_id, "lines": len(lines), "hidden": len(hidden)})

        content = packages.build_redacted(
            {
                "format": "witness-redacted/1",
                "createdAt": now_iso(),
                "createdBy": acting,
                "incidentId": incident_id,
                "recipient": recipient,
                "reason": reason,
                "seal": {
                    "tarId": tar["tar_id"],
                    "version": rows[-1]["version"],
                    "checksum": rows[-1]["checksum"],
                    "data": seal,
                },
                "organizations": [package_view(o) for o in self._orgs.all()],
                "chain": self._incidents.chain_info(tar["tar_id"]),
                "files": files,
            },
            readable,
        )
        hidden = sum(file["hidden"] for file in summary)
        total = sum(file["lines"] for file in summary)
        package_sha256 = sha256_hex(content)
        self._incidents.save_file(copy_path(incident_id, package_sha256), content)
        return await self._incidents.add_event(
            incident_id,
            acting,
            "REDACTED",
            f"{org['name']} made a copy for {recipient} with {hidden} of {count(total, 'line')} hidden: {reason}",
            {"redaction": {
                "recipient": recipient,
                "reason": reason,
                "files": summary,
                "packageSha256": package_sha256,
            }},
        )

    def get(self, incident_id: str, seq: int) -> tuple[str, bytes]:
        records = [version["record"] for version in self._incidents.detail(incident_id)["versions"]]
        record = next((r for r in records if r["seq"] == seq and r["event"] == "REDACTED"), None)
        content = record and self._incidents.read_file(copy_path(incident_id, record["redaction"]["packageSha256"]))
        if not content:
            raise ApiError(404, "package_not_found", f"Version {seq} of {incident_id} is not a redacted copy.")
        return f"WITNESS-{incident_id}-redacted-v{seq}.zip", content
