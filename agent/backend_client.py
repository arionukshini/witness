"""Talks to the Witness backend over HTTP, with the standard library only."""

import json
import urllib.error
import urllib.parse
import urllib.request
import uuid

SEAL_TIMEOUT_S = 90  # the backend answers after anchoring, which can take a while
REPORT_TIMEOUT_S = 10


class Unreachable(Exception):
    """No usable answer. Trying again later can help."""


class Refused(Exception):
    """The backend understood and said no."""

    def __init__(self, status: int, code: str, detail: str):
        super().__init__(f"{code}: {detail}")
        self.status = status
        self.code = code


def _multipart(fields: dict[str, str], files: list[tuple[str, str, bytes]]) -> tuple[bytes, str]:
    """`files` holds (form field, file name, content)."""
    boundary = uuid.uuid4().hex
    parts = [
        f'--{boundary}\r\nContent-Disposition: form-data; name="{name}"\r\n\r\n{value}\r\n'.encode()
        for name, value in fields.items()
    ]
    for field, name, content in files:
        head = (
            f'--{boundary}\r\nContent-Disposition: form-data; name="{field}"; filename="{name}"\r\n'
            "Content-Type: application/octet-stream\r\n\r\n"
        )
        parts.append(head.encode() + content + b"\r\n")
    parts.append(f"--{boundary}--\r\n".encode())
    return b"".join(parts), f"multipart/form-data; boundary={boundary}"


class Backend:
    def __init__(self, url: str, token: str):
        self.url = url.rstrip("/")
        self._token = token

    def _call(self, path: str, body: bytes | None, content_type: str | None, timeout: float):
        """POST when there is a body, GET otherwise."""
        headers = {"X-Witness-Agent-Token": self._token}
        if content_type:
            headers["Content-Type"] = content_type
        request = urllib.request.Request(f"{self.url}/api/agent/{path}", data=body, headers=headers)
        try:
            with urllib.request.urlopen(request, timeout=timeout) as response:
                return json.load(response)
        except urllib.error.HTTPError as exc:
            try:
                answer = json.load(exc)
                code, detail = answer["error"], answer["detail"]
            except (ValueError, KeyError, TypeError, OSError):
                raise Unreachable(f"{self.url} answered {exc.code}") from exc
            if exc.code >= 500:  # for example registry_not_ready, right after a start
                raise Unreachable(detail) from exc
            raise Refused(exc.code, code, detail) from exc
        except (OSError, ValueError) as exc:
            reason = getattr(exc, "reason", exc)
            refused = isinstance(reason, ConnectionRefusedError)
            raise Unreachable(f"nothing answers at {self.url}" if refused else f"{self.url}: {reason}") from exc

    def _json(self, path: str, body: dict, timeout: float):
        return self._call(path, json.dumps(body).encode(), "application/json", timeout)

    def seal(self, meta: dict, files: dict[str, bytes]) -> dict:
        body, content_type = _multipart(
            {"meta": json.dumps(meta)}, [("files[]", name, content) for name, content in files.items()]
        )
        return self._call("seal", body, content_type, SEAL_TIMEOUT_S)

    def heartbeat(self, report: dict) -> None:
        self._json("heartbeat", report, REPORT_TIMEOUT_S)

    def drift(self, meta: dict, name: str, content: bytes) -> None:
        body, content_type = _multipart({"meta": json.dumps(meta)}, [("file", name, content)])
        self._call("drift", body, content_type, REPORT_TIMEOUT_S)

    def checkpoint(self, body: dict, timeout: float | None = None) -> dict:
        return self._json("checkpoint", body, timeout or REPORT_TIMEOUT_S)

    def last_checkpoint(self, org_id: str, hostname: str) -> dict:
        query = urllib.parse.urlencode({"orgId": org_id, "hostname": hostname})
        return self._call(f"checkpoint?{query}", None, None, REPORT_TIMEOUT_S)

    def threats(self, org_id: str) -> list:
        """Trusted warnings from the other organisations. The backend has checked them already."""
        query = urllib.parse.urlencode({"orgId": org_id})
        return self._call(f"threats?{query}", None, None, REPORT_TIMEOUT_S)

    def sighting(self, body: dict) -> dict:
        return self._json("sighting", body, REPORT_TIMEOUT_S)


class DryRun:
    """Prints what would be sent, for work without a backend."""

    url = "dry run, nothing is sent"

    def __init__(self) -> None:
        self._versions = 0
        self._checkpoints = 0

    def seal(self, meta: dict, files: dict[str, bytes]) -> dict:
        print("POST /api/agent/seal", json.dumps(meta, indent=2))
        for name, content in files.items():
            print(f"  files[] {name}, {len(content)} bytes")
        self._versions += 1
        return {"incidentId": "DRY-RUN", "version": self._versions, "anchored": False, "msFromDetection": 0}

    def heartbeat(self, report: dict) -> None:
        pass  # every two seconds would hide everything else

    def drift(self, meta: dict, name: str, content: bytes) -> None:
        print("POST /api/agent/drift", json.dumps(meta), f"file {name}, {len(content)} bytes")

    def checkpoint(self, body: dict, timeout: float | None = None) -> dict:
        self._checkpoints += 1
        if self._checkpoints == 1 or body.get("stopping") or not all(f["intact"] for f in body["files"]):
            print("POST /api/agent/checkpoint", json.dumps(body, indent=2))  # not every one, they come every few seconds
        return {"hostId": f"{body.get('orgId')}.{body['hostname']}", "seq": self._checkpoints, "at": "", "tarId": None}

    def last_checkpoint(self, org_id: str, hostname: str) -> dict:
        return {"seq": None, "at": None, "files": []}

    def threats(self, org_id: str) -> list:
        return []

    def sighting(self, body: dict) -> dict:
        print("POST /api/agent/sighting", json.dumps(body, indent=2))
        return {"stixId": body["stixId"], "new": True}