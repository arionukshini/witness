"""Talks to the Witness backend over HTTP, with the standard library only."""

import json
import urllib.error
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

    def _post(self, path: str, body: bytes, content_type: str, timeout: float) -> dict:
        request = urllib.request.Request(
            f"{self.url}/api/agent/{path}",
            data=body,
            headers={"Content-Type": content_type, "X-Witness-Agent-Token": self._token},
        )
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

    def seal(self, meta: dict, files: dict[str, bytes]) -> dict:
        body, content_type = _multipart(
            {"meta": json.dumps(meta)}, [("files[]", name, content) for name, content in files.items()]
        )
        return self._post("seal", body, content_type, SEAL_TIMEOUT_S)

    def heartbeat(self, report: dict) -> None:
        self._post("heartbeat", json.dumps(report).encode(), "application/json", REPORT_TIMEOUT_S)

    def drift(self, meta: dict, name: str, content: bytes) -> None:
        body, content_type = _multipart({"meta": json.dumps(meta)}, [("file", name, content)])
        self._post("drift", body, content_type, REPORT_TIMEOUT_S)


class DryRun:
    """Prints what would be sent, for work without a backend."""

    url = "dry run, nothing is sent"

    def __init__(self) -> None:
        self._versions = 0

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
