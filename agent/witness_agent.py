"""Witness agent: watches log files and seals them the moment an attack shows.

1. Reads new log lines twice a second and checks them against rules.py.
2. When a rule fires, copies all watched files at once and sends them to the
   backend, which signs and anchors them. The copy is made before anything else,
   so whatever the attacker does next comes too late.
3. Afterwards reports every two seconds whether the files on this server still
   start with exactly what was sealed. If not, somebody changed them.

If the backend is down, the copies wait in outbox/ and are sent later.

Usage: python agent/witness_agent.py [--config FILE] [--dry-run]
Needs Python 3.11 or newer and nothing else.
"""

import argparse
import hashlib
import json
import os
import shutil
import sys
import threading
import time
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

import rules
from backend_client import Backend, DryRun, Refused, Unreachable

HERE = Path(__file__).resolve().parent
MIN_SEAL_INTERVAL_S = 5
HEARTBEAT_S = 2
RETRY_S = 2
# If several rules fire together, the last one in this list names the seal
SEVERITY = ["brute-force", "priv-change", "root-login"]
# The backend cannot take more evidence for this incident, so open a new one
INCIDENT_IS_OVER = {"incident_not_found", "incident_closed", "db_tampered"}


# --- Output -----------------------------------------------------------------

RED, GREEN, YELLOW = "31;1", "32;1", "33"


def say(text: str, colour: str | None = None) -> None:
    if colour and sys.stdout.isatty():
        text = f"\x1b[{colour}m{text}\x1b[0m"
    print(f"{datetime.now():%H:%M:%S}  {text}", flush=True)


# --- What the agent remembers -----------------------------------------------


@dataclass(frozen=True)
class Mark:
    """The first `size` bytes of a file, and their hash."""

    size: int
    sha256: str

    @classmethod
    def of(cls, content: bytes) -> "Mark":
        return cls(len(content), hashlib.sha256(content).hexdigest())

    def starts(self, content: bytes) -> bool:
        return len(content) >= self.size and hashlib.sha256(content[: self.size]).hexdigest() == self.sha256


@dataclass
class WatchedFile:
    name: str
    path: Path
    source: str
    content: bytes = b""
    read: Mark = Mark.of(b"")  # checked against the rules up to here
    sealed: list[Mark] = field(default_factory=list)  # one per seal in this incident
    sealed_content: bytes | None = None  # to say how many lines were removed
    reported: str | None = None  # hash of the last changed copy we uploaded
    _stamp: tuple[int, int] | None = None

    def new_lines(self) -> list[str]:
        """Read the file if it changed and return complete lines not seen before."""
        try:
            stat = self.path.stat()
            stamp = (stat.st_size, stat.st_mtime_ns)
            if stamp == self._stamp:
                return []
            content = self.path.read_bytes()
        except FileNotFoundError:
            stamp, content = (0, 0), b""  # deleting a log is one way to clean it up
            if not self.content:
                return []
        self._stamp, self.content = stamp, content
        end = content.rfind(b"\n") + 1
        start = self.read.size if self.read.starts(content) else end  # rewritten: nothing here is new
        self.read = Mark.of(content[:end])
        return content[start:end].decode("utf-8", "replace").splitlines()

    @property
    def append_only(self) -> bool:
        """Does the file still start with everything that was ever sealed?"""
        return all(mark.starts(self.content) for mark in self.sealed)

    def removed_lines(self) -> int | None:
        if self.sealed_content is None:
            return None
        return (Counter(self.sealed_content.splitlines()) - Counter(self.content.splitlines())).total()


class State:
    """Survives a restart, so a tampered file is still noticed afterwards."""

    def __init__(self, path: Path | None, files: list[WatchedFile]):
        self._path = path
        self.files = files
        self.incident_id: str | None = None
        self.lock = threading.RLock()
        if path and path.is_file():
            try:
                saved = json.loads(path.read_text(encoding="utf-8"))
                self.incident_id = saved["incidentId"]
                for file in files:
                    if mine := saved["files"].get(file.name):
                        file.read = Mark(**mine["read"])
                        file.sealed = [Mark(**mark) for mark in mine["sealed"]]
            except (ValueError, KeyError, TypeError) as exc:
                raise SystemExit(f"{path} cannot be read ({exc}). Delete it to start over.") from exc

    def save(self) -> None:
        if not self._path:
            return
        with self.lock:
            data = {
                "incidentId": self.incident_id,
                "files": {
                    file.name: {"read": vars(file.read), "sealed": [vars(mark) for mark in file.sealed]}
                    for file in self.files
                },
            }
            partial = self._path.with_suffix(".partial")
            partial.write_text(json.dumps(data, indent=2), encoding="utf-8")
            partial.replace(self._path)

    def forget_incident(self) -> None:
        with self.lock:
            self.incident_id = None
            for file in self.files:
                file.sealed, file.sealed_content, file.reported = [], None, None
            self.save()


# --- Seals waiting to be sent -----------------------------------------------


@dataclass
class Seal:
    """A detection and the files as they were at that moment, kept on disk until sent."""

    folder: Path
    trigger: dict  # title, rule, line, detectedAt
    files: dict[str, bytes]

    def write(self) -> None:
        partial = self.folder.with_suffix(".partial")
        partial.mkdir(parents=True)
        for name, content in self.files.items():
            (partial / name).write_bytes(content)
        (partial / "trigger.json").write_text(json.dumps(self.trigger, indent=2), encoding="utf-8")
        partial.rename(self.folder)

    @classmethod
    def load(cls, folder: Path) -> "Seal":
        trigger = json.loads((folder / "trigger.json").read_text(encoding="utf-8"))
        files = {path.name: path.read_bytes() for path in folder.iterdir() if path.name != "trigger.json"}
        return cls(folder, trigger, files)

    def discard(self) -> None:
        shutil.rmtree(self.folder, ignore_errors=True)

    def continues(self, earlier: "Seal") -> bool:
        """Does this hold everything the earlier one holds?"""
        return all(self.files.get(name, b"").startswith(content) for name, content in earlier.files.items())


class Outbox:
    def __init__(self, folder: Path):
        self._folder = folder
        self._changed = threading.Condition()
        self._sending: Seal | None = None
        self._waiting: list[Seal] = []
        if folder.is_dir():
            # Names are timestamps, so this is the order in which they happened
            self._waiting = [Seal.load(path) for path in sorted(folder.iterdir()) if path.suffix == ""]

    def __len__(self) -> int:
        return len(self._waiting)

    def add(self, match: rules.Match, files: dict[str, bytes]) -> None:
        trigger = {"title": match.title, "rule": match.rule, "line": match.line, "detectedAt": utc_now()}
        seal = Seal(self._folder / str(time.time_ns()), trigger, files)
        with self._changed:
            earlier = next((s for s in reversed(self._waiting) if s is not self._sending), None)
            merge = earlier is not None and seal.continues(earlier)
            if merge and SEVERITY.index(earlier.trigger["rule"]) >= SEVERITY.index(match.rule):
                seal.trigger = earlier.trigger
            seal.write()
            if merge:
                self._waiting.remove(earlier)
                earlier.discard()
            self._waiting.append(seal)
            self._changed.notify()

    def wait(self) -> None:
        with self._changed:
            self._changed.wait_for(lambda: self._waiting)

    def take(self) -> Seal:
        """The oldest seal. It stays in the outbox until done() is called."""
        with self._changed:
            self._sending = self._waiting[0]
            return self._sending

    def done(self, seal: Seal, keep_as: str | None = None) -> None:
        with self._changed:
            self._waiting.remove(seal)
            self._sending = None
            if keep_as:
                seal.folder.rename(seal.folder.with_suffix(keep_as))
            else:
                seal.discard()


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


# --- The agent --------------------------------------------------------------


class Agent:
    def __init__(self, host: str, state: State, outbox: Outbox, backend: Backend | DryRun, poll_s: float):
        self._host = host
        self._state = state
        self._outbox = outbox
        self._backend = backend
        self._poll_s = poll_s
        self._rules = rules.all_rules()
        self._problem: str | None = None

    def run(self) -> None:
        for work in (self._send_seals, self._report):
            threading.Thread(target=self._forever, args=(work,), daemon=True).start()
        while True:
            self._look()
            time.sleep(self._poll_s)

    def _forever(self, work) -> None:
        while True:
            try:
                work()
            except Exception as exc:  # keep watching, whatever happens here
                say(f"Unexpected problem in {work.__name__}: {exc!r}", RED)
                time.sleep(RETRY_S)

    def _connection(self, problem: str | None) -> None:
        """Say it once when the backend goes away, and once when it is back."""
        if problem and problem != self._problem:
            say(f"Backend not ready, trying again: {problem}", YELLOW)
        elif self._problem and not problem:
            say("Backend is back")
        self._problem = problem

    # Detection: never waits for the network

    def _look(self) -> None:
        with self._state.lock:
            lines = [line for file in self._state.files for line in file.new_lines()]
            if not lines:
                return
            matches = [
                rules.Match(rule.id, title, line)
                for line in lines
                for rule in self._rules
                if (title := rule.check(line, self._host))
            ]
            if matches:
                files = {file.name: file.content for file in self._state.files}
                self._outbox.add(max(matches, key=lambda match: SEVERITY.index(match.rule)), files)
            self._state.save()
        for match in matches:
            say(f"DETECTED {match.rule}: {match.title}", YELLOW)

    # Sealing

    def _send_seals(self) -> None:
        self._outbox.wait()
        started = time.monotonic()
        seal = self._outbox.take()
        while not self._send(seal):
            time.sleep(RETRY_S)
        time.sleep(max(0, MIN_SEAL_INTERVAL_S - (time.monotonic() - started)))

    def _send(self, seal: Seal) -> bool:
        state = self._state
        with state.lock:
            incident_id = state.incident_id
            files = seal.files
            if incident_id:
                # What is sealed already does not need to be sealed again
                known = {file.name: {mark.sha256 for mark in file.sealed} for file in state.files}
                files = {n: c for n, c in files.items() if Mark.of(c).sha256 not in known.get(n, ())} or files
        meta = {
            "incidentId": incident_id,
            "hostname": self._host,
            "sources": {file.name: file.source for file in state.files},
            **seal.trigger,
        }
        try:
            answer = self._backend.seal(meta, files)
        except Unreachable as exc:
            self._connection(f"{exc}. The evidence is safe in {seal.folder.parent.name}/")
            return False
        except Refused as exc:
            if exc.code in INCIDENT_IS_OVER and incident_id:
                say(f"{incident_id} takes no more evidence ({exc.code}), opening a new incident", YELLOW)
                state.forget_incident()
            elif exc.status == 401:
                self._connection(f"{exc}")
            else:
                say(f"The backend refused this seal: {exc}. It is kept in {seal.folder.parent.name}/", RED)
                self._outbox.done(seal, keep_as=".refused")
                return True
            return False
        self._connection(None)
        with state.lock:
            state.incident_id = answer["incidentId"]
            for file in state.files:
                if file.name in files:
                    file.sealed.append(Mark.of(files[file.name]))
                    file.sealed_content = files[file.name]
            state.save()
        self._outbox.done(seal)
        anchored = "anchored" if answer["anchored"] else "anchoring…"
        ms = answer["msFromDetection"]
        delay = f"{ms} ms" if ms < 1000 else f"{ms / 1000:.1f} s"
        say(
            f"SEALED {answer['incidentId']} v{answer['version']} · {', '.join(files)} · {delay} after detection · {anchored}",
            GREEN,
        )
        return True

    # Reporting what the files look like now

    def _report(self) -> None:
        time.sleep(HEARTBEAT_S)
        with self._state.lock:
            incident_id = self._state.incident_id
            files = [file for file in self._state.files if file.sealed]
            now = [(file, file.content, Mark.of(file.content), file.append_only) for file in files]
        if not incident_id:
            return
        report = [
            {"source": file.source, "sha256": mark.sha256, "size": mark.size, "appendOnly": append_only}
            for file, _, mark, append_only in now
        ]
        try:
            self._backend.heartbeat({"hostname": self._host, "incidentId": incident_id, "files": report})
            for file, content, mark, append_only in now:
                if append_only:
                    file.reported = None
                elif file.reported != mark.sha256:
                    meta = {"hostname": self._host, "incidentId": incident_id, "source": file.source}
                    self._backend.drift(meta, file.name, content)
                    file.reported = mark.sha256
                    removed = file.removed_lines()
                    count = "" if removed is None else f" ({removed} line{'' if removed == 1 else 's'} removed)"
                    say(f"TAMPERING: {file.name} changed after it was sealed{count}", RED)
            self._connection(None)
        except Unreachable as exc:
            self._connection(str(exc))
        except Refused as exc:
            if exc.code != "incident_not_found":
                self._connection(str(exc))
                return
            say(f"{incident_id} is gone from the backend, starting fresh")
            self._state.forget_incident()
            self._rules = rules.all_rules()


# --- Start ------------------------------------------------------------------


def load_config(path: Path | None) -> tuple[dict, Path]:
    """The given file, else config.json, else the example. The environment and .env win."""
    path = path or next(p for p in (HERE / "config.json", HERE / "config.example.json") if p.is_file())
    try:
        config = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise SystemExit(f"Cannot read {path}: {exc}") from exc
    env_file = HERE.parent / ".env"
    if env_file.is_file():
        for line in env_file.read_text(encoding="utf-8").splitlines():
            key, separator, value = line.partition("=")
            if separator and not key.lstrip().startswith("#"):
                os.environ.setdefault(key.strip(), value.strip().strip("\"'"))
    config["api"] = os.environ.get("WITNESS_API") or config["api"]
    config["token"] = os.environ.get("WITNESS_AGENT_TOKEN") or config["token"]
    return config, path


def main() -> None:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--config", type=Path, help="default: config.json, or config.example.json without one")
    parser.add_argument("--dry-run", action="store_true", help="print the requests instead of sending them")
    args = parser.parse_args()
    config, config_path = load_config(args.config)

    folder = (config_path.resolve().parent / config["watchDir"]).resolve()
    if not folder.is_dir():
        raise SystemExit(f"{folder} does not exist. For the demo, run demo/make_baseline.py first.")
    host = config["hostname"]
    files = [WatchedFile(name, folder / name, f"{host}:{config['sourceDir']}/{name}") for name in config["files"]]
    state = State(None if args.dry_run else HERE / "state.json", files)
    outbox = Outbox(HERE / ("outbox-dry-run" if args.dry_run else "outbox"))
    backend = DryRun() if args.dry_run else Backend(config["api"], config["token"])

    say(f"Witness agent on {host}, watching {', '.join(config['files'])} in {folder}")
    say(f"Rules: {', '.join(rule.id for rule in rules.all_rules())}. Backend: {backend.url}")
    if state.incident_id:
        say(f"Continuing {state.incident_id}")
    if len(outbox):
        say(f"{len(outbox)} seal(s) from last time still to send")
    try:
        Agent(host, state, outbox, backend, config["pollSeconds"]).run()
    except KeyboardInterrupt:
        say("Stopped")


if __name__ == "__main__":
    main()
