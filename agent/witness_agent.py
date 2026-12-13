"""Witness agent: records every log all the time, and seals them the moment an attack shows.

1. Every few seconds sends size and SHA-256 of every watched file to the backend,
   which signs and anchors them as a checkpoint. A log may only grow, so a log
   that was rewritten shows. If the agent is killed, the checkpoints stop, and
   the backend puts the silence on record.
2. Reads new log lines twice a second and checks them against rules.py. Files
   that must not change at all, like the SSH configuration, are compared whole.
3. When a rule fires, copies all watched files at once and sends them to the
   backend, which signs and anchors them. The copy is made before anything else,
   so whatever the attacker does next comes too late.
4. Afterwards reports every two seconds whether the files on this server still
   start with exactly what was sealed. If not, somebody changed them.
5. With a block list in its settings, it also listens for warnings from the other
   organisations, blocks what they name, looks for it in the logs, and reports
   back when the attacker turns up here.

If the backend is down, the copies wait in outbox-<host>/ and are sent later.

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
from threats import Warnings, action_of, org_name, short_tar

HERE = Path(__file__).resolve().parent
MIN_SEAL_INTERVAL_S = 5
HEARTBEAT_S = 2
RETRY_S = 2
STOP_TIMEOUT_S = 3  # how long a planned stop waits for its last checkpoint
THREATS_S = 3  # how often to ask for new warnings
CONFIG_CHANGE = "config-change"  # a file that must not change did
# If several rules fire together, the last one in this list names the seal
SEVERITY = ["brute-force", CONFIG_CHANGE, "priv-change", "root-login"]
# The backend cannot take more evidence for this incident, so open a new one
INCIDENT_IS_OVER = {"incident_not_found", "incident_closed", "db_tampered"}


# --- Output -----------------------------------------------------------------

RED, GREEN, YELLOW = "31;1", "32;1", "33"


if os.name == "nt":
    os.system("")  # makes the classic Windows console show colours instead of their codes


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


def read_now(path: Path) -> bytes:
    """The file as it is on disk. A deleted file counts as empty."""
    try:
        return path.read_bytes()
    except FileNotFoundError:
        return b""


def lines_removed(before: bytes, after: bytes) -> int:
    return (Counter(before.splitlines()) - Counter(after.splitlines())).total()


@dataclass
class WatchedFile:
    name: str
    path: Path
    source: str
    kind: str = "log"  # "log" may only grow. "file" must not change at all
    content: bytes = b""
    # Logs: checked against the rules up to here. Files: the content seen last
    read: Mark = Mark.of(b"")
    approved: Mark | None = None  # files: how it was when the agent first saw it
    sealed: list[Mark] = field(default_factory=list)  # one per seal in this incident
    sealed_content: bytes | None = None  # to say how many lines were removed
    reported: str | None = None  # hash of the last changed copy we uploaded
    checked: Mark | None = None  # what the last checkpoint confirmed by the backend recorded
    checked_content: bytes | None = None  # the same, to say how many lines were removed
    _seen: bytes | None = None
    _stamp: tuple[int, int] | None = None

    def _refresh(self) -> bool:
        """Read the file again if it changed on disk. True if it did."""
        try:
            stat = self.path.stat()
            stamp = (stat.st_size, stat.st_mtime_ns)
            if stamp == self._stamp:
                return False
            content = self.path.read_bytes()
        except FileNotFoundError:
            stamp, content = (0, 0), b""  # deleting a log is one way to clean it up
            if stamp == self._stamp:
                return False
        self._stamp, self.content = stamp, content
        return True

    def new_lines(self) -> list[str]:
        """For a log: read it if it changed and return complete lines not seen before."""
        if not self._refresh():
            return []
        content = self.content
        end = content.rfind(b"\n") + 1
        start = self.read.size if self.read.starts(content) else end  # rewritten: nothing here is new
        self.read = Mark.of(content[:end])
        return content[start:end].decode("utf-8", "replace").splitlines()

    def changed(self) -> str | None:
        """For a file that must not change: says what is different, if it changed."""
        if not self._refresh():
            return None
        before, before_mark = self._seen, self.read
        now = Mark.of(self.content)
        self._seen, self.read = self.content, now
        if self.approved is None:
            self.approved = now  # the first look: this is how it is supposed to be
            return None
        if now in (before_mark, self.approved):
            return None  # the same, or put back the way it was
        if not self.content:
            return "was deleted"
        old = set(before.decode("utf-8", "replace").splitlines()) if before is not None else None
        new = [line.strip() for line in self.content.decode("utf-8", "replace").splitlines() if line.strip()]
        added = [line for line in new if old is not None and line not in old]
        return f"now says: {added[0]}" if added else "changed"

    def intact(self, content: bytes) -> bool:
        """Compared with the last confirmed checkpoint: a log only grew, a file did not change."""
        if self.checked is None:
            return True
        if self.kind == "file":
            return Mark.of(content) == self.checked
        return self.checked.starts(content)

    @property
    def append_only(self) -> bool:
        """Does the file still hold everything that was sealed?"""
        if self.kind == "file":
            return not self.sealed or self.sealed[-1] == Mark.of(self.content)
        return all(mark.starts(self.content) for mark in self.sealed)

    def removed_lines(self) -> int | None:
        if self.sealed_content is None:
            return None
        return lines_removed(self.sealed_content, self.content)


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
                        if approved := mine.get("approved"):
                            file.approved = Mark(**approved)
            except (ValueError, KeyError, TypeError) as exc:
                raise SystemExit(f"{path} cannot be read ({exc}). Delete it to start over.") from exc

    def save(self) -> None:
        if not self._path:
            return
        with self.lock:
            data = {
                "incidentId": self.incident_id,
                "files": {
                    file.name: {
                        "read": vars(file.read),
                        "sealed": [vars(mark) for mark in file.sealed],
                        "approved": vars(file.approved) if file.approved else None,
                    }
                    for file in self.files
                },
            }
            # Its own temporary name: the .pid file of this server is written at the same time
            partial = self._path.with_name(self._path.name + ".partial")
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

    def add(self, match: rules.Match, files: dict[str, bytes], checkpoint_seq: int | None = None) -> None:
        """`checkpoint_seq` is the last checkpoint confirmed before these files were read.

        It is kept with the copy, because the seal may be sent much later, when newer
        checkpoints exist that the copy does not fit.
        """
        trigger = {
            "title": match.title, "rule": match.rule, "line": match.line, "detectedAt": utc_now(),
            "checkpointSeq": checkpoint_seq,
        }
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
    def __init__(
        self,
        host: str,
        state: State,
        outbox: Outbox,
        backend: Backend | DryRun,
        poll_s: float,
        org_id: str = "northpeak",
        checkpoint_s: int = 3,
        pid_file: Path | None = None,
        warnings: Warnings | None = None,
    ):
        self._host = host
        self._org = org_id
        self._state = state
        self._outbox = outbox
        self._backend = backend
        self._poll_s = poll_s
        self._checkpoint_s = checkpoint_s
        self._pid_file = pid_file
        self._rules = rules.all_rules()
        self._problem: str | None = None
        self._restored = False  # asked the backend what the last checkpoint said
        self._seq: int | None = None  # the last checkpoint the backend confirmed
        self._warnings = warnings
        self._sightings: dict[str, tuple[str, str, str]] = {}  # STIX id: line, action, when, not yet reported
        self._wake = threading.Event()

    def run(self) -> None:
        work = [self._send_seals, self._report, self._record] + ([self._listen] if self._warnings else [])
        for job in work:
            threading.Thread(target=self._forever, args=(job,), daemon=True).start()
        while True:
            self._look()
            time.sleep(self._poll_s)

    def stop(self) -> None:
        """A planned stop: one last checkpoint says so, so the backend reports no silence."""
        sent = self._restored and self._checkpoint(stopping=True, timeout=STOP_TIMEOUT_S)
        if self._pid_file:
            self._pid_file.unlink(missing_ok=True)
        if sent:
            say("Stopped. The backend knows that this stop was planned.")
        else:
            say("Stopped. The backend could not be told, so it will report the silence.", YELLOW)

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
            # Taken before any file is read, so the copy below always starts with what it recorded
            seq = self._seq
            files = self._state.files
            fixed = [file for file in files if file.kind == "file"]
            before = [(file.read, file.approved) for file in fixed]
            lines = [line for file in files if file.kind == "log" for line in file.new_lines()]
            matches = [
                rules.Match(rule.id, title, line)
                for line in lines
                for rule in self._rules
                if (title := rule.check(line, self._host))
            ]
            for file in fixed:
                if what := file.changed():
                    title = f"Configuration changed on {self._host}: {file.name}"
                    matches.append(rules.Match(CONFIG_CHANGE, title, f"{file.source} {what}"))
            if matches:
                copy = {file.name: file.content for file in files}
                self._outbox.add(max(matches, key=lambda match: SEVERITY.index(match.rule)), copy, seq)
            if lines or matches or before != [(file.read, file.approved) for file in fixed]:
                self._state.save()
            seen = self._watch_for_warned(lines)
        for match in matches:
            say(f"DETECTED {match.rule}: {match.title}", YELLOW)
        for item, line, action in seen:
            self._say_seen(item, line, action)
        if seen:
            self._wake.set()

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
            "orgId": self._org,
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
                if append_only or file.kind == "file":
                    # A changed configuration is a detection and gets sealed again, not a drift report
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

    # The recorder: a checkpoint of every file, all the time, whether or not anything happened

    def _record(self) -> None:
        started = time.monotonic()
        self._write_pid()
        if not self._restored:
            self._restore()
        if self._restored:
            self._checkpoint()
        time.sleep(max(0, self._checkpoint_s - (time.monotonic() - started)))

    def _write_pid(self) -> None:
        """Lets demo/kill_agent.py find this process, and only while the file is fresh."""
        if not self._pid_file:
            return
        partial = self._pid_file.with_name(self._pid_file.name + ".partial")
        partial.write_text(json.dumps({"pid": os.getpid(), "hostname": self._host, "at": time.time()}), encoding="utf-8")
        try:
            partial.replace(self._pid_file)
        except PermissionError:
            pass  # Windows: somebody reads it right now. The next round writes it again

    def _restore(self) -> None:
        """After a start: what did the last checkpoint say, and do the files still fit it?

        This is how a change made while the agent was dead comes to light.
        """
        try:
            last = self._backend.last_checkpoint(self._org, self._host)
        except (Unreachable, Refused) as exc:
            self._connection(str(exc))
            return
        self._restored = True
        if last.get("seq") is None:
            return  # this server has never been recorded, or the demo was reset
        recorded = {entry["source"]: entry for entry in last["files"]}
        found = []
        with self._state.lock:
            for file in self._state.files:
                if (entry := recorded.get(file.source)) is None:
                    continue
                file.checked = Mark(entry["size"], entry["sha256"])
                if not file.intact(read_now(file.path)):
                    found.append(f"{file.name} was {'changed' if file.kind == 'file' else 'rewritten'}")
        away = f"While I was away ({seconds_in_words(seconds_since(last['at']))})"
        if found:
            say(f"{away}, {' and '.join(found)}", RED)
        else:
            say(f"{away}, the files only grew")

    def _checkpoint(self, stopping: bool = False, timeout: float | None = None) -> bool:
        """Send size and hash of every file as they are now. True if the backend confirmed it."""
        with self._state.lock:
            incident_id = self._state.incident_id
            files = list(self._state.files)
        now = [(file, read_now(file.path)) for file in files]
        entries = [
            {
                "source": file.source, "kind": file.kind, "size": len(content),
                "sha256": hashlib.sha256(content).hexdigest(), "intact": file.intact(content),
            }
            for file, content in now
        ]
        body = {
            "orgId": self._org, "hostname": self._host, "intervalSeconds": self._checkpoint_s,
            "files": entries, "incidentId": incident_id,
        }
        if stopping:
            body["stopping"] = True
        try:
            answer = self._backend.checkpoint(body, timeout)
        except (Unreachable, Refused) as exc:
            # Nothing is kept for later. The next one tries again with the files as they are then,
            # so the hole stays visible
            self._connection(str(exc))
            return False
        self._connection(None)
        seq = answer["seq"]
        with self._state.lock:
            first = self._seq is None
            # A lower number means the backend forgot this server, for example after a demo reset
            fresh = not first and seq <= self._seq
            self._seq = seq
            for (file, content), entry in zip(now, entries):
                if not entry["intact"] and not fresh:
                    word, what = ("CHANGED", "changed") if file.kind == "file" else ("REWRITTEN", "lost or changed lines")
                    count = ""
                    if file.kind == "log" and file.checked_content is not None:
                        removed = lines_removed(file.checked_content, content)
                        count = f" ({removed} line{'' if removed == 1 else 's'} removed)" if removed else ""
                    say(f"{word}: {file.name} {what} since the last checkpoint{count}. Checkpoint {seq} records it", RED)
                file.checked, file.checked_content = Mark.of(content), content
        if fresh:
            say(f"The backend has no earlier checkpoints of {self._host}. Recording starts over")
        if first or fresh:
            say(f"RECORDING {self._host}: checkpoint {seq} is on record. One every {self._checkpoint_s} s from now on", GREEN)
        return True

    # Warnings from the other organisations

    def _listen(self) -> None:
        """Ask for the trusted warnings, act on new ones, and report sightings."""
        self._send_sightings()
        try:
            current = self._backend.threats(self._org)
        except (Unreachable, Refused) as exc:
            self._connection(str(exc))  # the list on disk keeps protecting meanwhile
        else:
            self._connection(None)
            with self._state.lock:
                added, removed = self._warnings.update(current)
                if not self._warnings.blocklist.exists():
                    self._warnings.write_blocklist()  # somebody deleted it. What we know still counts
            added.sort(key=lambda item: item.get("kind") != "ip")  # addresses first
            for item in added:
                say(f"WARNING from {org_name(item.get('sharedBy'))}: {item['value']}. Registered as {short_tar(item.get('tarId'))}", YELLOW)
            for item in removed:
                say(f"The warning about {item['value']} was withdrawn. It no longer counts here")
            if any(item.get("kind") == "ip" for item in added + removed):
                listed = [item["value"] for item in self._warnings.addresses()]
                say(f"Block list of {self._host}: {', '.join(listed) or 'empty'}. The firewall reads it from {self._warnings.blocklist.name}")
            for item in added:
                self._look_back(item)
            self._send_sightings()
        self._wake.wait(THREATS_S)
        self._wake.clear()

    def _look_back(self, item: dict) -> None:
        """Was this attacker here before? The first question every security team asks."""
        with self._state.lock:
            logs = [file for file in self._state.files if file.kind == "log"]
        found = [
            (file.name, line)
            for file in logs
            for line in read_now(file.path).decode("utf-8", "replace").splitlines()
            if self._warnings.matches(item, line)
        ]
        names = " and ".join(file.name for file in logs)
        if not found:
            say(f"Looked back through {names}: {item['value']} was never here")
            return
        name, line = found[0]
        say(f"LOOKED BACK: {item['value']} was here before, {len(found)} line(s). First in {name}: {line}", RED)
        with self._state.lock:
            if item["stixId"] not in self._warnings.sighted:
                self._sightings.setdefault(item["stixId"], (line, action_of(line), utc_now()))

    def _watch_for_warned(self, lines: list[str]) -> list[tuple[dict, str, str]]:
        """New log lines that name somebody we were warned about. Called with the lock held."""
        if not self._warnings:
            return []
        seen = []
        for line in lines:
            for item in self._warnings.found_in(line):
                stix_id = item["stixId"]
                if stix_id in self._warnings.sighted or stix_id in self._sightings:
                    continue  # only the first sighting counts
                action = action_of(line)
                self._sightings[stix_id] = (line, action, utc_now())
                seen.append((item, line, action))
        return seen

    def _say_seen(self, item: dict, line: str, action: str) -> None:
        who = org_name(item.get("sharedBy"))
        if action == "blocked":
            say(f"BLOCKED: {item['value']} tried {self._host} and did not get in. {who} had warned us", GREEN)
        else:
            say(f"SEEN: {item['value']}, whom {who} warned about, is on {self._host}: {line}", RED)

    def _send_sightings(self) -> None:
        """Tell the organisation that warned us. The backend signs it and publishes it through BCBCTI."""
        with self._state.lock:
            waiting = dict(self._sightings)
        for stix_id, (line, action, seen_at) in waiting.items():
            item = self._warnings.items.get(stix_id)
            if item is None:  # withdrawn meanwhile
                with self._state.lock:
                    self._sightings.pop(stix_id, None)
                continue
            body = {
                "orgId": self._org, "hostname": self._host, "stixId": stix_id,
                "line": line[:8000], "action": action, "seenAt": seen_at,
            }
            try:
                answer = self._backend.sighting(body)
            except Unreachable as exc:
                self._connection(str(exc))
                return  # kept, and tried again in a few seconds
            except Refused as exc:
                say(f"The backend did not take the sighting of {item['value']}: {exc}", YELLOW)
                answer = {"new": False}
            with self._state.lock:
                self._sightings.pop(stix_id, None)
                self._warnings.sighted.add(stix_id)
                self._warnings.save()
            if answer.get("new"):
                say(f"SIGHTING reported: {item['value']} {action} on {self._host}. {org_name(item.get('sharedBy'))} learns that its warning helped", GREEN)


def seconds_since(at: str | None) -> float:
    try:
        then = datetime.fromisoformat(str(at).replace("Z", "+00:00"))
    except ValueError:
        return 0
    return max(0.0, (datetime.now(timezone.utc) - then).total_seconds())


def seconds_in_words(seconds: float) -> str:
    seconds = round(seconds)
    if seconds < 120:
        return f"{seconds} s"
    minutes = seconds // 60
    return f"{minutes} min" if minutes < 120 else f"{minutes // 60} h {minutes % 60} min"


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

    base = config_path.resolve().parent
    folder = (base / config["watchDir"]).resolve()
    if not folder.is_dir():
        raise SystemExit(f"{folder} does not exist. For the demo, run demo/make_baseline.py first.")
    host = config["hostname"]
    org_id = config.get("orgId", "northpeak")
    checkpoint_s = int(config.get("checkpointSeconds", 3))
    files = [WatchedFile(name, folder / name, f"{host}:{config['sourceDir']}/{name}") for name in config["files"]]
    for fixed in config.get("fixedFiles", []):
        path = (base / fixed["path"]).resolve()
        files.append(WatchedFile(path.name, path, f"{host}:{fixed['source']}", kind="file"))
    if len({file.name for file in files}) < len(files):
        raise SystemExit(f"{config_path}: two watched files have the same name.")
    # Each server keeps its own memory, so two agents on one computer do not mix them up
    state = State(None if args.dry_run else HERE / f"state.{host}.json", files)
    outbox = Outbox(HERE / (f"outbox-dry-run-{host}" if args.dry_run else f"outbox-{host}"))
    backend = DryRun() if args.dry_run else Backend(config["api"], config["token"])
    pid_file = None if args.dry_run else HERE / f"state.{host}.pid"
    warnings = None
    if config.get("blocklist"):
        threats_file = None if args.dry_run else HERE / f"state.{host}.threats.json"
        warnings = Warnings(threats_file, (base / config["blocklist"]).resolve(), host)
        warnings.write_blocklist()  # what is on disk still protects, before the network answers

    say(f"Witness agent on {host} for {org_id}, watching {', '.join(file.name for file in files)}")
    rule_ids = [rule.id for rule in rules.all_rules()] + ([CONFIG_CHANGE] if any(f.kind == "file" for f in files) else [])
    say(f"Rules: {', '.join(rule_ids)}. Checkpoints every {checkpoint_s} s. Backend: {backend.url}")
    if state.incident_id:
        say(f"Continuing {state.incident_id}")
    if len(outbox):
        say(f"{len(outbox)} seal(s) from last time still to send")
    if warnings:
        known = len(warnings.items)
        say(f"Listening for warnings from the other organisations. {known} known, block list in {warnings.blocklist.name}")
    agent = Agent(host, state, outbox, backend, config["pollSeconds"], org_id, checkpoint_s, pid_file, warnings)
    try:
        agent.run()
    except KeyboardInterrupt:
        agent.stop()


if __name__ == "__main__":
    main()