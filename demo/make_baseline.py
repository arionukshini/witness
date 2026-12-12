"""Write a normal working day into the logs of the fake server srv01.

The events come from a fixed seed, so every take looks the same. Only the
clock moves, so the day always ends about now.

Usage: python demo/make_baseline.py
"""

import random
from datetime import datetime, timedelta

from common import REPO, SSHD_CONFIG, syslog_line, write_bytes, write_log

HOURS = 8
ADMINS = {"deploy": "10.0.0.14", "backup": "10.0.0.21", "mira": "10.0.0.32"}
SUDO_COMMANDS = [
    "/usr/bin/systemctl restart nginx",
    "/usr/bin/systemctl status postgresql",
    "/usr/bin/apt-get update",
    "/usr/bin/journalctl -u nginx --since today",
    "/usr/bin/du -sh /var/backups",
]
SERVICES = ["Daily apt download activities", "Rotate log files", "Cleanup of Temporary Directories", "Clean php session files"]
KERNEL = [
    "[UFW BLOCK] IN=eth0 OUT= SRC=10.0.0.77 DST=10.0.0.5 PROTO=TCP DPT=23",
    "EXT4-fs (sda1): re-mounted. Opts: errors=remount-ro",
]

# What the SSH server of srv01 is supposed to allow. The agent watches this file as a whole
SSHD_SETTINGS = [
    "# Managed by NorthPeak IT. Changes go through a ticket.",
    "Include /etc/ssh/sshd_config.d/*.conf",
    "Port 22",
    "PermitRootLogin no",
    "PasswordAuthentication yes",
    "KbdInteractiveAuthentication no",
    "UsePAM yes",
    "X11Forwarding no",
    "PrintMotd no",
    "AcceptEnv LANG LC_*",
    "Subsystem sftp /usr/lib/openssh/sftp-server",
]

Event = tuple[datetime, str, str]


def ssh_session(rng: random.Random, start: datetime) -> list[Event]:
    """A colleague logs in, perhaps runs something as root, and leaves."""
    user, address = rng.choice(list(ADMINS.items()))
    sshd = f"sshd[{rng.randint(1200, 29000)}]"
    port = rng.randint(40000, 60999)
    events: list[Event] = []
    if rng.random() < 0.12:
        events.append((start, sshd, f"Failed password for {user} from {address} port {port} ssh2"))
        start += timedelta(seconds=rng.randint(3, 8))
    method = rng.choice(["publickey", "publickey", "password"])
    events += [
        (start, sshd, f"Accepted {method} for {user} from {address} port {port} ssh2"),
        (start, sshd, f"pam_unix(sshd:session): session opened for user {user}(uid=1000) by (uid=0)"),
    ]
    for _ in range(rng.randint(0, 2)):
        start += timedelta(seconds=rng.randint(15, 120))
        command = rng.choice(SUDO_COMMANDS)
        events.append((start, "sudo", f"  {user} : TTY=pts/0 ; PWD=/home/{user} ; USER=root ; COMMAND={command}"))
    start += timedelta(seconds=rng.randint(20, 400))
    events.append((start, sshd, f"pam_unix(sshd:session): session closed for user {user}"))
    return events


def auth_events(rng: random.Random, start: datetime) -> list[Event]:
    events: list[Event] = []
    for minute in range(17, HOURS * 60, 60):
        cron = f"CRON[{rng.randint(1200, 29000)}]"
        at = start + timedelta(minutes=minute, seconds=1)
        events.append((at, cron, "pam_unix(cron:session): session opened for user root(uid=0) by (uid=0)"))
        events.append((at, cron, "pam_unix(cron:session): session closed for user root"))
    for _ in range(48):
        events += ssh_session(rng, start + timedelta(seconds=rng.randint(0, HOURS * 3600 - 900)))
    return events


def syslog_events(rng: random.Random, start: datetime) -> list[Event]:
    events: list[Event] = []
    for minute in range(0, HOURS * 60, 5):
        at = start + timedelta(minutes=minute, seconds=1)
        job = "command -v debian-sa1 > /dev/null && debian-sa1 1 1"
        events.append((at, f"CRON[{rng.randint(1200, 29000)}]", f"(root) CMD ({job})"))
    for _ in range(40):
        at = start + timedelta(seconds=rng.randint(0, HOURS * 3600 - 60))
        service = rng.choice(SERVICES)
        events.append((at, "systemd[1]", f"Starting {service}..."))
        events.append((at + timedelta(seconds=1), "systemd[1]", f"Finished {service}."))
    for _ in range(6):
        events.append((start + timedelta(seconds=rng.randint(0, HOURS * 3600 - 60)), "kernel", rng.choice(KERNEL)))
    return events


def main() -> None:
    start = datetime.now().replace(microsecond=0) - timedelta(hours=HOURS, minutes=1)
    for name, seed, events in (("auth.log", 101, auth_events), ("syslog", 202, syslog_events)):
        # Stable sort: lines of the same second stay in the order they happened
        ordered = sorted(events(random.Random(seed), start), key=lambda event: event[0])
        path = write_log(name, [syslog_line(*event) for event in ordered])
        print(f"  {path.relative_to(REPO).as_posix()}  {len(ordered)} lines")
    write_bytes(SSHD_CONFIG, "".join(line + "\n" for line in SSHD_SETTINGS).encode())
    print(f"  {SSHD_CONFIG.relative_to(REPO).as_posix()}  PermitRootLogin no")
    print("srv01 looks like a normal working day.")


if __name__ == "__main__":
    main()