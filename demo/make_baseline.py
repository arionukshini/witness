"""Write a normal working day into the logs of the two fake servers, srv01 and clinic01.

The events come from a fixed seed, so every take looks the same. Only the
clock moves, so the day always ends about now. srv01 also runs the clinic's
software, so its logs hold patient data: invented names, e-mail addresses and
phone numbers, which a redacted copy has to hide.

Usage: python demo/make_baseline.py
"""

import random
from datetime import datetime, timedelta

from common import BACKUP_SERVER_IP, BLOCKLIST, CLINIC, HOST, REPO, SSHD_CONFIG, syslog_line, write_bytes, write_log

HOURS = 8
ADMINS = {
    HOST: {"deploy": "10.0.0.14", "backup": BACKUP_SERVER_IP, "mira": "10.0.0.32"},
    CLINIC: {"lumen-it": "10.1.0.11", "backup": BACKUP_SERVER_IP},
}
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

# Invented people. Any likeness to a real patient is an accident
PATIENT_LINES = {
    "auth.log": [
        "patient Arta Hoxha opened by dr.krasniqi@lumen.example",
        "patient Driton Gashi opened by nurse.ahmeti@lumen.example",
        "patient Blerta Morina opened by dr.shala@lumen.example",
        "patient Agon Berisha opened by dr.krasniqi@lumen.example",
        "patient Teuta Rexhepi opened by dr.shala@lumen.example",
        "patient Ilir Kelmendi opened by nurse.ahmeti@lumen.example",
        "patient Fjolla Bytyqi opened by dr.krasniqi@lumen.example",
    ],
    "syslog": [
        "appointment reminder for patient Besnik Zeqiri sent to +383 44 218 905",
        "appointment reminder for patient Mimoza Halimi sent to 049 552 310",
        "lab result for personal number 1203984455 filed by dr.shala@lumen.example",
        "appointment reminder for patient Ardit Sylejmani sent to +383 45 701 288",
        "lab result for personal number 1187305521 filed by dr.krasniqi@lumen.example",
        "prescription for patient Rina Hasani printed by nurse.ahmeti@lumen.example",
        "appointment reminder for patient Leutrim Osmani sent to 044 913 076",
    ],
}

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


def ssh_session(rng: random.Random, start: datetime, admins: dict[str, str]) -> list[Event]:
    """A colleague logs in, perhaps runs something as root, and leaves."""
    user, address = rng.choice(list(admins.items()))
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


def patients(rng: random.Random, start: datetime, name: str) -> list[Event]:
    return [
        (start + timedelta(seconds=rng.randint(0, HOURS * 3600 - 60)), "clinic-app[300]", line)
        for line in PATIENT_LINES[name]
    ]


def auth_events(rng: random.Random, start: datetime, host: str) -> list[Event]:
    events: list[Event] = []
    for minute in range(17, HOURS * 60, 60):
        cron = f"CRON[{rng.randint(1200, 29000)}]"
        at = start + timedelta(minutes=minute, seconds=1)
        events.append((at, cron, "pam_unix(cron:session): session opened for user root(uid=0) by (uid=0)"))
        events.append((at, cron, "pam_unix(cron:session): session closed for user root"))
    for _ in range(48 if host == HOST else 20):
        events += ssh_session(rng, start + timedelta(seconds=rng.randint(0, HOURS * 3600 - 900)), ADMINS[host])
    if host == HOST:
        events += patients(rng, start, "auth.log")
    return events


def syslog_events(rng: random.Random, start: datetime, host: str) -> list[Event]:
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
    if host == HOST:
        events += patients(rng, start, "syslog")
    return events


def main() -> None:
    start = datetime.now().replace(microsecond=0) - timedelta(hours=HOURS, minutes=1)
    for host, seeds in ((HOST, (101, 202)), (CLINIC, (303, 404))):
        for name, seed, events in (("auth.log", seeds[0], auth_events), ("syslog", seeds[1], syslog_events)):
            # Stable sort: lines of the same second stay in the order they happened
            ordered = sorted(events(random.Random(seed), start, host), key=lambda event: event[0])
            path = write_log(name, [syslog_line(*event, host=host) for event in ordered], host)
            print(f"  {path.relative_to(REPO).as_posix()}  {len(ordered)} lines")
    write_bytes(SSHD_CONFIG, "".join(line + "\n" for line in SSHD_SETTINGS).encode())
    print(f"  {SSHD_CONFIG.relative_to(REPO).as_posix()}  PermitRootLogin no")
    BLOCKLIST.unlink(missing_ok=True)  # nobody has been warned yet
    print(f"srv01 and {CLINIC} look like a normal working day. Nobody is on a block list.")


if __name__ == "__main__":
    main()