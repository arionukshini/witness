"""Break into a fake server: guess root's password, log in, leave a back door.

Only writes log lines. Nothing is attacked and no network is used.

  srv01 (the default): the attacker gets in, creates a back door and opens SSH for root.
  --target clinic01: the same attacker tries the clinic next. If the clinic's block list
  names the address, its firewall drops every packet and only that is logged.

Usage: python demo/attack.py [--target srv01|clinic01] [--fast]
"""

import argparse
import random
import time
from datetime import datetime

from common import (
    ATTACKER_IP, BACKDOOR_USER, CLINIC, HOST, SSHD_CONFIG,
    append_log, blocked_addresses, require_logs, syslog_line, write_bytes,
)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--target", choices=[HOST, CLINIC], default=HOST, help=f"default: {HOST}")
    parser.add_argument("--fast", action="store_true", help="no pauses between the steps")
    args = parser.parse_args()
    host, fast = args.target, args.fast
    require_logs(host)

    def log(name: str, process: str, message: str) -> None:
        append_log(name, syslog_line(datetime.now(), process, message, host), host)

    def pause(seconds: float) -> None:
        if not fast:
            time.sleep(seconds)

    if host == CLINIC and ATTACKER_IP in blocked_addresses():
        print(f"Attacker at {ATTACKER_IP} tries {CLINIC} next")
        rng = random.Random(7)
        for attempt in range(1, 5):
            log("syslog", "kernel", (
                f"[UFW BLOCK] IN=eth0 OUT= MAC=52:54:00:3e:91:0c SRC={ATTACKER_IP} DST=10.1.0.5 LEN=60 TOS=0x00 "
                f"PREC=0x00 TTL=52 ID={rng.randint(10000, 65000)} DF PROTO=TCP SPT={51200 + attempt * 7} DPT=22 "
                "WINDOW=64240 RES=0x00 SYN URGP=0"
            ))
            print(f"  connection attempt {attempt}: no answer")
            pause(0.8)
        print(f"{CLINIC} does not answer. Somebody warned them.")
        return

    print(f"Attacker at {ATTACKER_IP} starts guessing the root password of {host}")
    for attempt in range(1, 7):
        log("auth.log", "sshd[812]", f"Failed password for root from {ATTACKER_IP} port {51100 + attempt * 3} ssh2")
        print(f"  wrong password, attempt {attempt}")
        pause(0.7)
    pause(4.5)

    log("auth.log", "sshd[812]", f"Accepted password for root from {ATTACKER_IP} port 51122 ssh2")
    log("auth.log", "sshd[812]", "pam_unix(sshd:session): session opened for user root(uid=0) by (uid=0)")
    print("  password found: logged in as root")
    if host == CLINIC:
        print(f"The attacker is in {CLINIC} too. Nobody warned them.")
        return
    pause(6)

    command = f"/usr/sbin/useradd -m {BACKDOOR_USER}"
    log("auth.log", "sudo", f"    root : TTY=pts/1 ; PWD=/root ; USER=root ; COMMAND={command}")
    log("auth.log", "useradd[871]", f"new user: name={BACKDOOR_USER}, UID=1004, GID=1004, home=/home/{BACKDOOR_USER}")
    print(f"  created the user {BACKDOOR_USER}")
    pause(2)  # after the seal, so every run seals the same files

    log("syslog", "crontab[884]", "(root) REPLACE (root)")
    print("  changed root's crontab, to come back later")
    pause(1)

    if SSHD_CONFIG.is_file():
        settings = SSHD_CONFIG.read_bytes().replace(b"PermitRootLogin no", b"PermitRootLogin yes")
        write_bytes(SSHD_CONFIG, settings)
        print("  allowed root logins in the SSH configuration, to keep the door open")
    print("The attacker is in. Run demo/cleanup.py to let them hide it.")


if __name__ == "__main__":
    main()