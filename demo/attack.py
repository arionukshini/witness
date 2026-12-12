"""Break into the fake server: guess root's password, log in, leave a back door.

Only writes log lines. Nothing is attacked and no network is used.

Usage: python demo/attack.py [--fast]
"""

import argparse
import time
from datetime import datetime

from common import ATTACKER_IP, BACKDOOR_USER, SSHD_CONFIG, append_log, require_logs, syslog_line, write_bytes


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--fast", action="store_true", help="no pauses between the steps")
    fast = parser.parse_args().fast
    require_logs()

    def log(name: str, process: str, message: str) -> None:
        append_log(name, syslog_line(datetime.now(), process, message))

    def pause(seconds: float) -> None:
        if not fast:
            time.sleep(seconds)

    print(f"Attacker at {ATTACKER_IP} starts guessing the root password of srv01")
    for attempt in range(1, 7):
        log("auth.log", "sshd[812]", f"Failed password for root from {ATTACKER_IP} port {51100 + attempt * 3} ssh2")
        print(f"  wrong password, attempt {attempt}")
        pause(0.7)
    pause(4.5)

    log("auth.log", "sshd[812]", f"Accepted password for root from {ATTACKER_IP} port 51122 ssh2")
    log("auth.log", "sshd[812]", "pam_unix(sshd:session): session opened for user root(uid=0) by (uid=0)")
    print("  password found: logged in as root")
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