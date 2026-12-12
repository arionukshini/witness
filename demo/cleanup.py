"""The attacker hides their traces: delete every line about them from auth.log.

Usage: python demo/cleanup.py
"""

from common import ATTACKER_IP, BACKDOOR_USER, LOG_DIR, require_logs


def main() -> None:
    require_logs()
    path = LOG_DIR / "auth.log"
    lines = path.read_bytes().splitlines(keepends=True)
    traces = (ATTACKER_IP.encode(), BACKDOOR_USER.encode())
    kept = [line for line in lines if not any(trace in line for trace in traces)]
    path.write_bytes(b"".join(kept))
    print(f"The attacker deleted {len(lines) - len(kept)} lines from auth.log.")
    if len(kept) == len(lines):
        print("There was nothing to hide. Run demo/attack.py first.")


if __name__ == "__main__":
    main()
