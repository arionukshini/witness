"""Clear all incidents, evidence, servers and warnings so the demo can be recorded again.

BCBCTI cannot delete what it holds, so older warnings are only left out from now
on. Keeps the signing keys and the registered organisations, so nothing has to be
registered a second time. Safe to run while the backend is running.

Usage: python backend/scripts/reset_demo.py
"""

import shutil
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.clock import utc_now  # noqa: E402
from app.config import load_settings  # noqa: E402
from app.db import Database  # noqa: E402


TABLES = (
    "incidents", "versions", "evidence", "source_state", "hosts", "checkpoints",
    "line_seals", "line_seal_versions", "line_keys", "threats", "sightings",
)
FOLDERS = ("evidence", "drift", "packages", "redacted", "reports")


def main() -> int:
    settings = load_settings()
    if not settings.db_path.is_file():
        print(f"Nothing to reset: {settings.db_path} does not exist.")
        return 0
    db = Database(settings.db_path)
    db.create()  # an older database may not have every table yet
    with db.open() as conn:
        for table in TABLES:
            count = conn.execute(f"DELETE FROM {table}").rowcount
            print(f"  {table:<19} {count} rows removed")
        now = f"{utc_now():%Y-%m-%dT%H:%M:%S.%fZ}"
        conn.execute("INSERT OR REPLACE INTO markers VALUES ('exchange_read_until', ?)", (now,))
        orgs = conn.execute("SELECT org_id, tar_id FROM orgs ORDER BY org_id").fetchall()
    for folder in FOLDERS:
        shutil.rmtree(settings.data_dir / folder, ignore_errors=True)
    left = [folder for folder in FOLDERS if (settings.data_dir / folder).exists()]
    if left:
        print(f"Could not remove {', '.join(left)} in {settings.data_dir}. Is a file open?", file=sys.stderr)
        return 1
    print("Clean. Organisations kept:")
    for org in orgs:
        print(f"  {org['org_id']:<19} {org['tar_id'] or 'not registered yet'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
