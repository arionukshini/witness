"""Clear all incidents and evidence so the demo can be recorded again.

Keeps the signing keys and the registered organisations, so nothing has to be
registered a second time. Safe to run while the backend is running.

Usage: python backend/scripts/reset_demo.py
"""

import shutil
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.config import load_settings  # noqa: E402
from app.db import Database  # noqa: E402


def main() -> int:
    settings = load_settings()
    if not settings.db_path.is_file():
        print(f"Nothing to reset: {settings.db_path} does not exist.")
        return 0
    with Database(settings.db_path).open() as conn:
        for table in ("incidents", "versions", "evidence", "source_state"):
            count = conn.execute(f"DELETE FROM {table}").rowcount
            print(f"  {table:<13} {count} rows removed")
        orgs = conn.execute("SELECT org_id, tar_id FROM orgs ORDER BY org_id").fetchall()
    for folder in ("evidence", "drift", "packages"):
        shutil.rmtree(settings.data_dir / folder, ignore_errors=True)
    left = [folder for folder in ("evidence", "drift", "packages") if (settings.data_dir / folder).exists()]
    if left:
        print(f"Could not remove {', '.join(left)} in {settings.data_dir}. Is a file open?", file=sys.stderr)
        return 1
    print("Clean. Organisations kept:")
    for org in orgs:
        print(f"  {org['org_id']:<13} {org['tar_id'] or 'not registered yet'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
