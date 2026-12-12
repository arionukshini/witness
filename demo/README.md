# demo

A pretend server (`srv01`) and the people who attack it. The scripts only write files in this repository: log lines in `demo/server/`, and for the insider our own database in `backend/data/`. No network is used and nothing real is attacked.

| Script | Who | What it does |
|---|---|---|
| `make_baseline.py` | the server | Writes a normal working day into `auth.log` and `syslog` |
| `attack.py [--fast]` | outside attacker | Guesses root's password, logs in, creates a back door |
| `cleanup.py` | outside attacker | Deletes their lines from `auth.log` |
| `insider_tamper.py [INCIDENT] [--file NAME]` | somebody at NorthPeak | Changes the attacker's address in the stored evidence, then fixes every hash in the database |
| `reset.py` | us | Back to a clean start. The services and the agent can keep running |

Run them from the repository root, for example `py -3 demo/attack.py` (on Linux `python3`). They need nothing but Python.

Recording the video: [RUNBOOK.md](RUNBOOK.md).
