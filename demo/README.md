# demo

Two pretend servers and the people who attack them. Everything here is simulated: the servers are folders, the attack is log lines, and the firewall is a text file. The scripts only write files in this repository (`demo/server/`, and for the insider our own database in `backend/data/`). The only network traffic goes to our own services on this computer. Nothing real is attacked.

| Server | Folder | Belongs to | Agent |
|---|---|---|---|
| `srv01` | `demo/server/var/log`, `demo/server/etc/ssh/sshd_config` | NorthPeak IT runs it for Lumen Clinic. It also runs the clinic's software, so its logs hold patient data | `py -3 agent/witness_agent.py` |
| `clinic01` | `demo/server/clinic01/` | Lumen Clinic's own server. Its firewall reads `etc/witness-blocklist` | `py -3 agent/witness_agent.py --config agent/config.clinic01.json` |

| Script | Who | What it does |
|---|---|---|
| `make_baseline.py` | the servers | Writes a normal working day for both servers, with about 14 lines of invented patient data on `srv01`, and the SSH configuration with `PermitRootLogin no`. Empties the block list |
| `attack.py [--fast]` | outside attacker | Guesses root's password on `srv01`, logs in, creates a back door, and allows root logins in the SSH configuration |
| `attack.py --target clinic01` | the same attacker | Tries the clinic next. If the block list names the address, only firewall lines appear: "clinic01 does not answer" |
| `kill_agent.py` | outside attacker | Kills the agent of `srv01` without a goodbye, so that the next steps are not recorded. Only if `agent/state.srv01.pid` is fresh |
| `cleanup.py` | outside attacker | Deletes their lines from `auth.log` of `srv01` |
| `plant_false_warning.py` | somebody on the network | Writes a warning straight into BCBCTI, which has no login: NorthPeak supposedly reports an attacker at `10.0.0.21`, which is our own backup server. Then shows that the backend refuses it |
| `insider_tamper.py [INCIDENT] [--file NAME]` | somebody at NorthPeak | Changes the attacker's address in the stored evidence, then fixes every hash in the database |
| `stand_in.py share\|redact\|report` | us, at the console | Does what the console's buttons do, for as long as they do not exist: warn the others, make a redacted copy for the insurer, file the NIS2 early warning |
| `reset.py` | us | Back to a clean start for both servers. The services and the agents can keep running |

Run them from the repository root, for example `py -3 demo/attack.py` (on Linux `python3`). They need nothing but Python.

The patients, doctors, phone numbers and personal numbers in the logs are invented.

Recording the video: [RUNBOOK.md](RUNBOOK.md).