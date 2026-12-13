# agent

Watches the logs and the configuration of a server. It records them all the time, and when a rule matches it copies everything at once and sends it to the backend, which signs and anchors it. Python standard library only.

```
py -3 demo/make_baseline.py
py -3 agent/witness_agent.py
```

On Linux use `python3`. `--dry-run` prints what would be sent instead of sending it. `--config FILE` picks another server. The demo has two, and one agent runs for each:

```
py -3 agent/witness_agent.py                                        # srv01, NorthPeak IT
py -3 agent/witness_agent.py --config agent/config.clinic01.json    # clinic01, Lumen Clinic
```

## Before an attack: the recorder

Every few seconds (`checkpointSeconds`, 3 in the demo) the agent sends the size and SHA-256 of every watched file. The backend signs each one as the next version of this server's TAR. This starts when the agent starts, not with the first attack.

- A log may only grow. If it no longer starts with what the last confirmed checkpoint recorded, the next checkpoint says `intact: false` and the agent prints `REWRITTEN`. One change is reported once.
- A configuration file must not change at all. If it does, it is `CHANGED`.
- After a start, the agent asks the backend what the last checkpoint said and compares. This is how it finds what was done while it was dead: `While I was away (34 s), auth.log was rewritten`.
- If the agent is killed, the checkpoints stop. After 3 missed ones (at least 10 seconds) the backend records the silence in the incident. Ctrl+C is a planned stop: one last checkpoint says so, and nothing is recorded as silence.
- If the backend is unreachable, old checkpoints are not collected. The next one has the files as they are then, so the hole stays visible.
- Each seal names the last checkpoint confirmed **before** its files were copied (`checkpointSeq`). The number is kept with the copy in the outbox, because the seal may be sent much later.

## During an attack: what it detects

| Rule | Matches |
|---|---|
| `brute-force` | 5 failed SSH passwords from one address within 60 seconds |
| `root-login` | Somebody logs in directly as root |
| `priv-change` | `sudo` with a command that creates or changes users, opens file permissions to everyone, or runs a script from the internet |
| `config-change` | A file from `fixedFiles` changed, for example `PermitRootLogin yes` in the SSH configuration. Putting it back the way it was is not an alarm |

The line rules are in [rules.py](rules.py).

## After sealing

- It copies the files before it talks to anyone, so a slow or missing network does not delay the copy.
- If the backend is down, copies wait in `agent/outbox-<host>/` and are sent when it is back. They survive a restart of the agent.
- Detections that belong together become versions of one incident.
- It keeps comparing. A log that only grows is normal. A log that lost or changed sealed lines is reported, and the console shows which lines.
- The copy is taken at detection. "Sealed … after detection" also counts the time until the backend has it.

It cannot stop somebody with full control of the server from killing it. It makes sure that this does not go unnoticed.

## Warnings from the others

With `blocklist` in its settings, the agent also acts on what other organisations warn about. `clinic01` does this.

- Every 3 seconds it asks the backend for the trusted warnings from the other organisations. The backend hands out only warnings whose content, TAR and signature are in order, so a warning that somebody planted in BCBCTI never arrives here.
- A new warning is announced: `WARNING from NorthPeak IT: 185.220.101.7. Registered as urn:tar:…d788`.
- Addresses go into the block list, which is replaced in one step so that nobody reads half of it. A real server feeds it into its firewall. In the demo the firewall is simulated, and `demo/attack.py --target clinic01` reads the list.
- At once it looks back through the logs: was this attacker here before?
- When the attacker turns up, it reports a sighting with the log line: `blocked` if it is a firewall line, else `seen`. The backend signs it and publishes it through BCBCTI, so the organisation that warned learns that it helped. Only the first sighting per server and warning counts.
- Only whole values match: `10.0.0.5` is not `10.0.0.50`, and `backdoor` is not `backdoor2`.
- The warnings are kept in `state.<host>.threats.json`, so they still protect when the network is gone. A warning that disappears from the backend's list is taken off the block list.

## Settings

`config.example.json` is used as it is. Copy it to `config.json`, or pass `--config`, to change the folder, the files, the server name or the organisation. `WITNESS_API` and `WITNESS_AGENT_TOKEN` from the environment or the root `.env` win over the file.

| Key | |
|---|---|
| `orgId` | The organisation that runs the server: `northpeak` or `lumen` |
| `hostname` | The server's name, for example `srv01` |
| `watchDir`, `files`, `sourceDir` | The logs: where they are here, and what they are called on the real server |
| `fixedFiles` | Files that must not change: `path` here, `source` on the real server |
| `pollSeconds` | How often to read new lines |
| `checkpointSeconds` | How often to send a checkpoint |
| `blocklist` | Optional. Where to write the block list. Turns on listening for warnings |

Each server keeps its own memory: `state.<host>.json`, `state.<host>.threats.json`, `outbox-<host>/` and `state.<host>.pid` in this folder. Git ignores all of them. The `.pid` file holds the process number, refreshed with every checkpoint, so that `demo/kill_agent.py` can find this agent.

Tests, with the backend's Python because it has pytest:

```
backend\.venv\Scripts\python -m pytest agent -c agent/pytest.ini -q
```