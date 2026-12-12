# agent

Watches log files on a server. When a rule matches, it copies the logs at once and sends them to the backend, which signs and anchors them. Python standard library only.

```
py -3 demo/make_baseline.py
py -3 agent/witness_agent.py
```

On Linux use `python3`. `--dry-run` prints what would be sent instead of sending it.

## What it detects

| Rule | Matches |
|---|---|
| `brute-force` | 5 failed SSH passwords from one address within 60 seconds |
| `root-login` | Somebody logs in directly as root |
| `priv-change` | `sudo` with a command that creates or changes users, opens file permissions to everyone, or runs a script from the internet |

The rules are in [rules.py](rules.py).

## How it behaves

- It copies the files before it talks to anyone, so a slow or missing network does not delay the copy.
- If the backend is down, copies wait in `agent/outbox/` and are sent when it is back. They survive a restart of the agent.
- Detections that belong together become versions of one incident.
- After sealing it keeps comparing. A log that only grows is normal. A log that lost or changed sealed lines is reported, and the console shows which lines.
- The copy is taken at detection. "Sealed … after detection" also counts the time until the backend has it.

It cannot help with lines that were deleted before a rule matched, and somebody with full control of the server can stop it. That is why it seals at the first sign of an attack and not at the end of the day.

## Settings

`config.example.json` is used as it is. Copy it to `config.json` to change the watched folder, the files or the host name. `WITNESS_API` and `WITNESS_AGENT_TOKEN` from the environment or the root `.env` win over the file.

Tests, with the backend's Python because it has pytest:

```
backend\.venv\Scripts\python -m pytest agent -c agent/pytest.ini -q
```
