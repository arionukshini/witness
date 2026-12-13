# Witness

Witness seals security evidence the moment an incident is detected and records every hand-off of that evidence as a signed, blockchain-anchored version of one Compellio TAR, so anyone can check it without trusting our servers.

Team Mosaic, University of Prishtina. BlockJump Open Innovation Challenges 2026, Challenge 3: Cybersecurity.

## What it does

1. An agent on the server sees an attack in the logs and copies them at once. Milliseconds later the copy is hashed and signed with Ed25519, and within seconds it is anchored on the blockchain through the Compellio Registry.
2. Each incident is one TAR. Every later event is a new version of it: more evidence, a note, a hand-off, the close. Each version contains the checksum of the one before.
3. A hand-off needs two signatures. The holder offers, and custody moves only when the receiver countersigns.
4. If the attacker deletes log lines later, the console shows which ones. If an insider rewrites our own database, the check against the blockchain shows that too.
5. Whoever receives the evidence package can verify it on a page that never contacts our servers. It reads the checksums from the blockchain itself.

It goes further on both sides of an incident:

- **Before:** every server has a recorder. Signed checkpoints of its logs are anchored every few seconds, so deleting lines before anybody noticed the attack is provable too. If an attacker kills the agent, the silence itself goes on record.
- **During:** an attacked organisation warns the others through [Compellio's BCBCTI](https://github.com/compellio/bcbcti) (STIX and TAXII 2.1). Each warning is a TAR and carries a signature, so a planted false warning is refused.
- **After:** evidence can be shared with private lines hidden, and the receiver can still prove that every visible line is original. Reports to the authorities are recorded with their NIS2 deadlines.

## Run it

You need Docker with Compose v2, Python 3.11 or newer, and Node 20.19 or newer. Run everything from the repository root. On Linux use `python3` in place of `py -3`.

```
py -3 start.py
```

This starts the Registry, BCBCTI, a local chain, the backend, the console and the verifier. The first time takes a few minutes, because it downloads the images and packages. When it says "Witness is running", open the console at http://localhost:5173.

Then start the agents of both demo servers, each in its own terminal: `srv01` belongs to NorthPeak IT, `clinic01` to Lumen Clinic.

```
py -3 agent/witness_agent.py
py -3 agent/witness_agent.py --config agent/config.clinic01.json
```

Wait until "Flight recorder" on the start page shows anchored checkpoints for both. Then play the attacker in a third terminal:

| Command | What to look at |
|---|---|
| `py -3 demo/attack.py` | The incident appears in the console by itself, with four sealed versions |
| `py -3 demo/kill_agent.py` | The attacker kills the agent of `srv01`. About 10 seconds later, the silence is on record |
| `py -3 demo/cleanup.py` | The attacker deletes log lines. Start the agent of `srv01` again: it says that the log was rewritten while it was away. In the incident, "See what changed" shows the lines |
| | In the incident, "Warn the others". The agent of `clinic01` gets the warning and blocks the address |
| `py -3 demo/attack.py --target clinic01` | The same attacker does not get in. The start page shows who blocked them |
| `py -3 demo/plant_false_warning.py` | Somebody writes a false warning into BCBCTI. It is refused, because nobody we know signed it |
| | Hand the incident over to Sentinel Forensics, switch "Acting as" to Sentinel, and accept. Download the evidence package and drop it on http://localhost:5174: **VERIFIED** |
| | As Lumen Clinic, "Copy without private data", and drop that copy on the verifier too. File the early warning under "Reports to the authorities" |
| `py -3 demo/insider_tamper.py` | An insider rewrites our database. "Check against the blockchain" turns red. Download the package again and verify it: **NOT VERIFIED** |
| `py -3 demo/reset.py` | Back to the start |

The 2-minute video follows [demo/RUNBOOK.md](demo/RUNBOOK.md).

Without clicking, the same story as a script that stops at the first thing that does not behave:

```
backend\.venv\Scripts\python backend/scripts/e2e.py
```

And the recorder, the warnings, the redacted copies and the reports:

```
backend\.venv\Scripts\python backend/scripts/e2e_features.py
```

On Linux it is `backend/.venv/bin/python`. To start the parts one by one, or without Docker, see their READMEs.

## Layout

| Folder | What it is |
|---|---|
| [`infra/`](infra/README.md) | Compellio Registry API, BCBCTI and local chain |
| [`backend/`](backend/README.md) | FastAPI and SQLite: incidents, recorder, threat exchange, redaction, reports |
| [`console/`](console/README.md) | React web app |
| [`agent/`](agent/README.md) | Python collector that seals logs on detection |
| [`verify/`](verify/README.md) | Independent verifier, a static page |
| [`demo/`](demo/README.md) | Demo server, attack scripts, runbook |
| [`docs/`](docs/CONTRACT.md) | The contract between the parts, and [how we use the Registry](docs/compellio-notes.md) |

## Limits

This is a prototype. The servers, the attack and the firewall of the demo are simulated. "Acting as" stands in for a login, and the backend holds the signing keys of all three organisations, which in real use each keep their own. The chain is a local one. [verify/README.md](verify/README.md) says what the verifier cannot know.
