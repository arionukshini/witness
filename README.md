# Witness

Witness seals security evidence the moment an incident is detected and records every hand-off of that evidence as a signed, blockchain-anchored version of one Compellio TAR, so anyone can check it without trusting our servers.

Team Mosaic, University of Prishtina. BlockJump Open Innovation Challenges 2026, Challenge 3: Cybersecurity.

## Layout

| Folder | What it is | Owner |
|---|---|---|
| `infra/` | Compellio Registry API and local chain | Arion |
| `backend/` | FastAPI and SQLite: incidents, evidence store, signing, Registry client | Arion |
| `console/` | React web app | Arjanita |
| `agent/` | Python collector that seals logs on detection | Florentina |
| `verify/` | Standalone zero-trust verifier (static page) | Florentina |
| `demo/` | Demo server folder, attack scripts, runbook | Florentina |
| `docs/` | [Shared contract](docs/CONTRACT.md) and Registry notes | all |

## How to run

1. Registry and chain: [infra/README.md](infra/README.md)
2. Backend: [backend/README.md](backend/README.md)
3. Console, agent and verifier: to be added

To check steps 1 and 2 together, run `backend/scripts/e2e.py` with the Python in `backend/.venv`. It plays the whole demo story and stops at the first thing that does not behave.
