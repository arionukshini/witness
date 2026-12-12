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

To be completed. The Registry and the chain come first: see [infra/README.md](infra/README.md).
