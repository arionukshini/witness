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

## Run it

You need Docker with Compose v2 and Python 3.11 or newer. Run everything from the repository root.

1. Start the Compellio Registry and a local chain:

   ```
   docker compose -f infra/docker-compose.yml up -d
   ```

2. Start the backend and leave it running.

   Windows:

   ```
   py -3 -m venv backend/.venv
   backend\.venv\Scripts\python -m pip install -r backend/requirements.txt
   cd backend
   .venv\Scripts\python -m uvicorn app.main:app --host localhost --port 8000
   ```

   Linux:

   ```
   python3 -m venv backend/.venv
   backend/.venv/bin/python -m pip install -r backend/requirements.txt
   cd backend
   .venv/bin/python -m uvicorn app.main:app --host localhost --port 8000
   ```

   The first start registers our TAR profiles and organisations. This takes about 30 seconds.

3. In a second terminal, play the whole story against it: seal, attacker clean-up, hand-off, and an insider who edits the database.

   ```
   backend\.venv\Scripts\python backend/scripts/e2e.py
   ```

   On Linux use `backend/.venv/bin/python`. The script stops at the first thing that does not behave.

4. Console, agent and verifier: to be added.

More detail, and a way to run without Docker: [infra/README.md](infra/README.md) and [backend/README.md](backend/README.md). How we use the Registry: [docs/compellio-notes.md](docs/compellio-notes.md).
