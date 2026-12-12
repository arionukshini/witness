# infra

Compellio Registry API and a local Anvil chain, in Docker.

Owner: Arion. Please ask before changing anything here.

| Service | URL |
|---|---|
| Registry API | http://localhost:6060 |
| Swagger | http://localhost:6060/swagger |
| Chain JSON-RPC | http://localhost:8545 (chain id 31337) |

## Prerequisites

Docker with Compose v2: Docker Desktop on Windows, Docker Engine on Linux. Check with `docker compose version`.

## Commands

Run from the repository root. They are the same on Windows and Linux.

Start:

```
docker compose -f infra/docker-compose.yml up -d
```

Stop and keep all data:

```
docker compose -f infra/docker-compose.yml down
```

Reset, which deletes every TAR and the whole chain:

```
docker compose -f infra/docker-compose.yml down -v
```

Logs:

```
docker compose -f infra/docker-compose.yml logs -f registry-api
```

The Registry's files and the chain state belong together. Always reset both, never just one, or the Registry will list TARs that the chain has never heard of. After a reset, the backend's own data has to be wiped too.

## Check that it works

Needs Python 3.11 or newer. Create the backend environment once.

Windows:

```
py -3 -m venv backend/.venv
backend\.venv\Scripts\python -m pip install -r backend/requirements.txt
backend\.venv\Scripts\python backend/scripts/smoke.py
```

Linux:

```
python3 -m venv backend/.venv
backend/.venv/bin/python -m pip install -r backend/requirements.txt
backend/.venv/bin/python backend/scripts/smoke.py
```

It registers sample TARs, then compares our checksums with the Registry's and the chain's. Exit code 0 means they all match.

On Windows use the python.org build (`py`). The `python` that comes with MSYS2 cannot install the packages we need.
