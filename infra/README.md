# infra

Compellio Registry API, Compellio BCBCTI and a local Anvil chain, in Docker.

Owner: Arion. Please ask before changing anything here.

| Service | URL |
|---|---|
| Registry API | http://127.0.0.1:6060 |
| Swagger | http://127.0.0.1:6060/swagger |
| BCBCTI, the threat exchange (TAXII 2.1) | http://127.0.0.1:8080/api |
| Chain JSON-RPC | http://127.0.0.1:8545 (chain id 31337) |

Use `127.0.0.1`, not `localhost`. On Windows, `localhost` is tried over IPv6 first, which Docker does not serve here.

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

The Registry's files, BCBCTI's files and the chain state belong together. Always reset all of them, never just one, or the Registry will list TARs that the chain has never heard of. After a reset, run `backend/scripts/reset_demo.py` too. The backend registers its organisations again by itself.

## The write queue

The Registry signs every write with the same key and cannot handle two writes at the same moment. Our backend writes one at a time, but BCBCTI writes to the same Registry, and anybody can write to BCBCTI. So everything on port 6060 goes through a small HAProxy ([registry-queue.cfg](registry-queue.cfg)) that passes on one write at a time. Reading does not wait.

Measured on 13 December 2026, with somebody else writing to the Registry all the time:

| | Without the queue | With it |
|---|---|---|
| Six new TARs at the same moment | 3 created, 3 times `500` | 6 created |
| Six warnings sent to BCBCTI | 2 registered, 4 lost | 6 registered |

## If the chain does not start

If the computer goes down while Anvil saves its state, the file can be empty afterwards, and Anvil refuses to start. `start.py` says so. The only way out is the reset above. A public chain does not have this problem.

## How much the chain keeps

Anvil saves everything to one file every 5 seconds. It keeps only the last 64 block states (`--prune-history 64`), because Witness always reads the latest one, and the contracts hold the checksum of every version anyway. Measured on 13 December 2026:

| | Every block state kept | The last 64 |
|---|---|---|
| File | 464 MB after 1,200 versions | 13 MB after 2,600 |
| Memory | 3.1 GB | 140 MB |

With the first setting, two agents filled the disk of one of our computers in 40 minutes, and Docker stopped writing. If you started Witness before this change, pull, then run the reset above once. Docker Desktop on Windows does not give the space back by itself: with Docker stopped, its `docker_data.vhdx` has to be compacted, for example with `diskpart`. Ours went from 43 GB to 5 GB.

## Without Docker

Without Docker there is no BCBCTI, so sharing warnings does not work. Everything else does.

`run_local.py` starts the same Registry version, built from Compellio's source, and the same kind of chain on the same ports. It needs git, npm and the .NET SDK (8 or newer, with the ASP.NET Core 8 runtime). The first run takes a few minutes. Stop it with Ctrl+C.

Windows:

```
py infra/run_local.py
```

Linux:

```
python3 infra/run_local.py
```

Add `--reset` to start with an empty Registry and a new chain. Everything is kept in `infra/.local`, which git ignores. It does not share data with the Docker setup.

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
