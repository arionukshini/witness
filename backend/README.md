# backend

FastAPI and SQLite: incidents, evidence store, signing, Registry client.

Owner: Arion. Please ask before changing anything here. Shapes and ports are in [docs/CONTRACT.md](../docs/CONTRACT.md).

## Run it

Python 3.11 or newer. Start the Registry and the chain first, see [infra/README.md](../infra/README.md).

Windows, from the repository root:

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

- Keep `--host localhost`. Without it, Python clients on Windows wait about 2 seconds on every new connection, because they try IPv6 first.
- Use `http://localhost:8000` in clients, not `127.0.0.1`.
- On Windows use `py`, not the `python` that comes with MSYS2, which cannot install the packages.
- Settings come from `.env` in the repository root, see `.env.example`. Without one, the defaults work and the agent token is `change-me`.
- Interactive API docs: http://localhost:8000/docs

The first start registers three TAR profiles and the three organisations, which takes about 25 seconds. Until then, write calls answer `503 registry_not_ready`.

## Scripts

Run them from the repository root with the Python in `backend/.venv`.

| Command | What it does |
|---|---|
| `backend/scripts/smoke.py` | Compares our checksums with the Registry's and the chain's |
| `backend/scripts/e2e.py` | Plays the whole demo story against the running backend, insider included |
| `backend/scripts/reset_demo.py` | Removes all incidents, keeps keys and organisations. Works while the backend runs |
| `-m pytest backend -c backend/pytest.ini` | Unit and API tests. They need no Registry or chain |

## Details the contract leaves open

For the console:
- A new incident appears at once with `tarId: null` and `anchored: false`. The anchor follows about 4 seconds later, because that is how long the Registry takes to create a TAR. Later versions take well under a second.
- `versions` is a number in `IncidentSummary` and a list in `IncidentDetail`. In TypeScript: `interface IncidentDetail extends Omit<IncidentSummary, "versions">`.
- Only the holder can add evidence, offer a hand-off or close, and not while an offer is waiting. Any organisation can add a note.
- `GET /api/incidents/{id}/package?offeredSeq=N` returns the exact zip that was handed over with offer `N`, so its hash equals `packageSha256`. Without the parameter you get all versions.
- `/onchain` answers `409 not_anchored` while the incident has no TAR yet, and `503` if the chain or Registry is down.
- `/diff` answers `404 no_drift` until the agent has uploaded a changed copy.

For the agent:
- `POST /api/agent/seal` answers after anchoring, so in about 4 seconds, or up to about 35 if the chain is slow. Use a timeout of at least 60 seconds. If it returns `anchored: false`, the evidence is safe and the backend keeps trying. Do not send it again.
- Send `detectedAt` with milliseconds (`2026-12-13T09:14:05.250Z`), otherwise "sealed 1.8 s after detection" can be off by a second.
- `meta` for `/api/agent/drift` is `{ "hostname", "incidentId", "source" }`, with the same `source` text as in the seal.

For the insider script:
- Evidence ids restart at `EV-0001` in every incident, so always filter on `incident_id` too. The primary key is `(incident_id, evidence_id)`.
- `evidence.stored_path` is relative to `backend/data`.

Error codes: `invalid_request`, `no_files`, `file_too_large`, `bad_agent_token`, `incident_not_found`, `evidence_not_found`, `package_not_found`, `no_drift`, `same_org`, `not_holder`, `not_recipient`, `handover_pending`, `no_pending_handover`, `incident_closed`, `not_anchored`, `package_altered`, `db_tampered`, `wrong_chain`, `registry_not_ready`, `registry_unreachable`, `chain_unreachable`.

## TAR profiles

In the Compellio model a record points to a profile TAR that says what its fields mean. `app/profiles.py` registers three, and every record names its own in `@context`:

```
root asset schema (from the DCAP.Web README)
├── WitnessCustodyRecord   <- every version of an incident
└── WitnessOrganization    <- every organisation
```

A field added to a record must also be added to its profile. A test checks this.

## How anchoring works

1. The record is built, signed and saved in SQLite. From here on the evidence is sealed, even if the Registry is down.
2. One write at a time goes to the Registry, as the exact canonical bytes.
3. The version is read back from the Registry and its checksum compared.
4. The checksum is read from the chain. Only then is the version `anchored`.

A background loop repeats steps 2 to 4 every 5 seconds for anything left over. Before any new event, the latest record is compared with the chain. If it was edited, the backend refuses with `409 db_tampered`.
