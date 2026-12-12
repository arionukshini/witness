# backend

FastAPI and SQLite: incidents, evidence store, signing, Registry client, log recorder, threat exchange, redacted copies and incident reports.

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

The first start registers five TAR profiles and the three organisations, which takes about 35 seconds. Until then, write calls answer `503 registry_not_ready`.

## Scripts

Run them from the repository root with the Python in `backend/.venv`.

| Command | What it does |
|---|---|
| `backend/scripts/smoke.py` | Compares our checksums with the Registry's and the chain's |
| `backend/scripts/e2e.py` | Plays the whole demo story against the running backend, insider included |
| `backend/scripts/e2e_features.py` | The recorder, the threat exchange, redaction and reports, with a planted false warning and a killed agent. Also the best example code for all of it |
| `backend/scripts/pretend_server.py` | Sends checkpoints like a live server, can be silenced or tampered with by a key. For work on the console without the agent |
| `backend/scripts/reset_demo.py` | Removes all incidents, keeps keys and organisations. Works while the backend runs |
| `-m pytest backend -c backend/pytest.ini` | Unit and API tests. They need no Registry or chain |

## Files

| `app/` | |
|---|---|
| `main.py` | The REST API |
| `incidents.py` | Custody rules, evidence, packages |
| `recorder.py`, `checkpoints.py` | Checkpoints of every server, gaps, and the dead man's switch |
| `exchange.py`, `taxii.py`, `indicators.py` | Warnings through BCBCTI: find, sign, publish, check |
| `redaction.py`, `copies.py` | Line seals and redacted copies |
| `reports.py` | Deadlines, drafts and filed reports |
| `anchoring.py`, `books.py`, `registry.py`, `chain.py`, `compare.py` | From our database to the Registry and the chain, and back to check |
| `crypto.py`, `jcs.py`, `orgs.py`, `profiles.py` | Signatures, canonical JSON, organisations, TAR profiles |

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

For redaction: evidence that was sealed before this version has no line seal, so it answers `409 not_redactable`.

Error codes: `invalid_request`, `no_files`, `file_too_large`, `bad_agent_token`, `incident_not_found`, `evidence_not_found`, `package_not_found`, `no_drift`, `same_org`, `not_holder`, `not_recipient`, `handover_pending`, `no_pending_handover`, `incident_closed`, `not_anchored`, `package_altered`, `db_tampered`, `wrong_chain`, `registry_not_ready`, `registry_unreachable`, `chain_unreachable`, `host_not_found`, `unknown_indicator`, `already_shared`, `exchange_unreachable`, `threat_not_found`, `not_redactable`, `copy_altered`, `already_filed`, `report_not_found`.

## TAR profiles

In the Compellio model a record points to a profile TAR that says what its fields mean. `app/profiles.py` registers five, and every record names its own in `@context`:

```
root asset schema (from the DCAP.Web README)
├── WitnessCustodyRecord   <- every version of an incident
├── WitnessCheckpoint      <- every checkpoint of a server
├── WitnessLineSeal        <- the lines of the evidence, for redacted copies
└── WitnessOrganization    <- every organisation
```

A field added to a record must also be added to its profile. A test checks this.

## How anchoring works

1. The record is built, signed and saved in SQLite. From here on the evidence is sealed, even if the Registry is down.
2. One write at a time goes to the Registry, as the exact canonical bytes.
3. The version is read back from the Registry and its checksum compared.
4. The checksum is read from the chain. Only then is the version `anchored`.

A background loop repeats steps 2 to 4 every 5 seconds for anything left over. Before any new event, the latest record is compared with the chain. If it was edited, the backend refuses with `409 db_tampered`.
