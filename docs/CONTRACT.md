# Shared contract (docs/CONTRACT.md)


This file is the single source of truth for the three parts of Witness. If your code and this file disagree, this file wins. If this file is wrong or missing something, tell your teammate; don't silently invent a different shape. The Registry facts were checked against our own running Registry and the official Getting Started guide on 12 December 2026.

## 1. What Witness is (one paragraph)

Witness seals security evidence the moment an incident is detected and records every hand-off of that evidence between organisations as a signed version of one Compellio TAR. An investigator, insurer, auditor or client can then check, in a browser and directly against the blockchain without trusting anyone's server (including ours), that the evidence they hold is exactly what was collected, who held it, and when.

Around that core, Witness covers an attack from before it is noticed until it is reported: it records the logs continuously (section 12), warns other organisations (13), shares evidence without private data (14) and proves what was reported to the authorities, and when (15).

Six differentiators (the whole team should be able to say these from memory):
1. **Seal on detection.** The agent seals the logs seconds after a detection rule fires, before an attacker can clean them up.
2. **Multi-party chain of custody.** One TAR per incident; each TAR version is one custody event; a hand-off is only complete when the receiving organisation countersigns it with its own key.
3. **Zero-trust verification.** A static verifier page that takes an evidence package, hashes everything locally, and reads checksums straight from the chain over JSON-RPC. It never calls the Witness backend.
4. **Flight recorder.** Signed checkpoints of every log, every few seconds. Deleting a line *before* a rule fires is provable too, and an agent that is killed leaves a hole that nobody can close.
5. **Warnings that can be trusted.** One attacked organisation warns the others through Compellio's BCBCTI (STIX/TAXII 2.1). Every warning is a TAR, and is signed, so a planted false warning is refused.
6. **Evidence without private data.** A clinic can hide patient names line by line, and the receiver can still prove that every visible line is original.

## 2. Repository layout

```
witness/
├── infra/                    Compellio Registry API, BCBCTI + local chain (docker compose) [Arion]
├── backend/                  FastAPI + SQLite: incidents, evidence store, signing, Registry client  [Arion]
├── console/                  React + Vite + TypeScript + Tailwind web app                 [Arjanita]
├── agent/                    Python collector: watches logs, seals on detection           [Florentina]
├── verify/                   Standalone zero-trust verifier (static HTML + JS)            [Florentina]
├── demo/                     Fake company server folder, attack/cleanup/insider scripts, demo runbook  [Florentina]
├── docs/CONTRACT.md          This file
├── docs/redaction-test-vector.json   Shared test vector for section 14
├── docs/compellio-notes.md   What we verified about the Registry and TAR contract        [Arion]
└── README.md                 How to run everything                                         [all]
```

Each person works only inside their own folders. Touching another person's folder = ask them first.

## 3. Ports and environment

| Service | Default | Env var |
|---|---|---|
| Compellio Registry API | `http://127.0.0.1:6060`, Swagger at `/swagger` (use `127.0.0.1`: `localhost` can hang with Docker on Windows) | `REGISTRY_URL` |
| Compellio BCBCTI, the threat exchange (TAXII 2.1) | `http://127.0.0.1:8080` (the API is under `/api`) | `EXCHANGE_URL` (backend) |
| Local chain RPC (Anvil) | `http://127.0.0.1:8545` | `CHAIN_RPC` |
| Witness backend | `http://localhost:8000` | `VITE_API_URL` (console), `WITNESS_API` (agent) |
| Console | `http://localhost:5173` | |
| Verifier (static) | `http://localhost:5174` (any static server) | |
| Agent auth token | shared secret, header `X-Witness-Agent-Token` | `WITNESS_AGENT_TOKEN` |

All times are UTC ISO-8601 with `Z` (e.g. `2026-12-13T09:14:07Z`). All hashes are lowercase hex SHA-256 **without** `0x`, except Registry/chain checksums which are `0x`-prefixed (compare checksums case-insensitively).

## 4. Demo organisations (fictional)

| orgId | Name | Role |
|---|---|---|
| `northpeak` | NorthPeak IT | `msp`: managed IT provider that runs the client's server |
| `lumen` | Lumen Clinic | `client`: owns the server and the data |
| `sentinel` | Sentinel Forensics | `investigator`: external incident investigator |

Each organisation has an Ed25519 key pair. In the PoC the backend holds all three private keys (`backend/keys/`, gitignored) and signs on behalf of whichever org the console is "acting as". This is a stated PoC simplification: in production each party signs on its own device.

Each organisation's public identity is registered once as its **own TAR**:

```json
{
  "@context": "urn:tar:eip155.31337:0x… (the WitnessOrganization profile TAR)",
  "type": "WitnessOrganization",
  "schema": 1,
  "orgId": "sentinel",
  "name": "Sentinel Forensics",
  "role": "investigator",
  "alg": "Ed25519",
  "publicKey": "<base64 of the raw 32-byte public key>",
  "createdAt": "2026-12-12T18:00:00Z"
}
```

## 5. The incident TAR: one TAR per incident, one version per custody event

Every version's `data` is a complete, self-contained **custody record**. The `evidence` list is cumulative (all evidence registered so far), so the latest version alone says what the full evidence set should be.

```json
{
  "@context": "urn:tar:eip155.31337:0x… (the WitnessCustodyRecord profile TAR)",
  "type": "WitnessCustodyRecord",
  "schema": 1,
  "incidentId": "INC-2026-0042",
  "title": "Unauthorized root login on srv01",
  "seq": 2,
  "event": "SEALED",
  "at": "2026-12-13T09:14:07Z",
  "actor": { "orgId": "northpeak", "orgTar": "urn:tar:eip155.31337:0x…", "by": "agent@srv01" },
  "summary": "Auto-sealed 1.8 s after detection: root login from 185.220.101.7",
  "trigger": { "rule": "root-login", "line": "Dec 13 09:14:05 srv01 sshd[812]: Accepted password for root from 185.220.101.7 port 51122 ssh2" },
  "evidence": [
    {
      "evidenceId": "EV-0001",
      "name": "auth.log",
      "source": "srv01:/var/log/auth.log",
      "sha256": "9f2c…",
      "size": 4096,
      "collectedAt": "2026-12-13T09:14:06Z",
      "collectedBy": "northpeak"
    }
  ],
  "evidenceSetSha256": "<sha256 hex of JCS(evidence array)>",
  "prevChecksum": "0xABC… (checksum of the previous version, or null for version 1)",
  "handover": null,
  "signature": { "alg": "Ed25519", "orgId": "northpeak", "value": "<base64>" }
}
```

Rules:
- `event` ∈ `OPENED`, `SEALED`, `NOTE`, `HANDOVER_OFFERED`, `HANDOVER_ACCEPTED`, `CLOSED`, and since part two `SILENCE` (section 12), `SHARED` (13), `REDACTED` (14), `REPORTED` (15).
- Some events have one extra field that no other event has: `recorder` (on some `SEALED`), `silence`, `share`, `redaction`, `report`. The field is absent on all other events, not `null`. Readers must not fail on an event or field they do not know.
- `seq` = TAR version number (version 1 = `seq: 1`).
- `trigger` only on agent seals, otherwise `null`.
- `handover` for `HANDOVER_OFFERED`: `{ "from": "northpeak", "to": "sentinel", "packageSha256": "<sha256 of the evidence package zip>" }`. For `HANDOVER_ACCEPTED`: `{ "from": "northpeak", "to": "sentinel", "offeredSeq": 4, "packageSha256": "<same hash, as received>" }`, and it is signed by the **receiver** (`signature.orgId = "sentinel"`).
- `@context` is part of the data: it is hashed and signed like every other field. Hash the record as you received it, never rebuild it from known fields.
- **No floating-point numbers anywhere in TAR data** (integers and strings only). This keeps JCS trivial and identical in Python and JavaScript.
- **Signature:** Ed25519 over the UTF-8 bytes of `JCS(record without the "signature" key)`.
- **Checksum (what the Registry and the chain store):** `"0x" + SHA-256(JCS(data))`. Verified on 12 December: our local value equals the Registry's `checksum` and the on-chain value. The Registry hashes the exact bytes it receives, so always send it the JCS bytes.

JCS = JSON Canonicalization Scheme, RFC 8785. With no floats, it amounts to: keys sorted by UTF-16 code units, no whitespace, standard JSON string escaping, UTF-8 output. Python: `json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)` matches for our data. JavaScript: write a ~30-line recursive canonicaliser (sort keys, `JSON.stringify` primitives). Both sides must pass the shared test vector in `docs/jcs-test-vector.json` (Arion creates it from the first real record).

## 6. Compellio Registry API (verified on v0.0.9, details in `compellio-notes.md`)

| Action | Call |
|---|---|
| Create TAR (version 1, deploys a contract) | `POST /api/v1/TAR` with the TAR body |
| Add a version | `PUT /api/v1/TAR/{tarId}` |
| Read latest | `GET /api/v1/TAR/{tarId}` |
| Read a version | `GET /api/v1/TAR/version/{tarId}:{n}` |
| Search | `POST /api/v1/TAR/find` with e.g. `{"data.incidentId": "INC-2026-0042"}` |

- TAR id format: `urn:tar:eip155.<chainId>:<contractAddress>`.
- Responses include `id`, `version`, `checksum`, `data`.
- The Registry accepts data without an `@context`, but the Getting Started guide says a record should point to a profile TAR. Ours do: the backend registers a root schema and two profiles on its first start.
- `find` ignores the field name and matches the value anywhere in the stored text.
- A `201` from `PUT` does not prove anchoring. Only a read from the chain does.
- The Registry does **not** handle parallel writes. The backend serialises every write through one lock/queue.
- On public testnets it can return HTTP 500 while still succeeding (it reads the receipt too early). After a 500, read back before retrying.

On-chain, per TAR contract (read-only `eth_call`, no wallet needed):
- `totalVersions()`: number of versions. Selector `0x0644f83a`.
- `getChecksum(uint256 index)`: **0-based**, so version `n` is index `n-1`. Selector `0x4c9c2757`, returns `bytes32`.
- `eth_chainId` must equal the chain id inside the TAR id.

## 7. Backend REST API (`http://localhost:8000`)

All JSON. Errors: `{ "error": "<code>", "detail": "<human text>" }` with a 4xx/5xx status. The console polls (every 2 s on the incident page), so no websockets.

Acting org: write endpoints take `"actingOrg": "northpeak" | "lumen" | "sentinel"`.

| Method & path | Purpose | Body / result |
|---|---|---|
| `GET /api/health` | Status bar | `{ "registry": "ok"|"down", "chain": "ok"|"down", "exchange": "ok"|"down", "chainId": 31337, "network": "local"|"shadownet" }` |
| `GET /api/orgs` | Org list for "acting as" | `[{ orgId, name, role, tarId, publicKey }]` |
| `GET /api/incidents` | Dashboard | `[IncidentSummary]` |
| `POST /api/incidents` | Open incident manually | `{ title, description, actingOrg }` → `IncidentDetail` |
| `GET /api/incidents/{id}` | Incident page | `IncidentDetail` |
| `POST /api/incidents/{id}/evidence` | Manual upload (multipart: `files[]`, `actingOrg`, `summary`) | → `IncidentDetail` |
| `POST /api/incidents/{id}/notes` | Add note | `{ actingOrg, text }` → `IncidentDetail` |
| `POST /api/incidents/{id}/handover` | Offer hand-off | `{ actingOrg, to }` → `IncidentDetail` |
| `POST /api/incidents/{id}/handover/accept` | Receiver countersigns | `{ actingOrg }` → `IncidentDetail` |
| `POST /api/incidents/{id}/close` | Close | `{ actingOrg }` → `IncidentDetail` |
| `GET /api/incidents/{id}/onchain` | Compare DB vs Registry vs chain, read live | `OnchainReport` |
| `GET /api/incidents/{id}/package` | Download evidence package zip. `?offeredSeq=N` gives the exact zip handed over with offer `N` | `application/zip` |
| `GET /api/incidents/{id}/evidence/{evidenceId}/diff` | Sealed copy vs latest drift report | `{ evidenceId, name, removed: [lines], added: [lines], unifiedDiff: "..." }` |
| `POST /api/agent/seal` | Agent seal (multipart: `files[]`, `meta` JSON string) | → `{ incidentId, tarId, version, checksum, anchored, msFromDetection }` |
| `POST /api/agent/heartbeat` | Agent reports current state of watched files | `{ hostname, incidentId, files: [{ source, sha256, size, appendOnly }] }` → `{ ok: true }` |
| `POST /api/agent/drift` | Agent uploads current content of a file that changed after sealing (multipart: `file`, `meta`) | → `{ ok: true }` |

| | **More in sections 12 to 15:** servers, warnings, redacted copies, reports | |

`/api/agent/*` require the `X-Witness-Agent-Token` header.

`meta` for `/api/agent/seal`:
```json
{ "incidentId": null, "title": "Unauthorized root login on srv01", "hostname": "srv01",
  "rule": "root-login", "line": "<matched log line>", "detectedAt": "2026-12-13T09:14:05Z",
  "sources": { "auth.log": "srv01:/var/log/auth.log" } }
```
`meta` for `/api/agent/drift`: `{ "hostname": "srv01", "incidentId": "INC-2026-0042", "source": "srv01:/var/log/auth.log" }`.

Two more keys are optional. `orgId`: the organisation the agent works for, `"northpeak"` if left out. `checkpointSeq`: see section 12.

If `incidentId` is null, the backend creates a new incident whose version 1 is `SEALED` (not `OPENED`).

`appendOnly` in the heartbeat is `true` when the file's current bytes still start with exactly the bytes that were sealed (normal log growth). It is `false` when anything sealed was removed or changed. Only `appendOnly: false` makes an item `source_modified`, and then the agent also uploads the current content to `/api/agent/drift` so the console can show the removed lines.

### Shapes

```ts
type OrgId = "northpeak" | "lumen" | "sentinel";
type EvidenceStatus =
  | "verified"          // stored copy hash == registered hash, source unchanged
  | "source_modified"   // the file on the server was edited/truncated after sealing (not just appended to)
  | "copy_altered"      // our own stored copy no longer matches the registered hash
  | "missing";          // registered but stored copy is gone

interface IncidentSummary {
  incidentId: string; title: string;
  status: "open" | "handed_over" | "closed";
  tarId: string | null; versions: number;
  lastEvent: { event: string; at: string; orgId: OrgId };
  counts: { evidence: number; verified: number; compromised: number };
  holder: OrgId;               // who currently holds custody
  pendingHandover: { from: OrgId; to: OrgId; offeredSeq: number } | null;
}

interface CustodyVersion {
  version: number; checksum: string;       // 0x…
  anchored: boolean;                        // confirmed on-chain
  record: object;                           // the full custody record (section 5)
}

interface EvidenceItem {
  evidenceId: string; name: string; source: string;
  sha256: string; size: number; collectedAt: string; collectedBy: OrgId;
  status: EvidenceStatus;
  currentSha256: string | null;             // latest hash seen at source (from heartbeat)
}

interface IncidentDetail extends Omit<IncidentSummary, "versions"> {
  description: string;
  versions: CustodyVersion[];               // oldest first
  evidence: EvidenceItem[];
  explorerUrl: string | null;               // block explorer link for the TAR contract, if any
}

interface OnchainReport {
  tarId: string; chainId: number; rpc: string; checkedAt: string;
  chainTotalVersions: number; dbVersions: number;
  rows: Array<{
    version: number;
    dbChecksum: string;          // recomputed now from what our DB says the record is
    registryChecksum: string | null;
    chainChecksum: string | null;
    match: boolean;              // all three equal
  }>;
  verdict: "consistent" | "db_tampered" | "registry_mismatch" | "chain_has_newer_versions";
}
```

## 8. Evidence package (`WITNESS-<incidentId>-v<n>.zip`)

```
WITNESS-INC-2026-0042-v4.zip
├── witness-package.json
├── evidence/EV-0001__auth.log
├── evidence/EV-0002__syslog
└── HOW-TO-VERIFY.txt
```

`witness-package.json`:
```json
{
  "format": "witness-package/1",
  "createdAt": "2026-12-13T09:21:00Z",
  "createdBy": "northpeak",
  "incident": {
    "incidentId": "INC-2026-0042",
    "tarId": "urn:tar:eip155.31337:0x…",
    "versions": [ { "version": 1, "checksum": "0x…", "data": { /* custody record */ } } ]
  },
  "organizations": [
    { "orgId": "northpeak", "tarId": "urn:tar:…", "version": 1, "checksum": "0x…", "data": { /* WitnessOrganization */ } }
  ],
  "chain": { "chainId": 31337, "rpcHint": "http://127.0.0.1:8545", "explorer": null },
  "files": [ { "evidenceId": "EV-0001", "path": "evidence/EV-0001__auth.log" } ],
  "recorder": [ { "hostId": "northpeak.srv01", "tarId": "urn:tar:…", "version": 12, "checksum": "0x…", "data": { /* checkpoint, section 12 */ } } ],
  "reports": [ { "stage": "early_warning", "seq": 4, "path": "reports/early_warning.json" } ]
}
```

`recorder` holds the checkpoints that the custody records name in their `recorder` field. `reports` lists the filed reports (section 15), which are in the zip under `reports/`. Both can be empty, and older packages do not have them.

The package's own hash (`packageSha256` in hand-off records) is SHA-256 of the zip bytes. The hand-off offer is created first, so the zip handed over for that offer contains versions up to the one *before* the offer. Keep that rule: **a package for hand-off contains every version up to and including `offeredSeq - 1`.** A package downloaded at any other time contains all versions.

## 9. What the verifier checks (the same list appears in the report)

For a dropped package, with an RPC URL (default `chain.rpcHint`, editable):
1. **Network:** `eth_chainId` equals the chain id in every TAR id.
2. **Each custody version is anchored:** `"0x"+SHA-256(JCS(data))` equals `getChecksum(version-1)` on the incident TAR contract.
3. **Nothing was hidden:** on-chain `totalVersions()` vs versions in the package. If the chain has more, show "the chain holds N newer custody events you were not given" (warning, not failure).
4. **Unbroken chain of custody:** each version's `prevChecksum` equals the previous version's checksum; `seq` runs 1..n with no gaps.
5. **Signatures:** each version's Ed25519 signature is valid under the public key of `signature.orgId`.
6. **Keys are genuine:** each organisation record's checksum equals the on-chain checksum of that organisation's TAR (latest version).
7. **Hand-offs are countersigned:** every `HANDOVER_OFFERED` has a matching `HANDOVER_ACCEPTED` signed by the receiving org (or is shown as "pending").
8. **Files match:** each file's SHA-256 equals the hash registered in the latest version. Registered but missing from the package means **missing**. In the package but not registered means **unregistered**.

Part two adds:

9. **The recorder agrees:** for each entry in `recorder`, the checkpoint is anchored and signed, and the first `size` bytes of the sealed log with the same `source` have the checkpoint's `sha256`. So nobody changed the log between that checkpoint and the seal.
10. **Reports are the ones on record:** each file in `reports/` has the `documentSha256` of the custody record with that `seq`.
11. **Redacted copies** (a different zip, section 14): the line seal is anchored and signed, the root computed from all lines is the sealed one, and the number of lines is right.

Every result is a plain-language line with a green/amber/red state, e.g. "auth.log does not match what NorthPeak IT sealed at 09:14:07 UTC (version 2, anchored on chain 31337)."

## 10. Demo story (what everything must make possible)

1. The agent watches `demo/server/var/log/` (a folder that stands in for srv01).
2. `demo/attack.py` writes a brute force, then a root login from 185.220.101.7, then `sudo useradd backdoor`.
3. The agent detects it and seals within ~2 s. The console shows the new incident: "Sealed 1.8 s after detection · v1", and "anchored" about 4 s later (creating a TAR takes the Registry that long).
4. `demo/cleanup.py` (the attacker) deletes their lines from `auth.log`. The heartbeat flags `source_modified`, and the console shows the removed lines in red.
5. Acting as NorthPeak, hand over to Sentinel Forensics. Acting as Sentinel, accept (countersigned).
6. `demo/insider_tamper.py` (a NorthPeak insider) edits the stored evidence copy and also rewrites its hash in the database, so our own database looks consistent. The console's "Check against blockchain" shows `db_tampered`.
7. Sentinel opens the verifier in another browser, drops the package it received: green. Drops a package exported after the insider tampering: red, with the exact file and version.

Part two extends the story (the order for the video is in `demo/RUNBOOK.md`):

8. The recorder was running before the attack: `srv01` has a row of anchored checkpoints.
9. The attacker kills the agent to work unseen. Seconds later the silence is on record in the same incident, and when the agent is back, the next checkpoint says what was changed in the dark.
10. NorthPeak shares the attacker's address. `clinic01`, a server that Lumen Clinic runs itself, gets the warning, checks it, and blocks the address before the attacker arrives. The sighting goes back to everybody.
11. Somebody plants a false warning in BCBCTI. Its TAR is genuine, but nobody we know signed it, so no agent follows it.
12. Lumen Clinic gives the insurer a copy of the log without patient names. The verifier proves all visible lines.
13. Lumen Clinic files the early warning within 24 hours, and can prove it.

## 11. Backend storage (so the demo scripts can attack it)

- SQLite file: `backend/data/witness.db`. Stored evidence copies: `backend/data/evidence/<incidentId>/<evidenceId>__<name>`. Both gitignored.
- Tables (Arion may add columns, but must not rename these):
  - `orgs(org_id PK, name, role, public_key, tar_id, tar_checksum)`
  - `incidents(incident_id PK, title, description, status, tar_id, holder, created_at)`
  - `versions(incident_id, version, record_json, checksum, anchored INTEGER, created_at, PK(incident_id, version))`
  - `evidence(evidence_id, incident_id, name, source, sha256, size, stored_path, collected_at, collected_by, PK(incident_id, evidence_id))`: ids restart at `EV-0001` in every incident
  - `source_state(incident_id, source, current_sha256, current_size, reported_at, drift_path, PK(incident_id, source))`
- `insider_tamper.py` simulates a NorthPeak insider with full database rights. It changes the stored copy, then rewrites `evidence.sha256`/`size` **and** the matching entry inside the latest `versions.record_json`, so the database is internally consistent. Only the chain can tell.

---

# Part two

Everything below is built and tested in `infra/` and `backend/`. `backend/scripts/e2e_features.py` walks through all of it against the real services, so it doubles as example code.

## 12. The recorder: checkpoints of every log

**Why.** A seal proves what a log said from the detection on. An attacker who deletes lines before a rule fires, or who kills the agent first, was outside of that. Checkpoints close this gap.

**How.** Every server has its own TAR. Every few seconds the agent sends size and SHA-256 of each watched file, and the backend signs that as the next version of the server's TAR. A log may only grow. So for any two checkpoints, the first `size` bytes of the later log must still have the earlier `sha256`.

```json
{
  "@context": "urn:tar:… (the WitnessCheckpoint profile TAR)",
  "type": "WitnessCheckpoint", "schema": 1,
  "hostId": "northpeak.srv01", "hostname": "srv01",
  "seq": 12, "event": "CHECKPOINT", "at": "2026-12-13T09:13:55Z",
  "actor": { "orgId": "northpeak", "orgTar": "urn:tar:…", "by": "agent@srv01" },
  "intervalSeconds": 5,
  "files": [
    { "source": "srv01:/var/log/auth.log", "kind": "log", "size": 21480, "sha256": "…", "intact": true },
    { "source": "srv01:/usr/sbin/sshd", "kind": "file", "size": 1024, "sha256": "…", "intact": true }
  ],
  "prevChecksum": "0x…", "signature": { "alg": "Ed25519", "orgId": "northpeak", "value": "…" }
}
```

- `event`: `STARTED` (first one, or the first after a stop or a reported silence), `CHECKPOINT`, `STOPPED` (announced stop). The backend sets it.
- `kind`: `log` may only grow. `file` must not change at all (programs, configuration).
- `intact` is what the agent found when it compared with the checkpoint before: for `log`, the first bytes are unchanged. For `file`, the hash is the same. `true` if there was no checkpoint before.

**Dead man's switch.** If 3 checkpoints in a row are missing (but at least 10 seconds), the backend records it: event `SILENCE` in the incident the agent was sealing into, or in a new incident "srv01 stopped recording". The record has `"silence": { "hostId", "tarId", "lastSeq", "lastAt" }`. When checkpoints arrive again, a `NOTE` in the same incident says how long it was away and what changed. An agent that stops on purpose sends `stopping: true` and causes none of this.

| Method & path | Purpose | Body / result |
|---|---|---|
| `POST /api/agent/checkpoint` | Agent: next checkpoint. Answers at once, anchoring happens in the background | `{ orgId?, hostname, intervalSeconds, files: [{ source, kind, size, sha256, intact }], incidentId: string\|null, stopping?: boolean }` → `{ hostId, seq, at, tarId }` |
| `GET /api/agent/checkpoint?orgId=&hostname=` | Agent after a restart: what did the last one say? | `{ seq: number\|null, at, files }` |
| `GET /api/hosts` | All servers | `[HostSummary]` |
| `GET /api/hosts/{hostId}` | One server with its last 240 checkpoints | `HostDetail` |
| `GET /api/hosts/{hostId}/onchain` | Compare those checkpoints with Registry and chain | `OnchainReport`, like incidents |

`incidentId` in the checkpoint is the incident the agent is sealing into right now, or `null`.

```ts
interface RecordedFile { source: string; kind: "log" | "file"; size: number; sha256: string; intact: boolean }

interface HostSummary {
  hostId: string; hostname: string; orgId: OrgId; tarId: string | null;
  state: "recording" | "silent" | "stopped";
  intervalSeconds: number; checkpointCount: number; anchoredCount: number;
  firstAt: string; lastAt: string; secondsSinceLast: number;
  files: RecordedFile[];                     // of the newest checkpoint
  gaps: { fromSeq: number; toSeq: number; from: string; to: string; seconds: number; changed: string[] }[];
  changes: { seq: number; at: string; source: string; kind: "log" | "file" }[];
  incidentId: string | null;                 // where the silence was reported, or what it is sealing into
}

interface HostDetail extends HostSummary {
  checkpoints: { version: number; checksum: string; anchored: boolean; record: Checkpoint }[];  // oldest first
}
```

**The link to a seal.** If the agent sends `checkpointSeq` in the `meta` of a seal, the custody record gets `"recorder": { "hostId", "tarId", "seq", "checksum" }`, and the package contains that checkpoint. Rule for the agent: name the last checkpoint that was **acknowledged before** it read the files for the seal. Then the sealed log always starts with what the checkpoint recorded, unless somebody rewrote it.

## 13. The threat exchange: BCBCTI

**Why.** The address that attacks NorthPeak today attacks the next clinic tonight. Warnings help only if they are fast, and only if nobody can plant a false one.

**How.** A person picks what to share from the sealed evidence. The backend writes a STIX 2.1 indicator, signs it, and sends it to Compellio's BCBCTI over TAXII 2.1. BCBCTI registers a TAR with the hash of the object, never the object itself. The backend reads the collection every 3 seconds and checks each object:

1. `content`: the object has the hash that its TAR names.
2. `chain`: the TAR's exact bytes have the checksum on the blockchain.
3. `signature`: an organisation we know signed the object. BCBCTI has no login, so without this anybody who can reach it could write warnings.

Only warnings that pass all three are `trusted`, and only those are given to agents.

Our fields in the STIX object: `x_witness_incident_tar`, `x_witness_org_tar`, `x_witness_signature` (`{ alg, orgId, value }`, Ed25519 over JCS of the object without this field).

| Method & path | Purpose | Body / result |
|---|---|---|
| `GET /api/incidents/{id}/indicators` | What could be shared, found in the sealed evidence | `[IndicatorCandidate]` |
| `POST /api/incidents/{id}/share` | Warn the others. **Takes about 5 s per indicator**, because each one becomes a TAR | `{ actingOrg, indicators: [{ kind, value }], note? }` → `IncidentDetail` |
| `GET /api/threats` | Everything in the exchange, also what is not trusted. Newest first | `[Threat]` |
| `POST /api/threats/{stixId}/check` | Repeat the three checks now | → `Threat` |
| `GET /api/agent/threats?orgId=lumen` | Agent: trusted warnings from the *other* organisations | `[{ stixId, kind, value, name, sharedBy, sharedAt, tarId }]` |
| `POST /api/agent/sighting` | Agent: I met this attacker too. Signed and published through BCBCTI. Once per server and warning, repeats are ignored | `{ orgId, hostname, stixId, line, action: "seen"\|"blocked", seenAt }` → `{ stixId, new }` |

```ts
type IndicatorKind = "ip" | "user" | "url";

interface IndicatorCandidate {
  kind: IndicatorKind; value: string; pattern: string;   // the STIX pattern it will get
  suggested: boolean;                                     // clearly part of the attack
  lines: number; example: string; evidence: string[];     // how often, one log line, evidence ids
  shared: { kind: IndicatorKind; value: string; stixId: string; sha256: string; tarId: string; version: number } | null;
}

interface Threat {
  stixId: string; name: string; description: string;
  kind: IndicatorKind | null; value: string | null; pattern: string;
  sharedBy: OrgId | null;                  // who signed it, null if nobody we know
  sharedAt: string; tarId: string; version: number;
  incidentId: string | null;               // if it came from one of our incidents
  checks: { content: boolean; chain: boolean; signature: boolean };
  trusted: boolean; problem: string | null;  // a sentence for people
  rejectedVersions: number;                // false newer versions that somebody tried to put in its place
  sightings: { orgId: OrgId; hostname: string; at: string; action: "seen" | "blocked"; line: string; tarId: string | null }[];
  stix: object;                            // the whole STIX object
}
```

Custody event `SHARED`: `"share": { "via": "BCBCTI", "indicators": [{ kind, value, stixId, sha256, tarId, version }] }`.

Errors: `unknown_indicator` (400, not in the evidence), `already_shared` (409), `exchange_unreachable` (503, nothing was recorded), `threat_not_found` (404).

## 14. Redacted copies

**Why.** Lumen Clinic must give its insurer the log, but the log holds patient names. If it simply deletes them, the hash no longer fits and the copy proves nothing.

**How.** When a text file is sealed, the backend also seals every line, in a second TAR of the incident:

```
salt = 16 secret bytes, different for every line
leaf = SHA-256(salt + line)                 line = the UTF-8 bytes between two line feeds
root = SHA-256(all leaves as raw bytes, in order)
```

A copy shows `salt` and `text` of a visible line, but only the `leaf` of a hidden one. The receiver computes the root again and compares it with the blockchain. The test vector is `docs/redaction-test-vector.json`.

A verifier must refuse a line that does not have exactly one of the two forms, with exact lengths: `salt` (32 hex digits) and `text`, or `leaf` (64 hex digits). Otherwise a forger has two ways in. With `leaf` next to `text`, the genuine leaf would cover up a changed text. With a longer `salt`, the start of a line could be moved into the salt and would vanish without a trace.

The copy must not contain the hash of the whole file, so it contains no custody records. With that hash and all other lines, somebody could try names until one fits.

```json
{
  "format": "witness-redacted/1",
  "createdAt": "…", "createdBy": "lumen",
  "incidentId": "INC-2026-0001", "recipient": "Insurer", "reason": "Patient data",
  "seal": {
    "tarId": "urn:tar:…", "version": 1, "checksum": "0x…",
    "data": {
      "@context": "urn:tar:…", "type": "WitnessLineSeal", "schema": 1,
      "incidentId": "INC-2026-0001", "seq": 1, "at": "…",
      "actor": { "orgId": "northpeak", "orgTar": "urn:tar:…", "by": "witness-backend" },
      "files": [ { "evidenceId": "EV-0001", "name": "auth.log", "source": "srv01:/var/log/auth.log", "lines": 320, "root": "…" } ],
      "prevChecksum": null, "signature": { "alg": "Ed25519", "orgId": "northpeak", "value": "…" }
    }
  },
  "organizations": [ /* as in section 8 */ ],
  "chain": { "chainId": 31337, "rpcHint": "http://127.0.0.1:8545", "explorer": null },
  "files": [
    { "evidenceId": "EV-0001", "path": "evidence/EV-0001__auth.log", "hidden": 1,
      "lines": [ { "salt": "32 hex digits", "text": "Dec 13 …" }, { "leaf": "64 hex digits" } ] }
  ]
}
```

The zip is called `WITNESS-<incidentId>-redacted-v<n>.zip` and holds `witness-redacted.json`, the same lines as readable text under `evidence/`, and `HOW-TO-VERIFY.txt`. `seal.data.files` can list more files than the copy contains. A file that ends with a line feed has an empty last line. It counts.

| Method & path | Purpose | Body / result |
|---|---|---|
| `GET /api/incidents/{id}/evidence/{evidenceId}/lines` | Lines with suggestions | `{ evidenceId, name, source, lines: [{ n, text, personal: string\|null }] }`. `n` starts at 1, `personal` says what it looks like, e.g. "patient data" |
| `POST /api/incidents/{id}/redacted` | Make a copy | `{ actingOrg, recipient, reason, files: { "EV-0001": [3, 4] } }` (lines to hide, an empty list shows all) → `IncidentDetail` |
| `GET /api/incidents/{id}/redacted/{version}` | Download the copy made in that `REDACTED` event | `application/zip` |

Custody event `REDACTED`: `"redaction": { "recipient", "reason", "files": [{ evidenceId, lines, hidden }], "packageSha256" }`.

Errors: `not_redactable` (409, not a text file, or evidence from before part two), `copy_altered` (409, our stored copy was changed), `not_anchored` (409, the line seal needs up to 10 s after a new seal).

## 15. Reports to the authorities

**Why.** The NIS2 directive gives companies 24 hours, 72 hours and one month. Later everybody argues about who knew what, and when. Witness records the exact report as a signed, anchored event. It does **not** send anything to anybody.

| `stage` | Due | Basis |
|---|---|---|
| `early_warning` | 24 hours after becoming aware | NIS2 Article 23(4)(a) |
| `notification` | 72 hours after becoming aware | NIS2 Article 23(4)(b) |
| `final_report` | One month after the notification | NIS2 Article 23(4)(d) |

"Aware" is the first event of the incident. For Kosovo: Law 08/L-173 on cyber security was published on 27 February 2023. The government's *draft* of it also says 24 hours for operators of essential services (Article 6) and fines of 15,000 to 30,000 euros (Article 24). **We have not seen the final text, so check it before quoting it as law.**

| Method & path | Purpose | Body / result |
|---|---|---|
| `GET /api/incidents/{id}/reports` | Deadlines and state | `ReportOverview` |
| `GET /api/incidents/{id}/reports/{stage}/draft` | First draft, filled in from sealed facts | `ReportDraft` |
| `POST /api/incidents/{id}/reports` | Put the report on record | `{ actingOrg, stage, recipient, fields: { [key]: string } }` → `IncidentDetail` |
| `GET /api/incidents/{id}/reports/{stage}` | The filed report, byte for byte as hashed | `WitnessIncidentReport` (JSON) |

```ts
type ReportStage = "early_warning" | "notification" | "final_report";

interface ReportOverview {
  framework: "NIS2"; awareAt: string;
  stages: {
    stage: ReportStage; title: string; basis: string; dueAt: string;
    state: "open" | "overdue" | "filed" | "filed_late";
    filed: { at: string; by: OrgId; recipient: string; seq: number; documentSha256: string } | null;
  }[];
}

interface ReportDraft {
  stage: ReportStage; title: string; basis: string;
  fields: { key: string; label: string; choices: string[]; value: string }[];  // choices empty = free text
  facts: ReportFacts;                       // shown, not editable
}

interface ReportFacts {
  incidentTar: string | null; custodyVersions: number; firstSealedAt: string;
  evidence: { evidenceId: string; name: string; source: string; sha256: string }[];
}

interface WitnessIncidentReport {
  type: "WitnessIncidentReport"; schema: 1; incidentId: string; title: string;
  framework: string; stage: ReportStage; stageTitle: string; basis: string;
  recipient: string; organisation: { orgId: OrgId; name: string; tarId: string };
  awareAt: string; dueAt: string; filedAt: string;
  answers: { question: string; answer: string }[];
  facts: ReportFacts;
}
```

Every field must be filled in, and every `choices` field must hold one of its choices. Custody event `REPORTED`: `"report": { framework, stage, recipient, dueAt, onTime, documentSha256 }`. Errors: `already_filed` (409), `report_not_found` (404).

## 16. Storage of part two

Tables: `hosts`, `checkpoints`, `line_seals`, `line_seal_versions`, `line_keys`, `threats`, `sightings`, `markers`. Folders in `backend/data`: `redacted/`, `reports/`. `checkpoints` has the same columns as `versions`, with `host_id` in place of `incident_id`. `backend/scripts/reset_demo.py` empties all of it. BCBCTI itself cannot delete, so older warnings stay there and are left out after a reset.
