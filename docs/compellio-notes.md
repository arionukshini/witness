# Compellio Registry and BCBCTI notes

Facts we observed on a running Registry, not assumptions. Where a reason is given, it comes from the Registry's source code.

**Setup, 12 December 2026:** `infra/docker-compose.yml` on Windows 11 with Docker Desktop: `ghcr.io/compellio/dcap-web:v0.0.9` (the same digest as `latest` that day) and Anvil 1.5.1, chain id 31337. The failure tests (chain down, parallel writes) were made on v0.0.9 built from source, against Anvil 1.7.1.

v0.0.8 or later is required: the organisers announced that it fixes a bug in updating TARs.

To reproduce the main result: `python backend/scripts/smoke.py`. For BCBCTI: `python backend/scripts/e2e_features.py`.

## The three things that matter most

1. **The Registry hashes the exact bytes you send.** It does not canonicalise. `"0x" + SHA-256(JCS(data))` is only the checksum if the request body is the JCS form of the data. Always send canonical bytes, never `json=...`.
2. **A `201` from `PUT` does not mean the version is on-chain.** With the chain unreachable, `PUT` still returned `201` with `version: 3`, and the Registry kept serving version 3, while the contract stayed at 2 versions. Only a read from the chain proves anchoring.
3. **Parallel writes fail.** Six parallel `POST`s gave one `201` and five `500`s (`nonce too low`), in another run three and three. Send one write at a time. Since BCBCTI writes to the same Registry, we put a queue in front of it (see [infra/README.md](../infra/README.md)).

## Checksum

| Body sent for the same data | Checksum returned |
|---|---|
| Indented JSON, keys in original order | SHA-256 of those exact bytes, not the JCS hash |
| JCS bytes | `"0x" + SHA-256(JCS(data))`, the same value as on-chain |

- The Registry returns checksums as `0x` plus **uppercase** hex. Chain reads give lowercase. Compare case-insensitively.
- The checksum covers the `data` only, not the `id`, `receipt` or `version` around it.
- Non-ASCII text, quotes, backslashes and tabs survive the round trip. `docs/jcs-test-vector.json` is a real record that contains all of them.

## Endpoints

Swagger is at `/swagger`, the definition at `/swagger/v1/swagger.json`. No API key is needed.

| Call | Result |
|---|---|
| `POST /api/v1/TAR` | `201`, deploys a contract and stores version 1 |
| `PUT /api/v1/TAR/{id}` | `201`, adds a version. `404` for an unknown TAR |
| `GET /api/v1/TAR/{id}` | Latest version. `404` if unknown |
| `GET /api/v1/TAR/version/{id}:{n}` | Version `n`, starting at 1. `404` if there is none, `400` with `"VersionIsNotANumber"` for a bad number |
| `GET /api/v1/TAR/version/raw/{id}:{n}` | The stored text, byte for byte |
| `GET /api/v1/TAR/version/canonicalized/{id}:{n}` | The same stored text. It is **not** canonicalised, despite the name |
| `GET /api/v1/TAR/receipt/{receipt}` | One version, by its receipt |
| `POST /api/v1/TAR/find` | Matching versions, or `404` when there are none |

A `POST` response:

```json
{
  "id": "urn:tar:eip155.31337:0xcf7ed3acca5a467e9e704c703e8d87f634fb0fc9",
  "receipt": "ecf38d29-ff07-4964-9cf3-20b17e456ac3",
  "data": { "b": 1, "a": "Prishtinë \"x\"" },
  "checksum": "0x7D4CA4D14FC4032F5A6BEA146682CE86F189BFB859C6980EE18EB6B7D11E15A2",
  "version": 1,
  "_sdHashes": null
}
```

- TAR ids contain the contract address in lowercase with `0x`. Lookups are case-sensitive: the same address in uppercase gives `404`.
- `find` ignores the field name. `{"no.such.field": "INC-2026-0042"}` returned the same two versions as `{"data.incidentId": "INC-2026-0042"}`. It matches the value anywhere in the stored text.
- Sending the same data twice creates another version.
- No `@context` or profile TAR is enforced: plain data was accepted as it is. The official Getting Started guide still says a record should point to a profile, so ours do (see `backend/app/profiles.py`).

## Chain

Read-only `eth_call` on the contract address from the TAR id.

| Function | Selector | Returns |
|---|---|---|
| `totalVersions()` | `0x0644f83a` | `uint256` |
| `getChecksum(uint256)` | `0x4c9c2757` | `bytes32` |

- Both selectors match keccak256 of the signatures.
- The index starts at 0: version `n` is `getChecksum(n - 1)`.
- An index that does not exist reverts with `TAR: version does not exist`.
- Creating a TAR stores version 1 in the same transaction.
- Anvil answers browser requests from other origins (`access-control-allow-origin: *`), so the verifier page can call it directly.

## Selective disclosure

Swagger lists `POST /api/v1/TAR/sd/{tarID}` and `POST /api/v1/TAR/receipt/sd/{receiptID}`, and responses have a field `_sdHashes`. In v0.0.9 both calls answer `404`, and `_sdHashes` was always `null`. So our redacted copies (contract section 14) are our own construction: line hashes with salts, and their root in an ordinary TAR.

## BCBCTI

Version 1.0.0-rc.3, from `ghcr.io/compellio/bcbcti`, with our own Registry and chain. It worked as documented apart from these points, which a verifier has to know:

| Documentation | What we saw |
|---|---|
| Submitted objects appear once the Registry has confirmed them | By default it only looks every **30 minutes**. `BCBCTI__Ingestion__ReconciliationFrequency` set to `00:00:02` makes it quick |
| The artifact names its SHA-256 in hex | It is **base64**: the same 32 bytes, written differently. We accept both |
| The TAR checksum can be reproduced from the canonical JSON of the payload | The payload is sent as `System.Text.Json` writes it, for example with `\u002B` for `+`, and the Registry hashes those bytes. The canonical form has another hash. Use the exact bytes from `GET /TAR/version/raw/{id}:{n}` |
| `"@context"` names the StixBundle profile TAR, `"@type": "StixBundle"` | `"@context": "urn:tar:..."`, literally with three dots, and `"@type": "stixBundle"` |

- The hash of the STIX object itself is over its canonical JSON (RFC 8785), as documented.
- It registers objects one after the other: about 4.3 s each for a new object, plus up to 2 s until it is listed.
- A known object sent again is answered with the failure `duplicate object`. The same id with a newer `modified` becomes version 2 of the same TAR.
- The manifest and object lists are in no fixed order, so `added_after` together with a small `limit` can skip objects. We allow 1000 per page.
- It has no login, as its documentation says. Anybody who can reach the port can add objects, so a TAR proves that an object is unchanged, not who wrote it. This is why we sign every warning.
- It writes to the same Registry as we do. If another write comes at the same moment, the registration is lost without an error for the sender: BCBCTI has already answered `202`, asks the Registry for the receipt, gets `404` each time, and gives up after `PendingOperationTimeout`. With constant writes by others, 4 of 6 objects were lost. With our queue in front of the Registry, none.

## Timings

| Call | Time on the local chain |
|---|---|
| `POST` (new TAR) | 4.0 to 4.5 s |
| `PUT` (new version) | 0.03 to 0.12 s |
| `GET` | about 0.01 s |

`POST` can't be faster than 4 s: the Registry has two fixed 2-second waits after deploying. The first version of an incident is therefore sealed straight away but anchored about 4 s later.

## Docker Desktop on Windows

With the ports published on all interfaces, connections over IPv6 were accepted but never answered, and `localhost` tries IPv6 first. The compose file therefore publishes on `127.0.0.1` only. The chain and the Registry's files survived `down` followed by `up`.

## Official sources

- [Challenge page with the Getting Started guide, brief and report template](https://kutia.net/block-jump-kosovo/open-innovation-challenges/)
- [DCAP.Web](https://github.com/compellio/DCAP.Web)
- [BCBCTI](https://github.com/compellio/bcbcti)

## Errors

| Situation | What happened |
|---|---|
| Chain down, `POST` | `500` with `Contract deployment failed...`, and no TAR |
| Chain down, `PUT` | `201`, but nothing on-chain |
| Same `PUT` again with the chain back | Registry version 3, chain version 2, with the right checksum |
| Invalid JSON | `400` with a problem description |

## What this means for Witness

- The backend sends canonical bytes, makes one write at a time, and marks a version `anchored` only after reading it from the chain.
- If a `PUT` is lost, sending it again puts it at the right place on-chain, but the Registry counts the lost one too. From then on its version numbers run ahead of the chain's. The backend remembers both numbers.
- Wipe the Registry's files and the chain together, never just one.
