# Compellio Registry notes

Facts we observed on a running Registry, not assumptions. Where a reason is given, it comes from the Registry's source code.

**Setup, 12 December 2026:** DCAP.Web v0.0.9 (commit `341ddd7`) built from source and run on Windows with .NET 8, against Anvil 1.7.1, chain id 31337. The image `ghcr.io/compellio/dcap-web:v0.0.9` comes from the same tag, and `latest` pointed at the same digest that day. `infra/docker-compose.yml` itself had not been run when this was written.

To reproduce the main result: `python backend/scripts/smoke.py`.

## The three things that matter most

1. **The Registry hashes the exact bytes you send.** It does not canonicalise. `"0x" + SHA-256(JCS(data))` is only the checksum if the request body is the JCS form of the data. Always send canonical bytes, never `json=...`.
2. **A `201` from `PUT` does not mean the version is on-chain.** With the chain unreachable, `PUT` still returned `201` with `version: 3`, and the Registry kept serving version 3, while the contract stayed at 2 versions. Only a read from the chain proves anchoring.
3. **Parallel writes fail.** Six parallel `POST`s gave one `201` and five `500`s (`nonce too low`). Send one write at a time.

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
- No `@context` or profile TAR is needed. Plain data was accepted as it is.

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

## Timings

| Call | Time on the local chain |
|---|---|
| `POST` (new TAR) | 4.0 to 4.5 s |
| `PUT` (new version) | 0.03 to 0.12 s |
| `GET` | about 0.01 s |

`POST` can't be faster than 4 s: the Registry has two fixed 2-second waits after deploying. The first version of an incident is therefore sealed straight away but anchored about 4 s later.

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
