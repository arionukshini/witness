# verify

A page for somebody who received an evidence package and does not trust us. It runs in the browser, never contacts a Witness server, and has no build step, so its source is what runs.

```
py -3 verify/serve.py
```

Open http://localhost:5174 and drop a `WITNESS-….zip`. Any static file server works too.

## What it checks

1. The blockchain node is on the chain the package names.
2. Every custody record hashes to the checksum stored in the incident's TAR contract, read directly from the chain.
3. The chain does not know newer events than the package contains.
4. The records are numbered without gaps, and each one contains the checksum of the one before it.
5. Evidence that was registered once keeps the same hash in all later records, and is never dropped.
6. Every hand-off was accepted by the organisation it was offered to.
7. Every record carries a valid Ed25519 signature, and the public keys are the ones each organisation anchored in its own TAR.
8. Every file in the package has the hash it was sealed with, and nobody added or removed files.

The answer is **VERIFIED**, **VERIFIED WITH WARNINGS** (genuine, but for example not the newest state) or **NOT VERIFIED**, with the exact file or version and who sealed it.

## What you still have to know yourself

- **The TAR id.** A forger could build a complete package around their own TAR. The page shows the TAR id so that you can compare it with the one you were told by another route.
- **The blockchain node.** The page believes the node it asks. Use your own or one you trust. If the package suggests a different address than the one in the field, the page asks before it uses it.

## Files

| File | |
|---|---|
| `jcs.js` | Canonical JSON (RFC 8785) and SHA-256 |
| `chain.js` | The three read-only questions to the node |
| `package.js` | Reads the zip |
| `checks.js` | The checks above. No page, no network of its own |
| `app.js`, `index.html`, `style.css` | The page |
| `lib/` | JSZip and the fonts, kept here so that nothing is loaded from elsewhere |

Tests, with forged packages against a fake chain (Node 20 or newer):

```
node --test verify/tests/verify.test.mjs
```

Signatures need a browser with Ed25519 in WebCrypto: Chrome and Edge 137, Firefox 129, Safari 17, or newer.
