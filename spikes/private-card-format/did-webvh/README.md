# Spike: did:webvh with ML-DSA-44 only (spec tests 15 and 16)

Run (Node 22 or 24; `npm install` first): `npm test`. Individual scripts below. Run date 2026-12-31.
Pinned: `@interop/did-method-webvh@5.24.0` (latest on npm), `@noble/post-quantum@0.8.2`.

## Verdict

**ML-DSA-44-only did:webvh works today with `@interop/did-method-webvh` >= 5.23.0**, as `did:webvh:1.1`:
create with `portable: true`, pre-rotation to an ML-DSA-44 next key, portable move, resolve and verify.
The earlier failure was a **version and options problem, not a library bug** (see Cause).

## Results

| # | Flow | Library 5.24.0, ML-DSA-44 only (`lib-mldsa-only.mjs`) | Own minimal impl (`own-test.mjs`) | Fallback: Ed25519 update key + ML-DSA-44 card key (`lib-fallback-ed25519.mjs`) |
|---|---|---|---|---|
| a | create, portable=true, next-key commitment | works (method must be passed as `did:webvh:1.1`) | works | works on method 1.0 |
| b | rotate with pre-rotation, next key ML-DSA-44 | works | works | works (Ed25519 update key pre-rotated; card ML-DSA key changed in same entry) |
| c | portable move, SCID same, old DID in `alsoKnownAs` | works | works | works |
| d | resolve and verify from log, tamper rejected | works | works; also accepts the library-built log, and the library accepts the own-built log | works |
| 16 | truncated/old log vs registry latest versionId | `test16-registry-latest.mjs`: stale/truncated log rejected; same-length fork rejected; without a registry value a truncated log is accepted | | |

Fallback also passes unchanged on library **5.22.1** (the real "v1.0 library": no ML-DSA code; it treats the
`ukC...` Multikey in the DID document as opaque data). Log entry signing there is Ed25519 only.

## Cause of the earlier failure

1. **Wrong version installed.** `@interop/did-method-webvh` 5.23.0 and later declare `engines.node >=24`; 5.22.1 declares `>=22`.
   On Node 22 a plain `npm i @interop/did-method-webvh` silently resolves **5.22.1** (reproduced here), which has no ML-DSA
   code, while the README on npm/GitHub (latest) documents ML-DSA. 5.22.1 error (`repro-old-version.mjs`, run from an install of 5.22.1):
   `Invalid next key: Unexpected multikey codec: expected 0xed, got 0x1210` (0x1210 = ML-DSA-44 public key multicodec).
   That matches the earlier "refused an ML-DSA key as a next-key commitment" symptom. Cause is inferred from reproduction; the earlier environment was not available.
   Fix: install `@interop/did-method-webvh@5.24.0` explicitly (works on Node 22.24 here despite the engines field; Node 24 is the supported target).
2. **Default method is 1.0.** `createDID` writes `did:webvh:1.0` unless `method: 'did:webvh:1.1'` is passed. Then ML-DSA is refused:
   `Invalid updateKeys[0]: ML-DSA-44 keys are not permitted by did:webvh:1.0; it permits Ed25519` (reproduced on 5.24.0).

## What the library implements (5.24.0 source and CHANGELOG)

- `did:webvh:1.1` follows draft PR decentralized-identity/didwebvh#324. Cryptosuites `mldsa44-jcs-2024` / `mldsa65-...` / `mldsa87-...`; multikey is `u` + base64url of (multicodec 0x1210 + 1312-byte key), prefix `ukC`; `proofValue` base64url; proof input = SHA-256(JCS(proof options)) || SHA-256(JCS(entry)) (same layout as eddsa-jcs-2022). Entry proof `verificationMethod` is `did:key:<multikey>#vm` (the PR text uses `#<multikey>`; library accepts both).
- Rules: a 1.0 log may be raised to 1.1 by a later entry; once an entry has an ML-DSA proof, every later entry needs one; one key may not sign two proofs of an entry; `updateKeys` and `nextKeyHashes` may be ML-DSA.
- Plug-in points: `Signer` interface / `signerFromExternalKey({publicKeyMultibase, sign})` (used here with `@interop/mldsa-multikey`, which wraps `@noble/post-quantum`), `Verifier` interface (receives the algorithm), `resolveVM`, `fetch`.
- The own implementation (`own.mjs`, only `@noble/*`, no library code) independently reproduces SCID, entryHash chain, nextKeyHashes check, proof input and `mldsa44-jcs-2024` signatures. Cross-verification both ways passed. This shows the library and my reading of the draft agree; it does **not** prove agreement with the PR text itself.

## Not checked (be aware)

- **PR 324 text and the `didwebvh-rs` docs could not be read**: GitHub API/PR pages for decentralized-identity/didwebvh returned 403 from this session and docs.rs/identity.foundation are blocked. Agreement of cryptosuite name / codec with the PR is the library author's claim (README and CHANGELOG), not verified here. The library itself warns the rules "may change before the PR merges".
- Main branch of the library was not read (GitHub blocked); npm latest 5.24.0 (2026-12-14) was used.
- Only this library resolves 1.1 ML-DSA logs here. Other resolvers (universal resolver, older 1.0 libs) were not tested against the ML-DSA-only logs; a 1.0 library will reject them.

## Sizes (one key change, 2 entries, `jsonl`)

| Variant | Bytes | gzip |
|---|---|---|
| ML-DSA-44 only (library) | 19,254 | 8,309 |
| ML-DSA-44 only (own impl) | 19,228 | 8,305 |
| Fallback: Ed25519 log + ML-DSA card key, card key changed | 6,244 | 3,601 |

An ML-DSA entry costs about 9.5 KB (1.75 KB key in `updateKeys`, again in the document key, plus 3.2 KB signature, plus the key in each proof `verificationMethod`). Matches the spec's "about 19 KB / 8 KB".

## Files

- `lib.mjs` - helpers (library signers, size measure)
- `lib-mldsa-only.mjs` - tests 15 a-d with the library, ML-DSA only
- `own.mjs`, `own-test.mjs` - own minimal builder/verifier (clearly separate from library); also negative test (uncommitted rotation rejected by both)
- `lib-fallback-ed25519.mjs` - fallback flows, `METHOD=did:webvh:1.1` env var also works
- `test16-registry-latest.mjs` - `verifyWithRegistry(logText, registryLatestVersionId)`
- `repro-old-version.mjs` - reproduces both errors (copy into a dir that has 5.22.1 installed; ESM resolves relative to the script, not cwd)
- `out-*.jsonl` - generated sample logs

## Conclusion

Yes: ML-DSA-44-only `did:webvh:1.1` can be created, pre-rotated, moved and verified today with `@interop/did-method-webvh@5.24.0`. Pin that exact version, run on Node 24 (22.24 also worked), and pass `method: 'did:webvh:1.1'` explicitly. Treat the format as a draft: it can change when PR 324 merges, and only this library is known to read it. Mitigation: keep the own minimal verifier (`own.mjs`, about 150 lines) as a cross-check and a test vector source. Cost is about 19 KB per log with one change (8 KB gzip). If outside tools must read the DID today, use the fallback: v1.0 log with an Ed25519 update key (pre-rotated, portable) and the ML-DSA-44 card key as a document verification method. It works on any v1.0 library (tested on 5.22.1); the Ed25519 key can only forge log updates, not card signatures, and the log is a third the size. Always check the registry latest versionId (test 16): webvh alone cannot detect a truncated log.
