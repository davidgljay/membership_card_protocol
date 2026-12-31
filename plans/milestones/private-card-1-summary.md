# Phase 1 milestone summary: risk spikes

Spikes (throwaway, in `spikes/private-card-format/`): `did-webvh/`, `crypto/`, `do-press/`. Opus review of the crypto spike: [review-phase1-crypto.md](../private-card-format/review-phase1-crypto.md). Run on Sonnet; only the crypto spike got an Opus review (the other two found no security-critical code).

## 1.1 did:webvh with ML-DSA-44: works today (test 15 passes)

- ML-DSA-44-only DIDs work with `@interop/did-method-webvh@5.24.0` as `did:webvh:1.1`: create portable, pre-rotate to an ML-DSA-44 next key, portable move with unchanged SCID, resolve and verify. An independent minimal implementation cross-checks both ways.
- The earlier error had two causes: a plain `npm i` on Node 22 silently installs 5.22.1 (later versions require Node >= 24), which has no ML-DSA code; and `createDID` defaults to `did:webvh:1.0`, so `method: 'did:webvh:1.1'` must be passed.
- Fallback (Ed25519 update key, ML-DSA card key) works on v1.0 libraries too.
- Test 16: a truncated or forked log is accepted by webvh alone and caught only when checked against the registry's latest versionId. The registry check is required, as the spec says.
- Size: one key change is 19.2 KB (8.3 KB gzip) ML-DSA-only, 6.2 KB (3.6 KB gzip) with the Ed25519 fallback.
- Not verified: draft PR 324 and the Rust library (GitHub and docs were blocked); only one library reads 1.1 ML-DSA logs; the draft may change.
- Decision implication: the fallback is no longer forced, but remains the way to be readable by 1.0 tools.

## 1.2 Crypto: primitives sound, card layer needs fixes (Opus verdict: changes required)

Built: key-committing XChaCha20-Poly1305 (commitment in header, covered by the blob hash), two-part card with salted content hash, ML-KEM-768 + X25519 hybrid sealing, verifiable envelope, fetch token, ancestor list. 18/18 tests pass.

Opus findings to fix before Phase 5.1:
- **H1** `checkCard` does not bind the card's inner DID, version and previous entry to the registry entry, so an old signed proof re-encrypted passes as new.
- **H2** missing content is accepted as "deleted" even on the latest version; a holder could strip a note. This follows from David's rule that the latest version is never deletable.
- **M1** signatures cover the encrypted content hash (against spec §4.2), so they break on a content key change; sign the plaintext salted hash.
- **M2** the ancestor list with raw keys sits outside the card and is ignored by `checkCard`.
- **M3** full key envelopes in public registry entries are a permanent harvest target and reveal that a key changed. Moving to an envelope hash in the entry touches decision Q3, so it needs David's confirmation (see questions).
- **M4** the fetch token is a replayable bearer secret at any press.
- **M5** eight mutations pass all tests (dropping either half of the hybrid, leaking the salt): tests need strengthening.
- **M6** replace the home-made combiner with X-Wing (already in noble; still an individual CFRG draft).
- Deterministic envelopes are safe only for random 256-bit keys and certified envelopes; use randomised sealing when showing cards.
- Spec test 5 as worded ("opens as two different cards") is not fully reproduced; only one key opens attacker-chosen content.
- Two-key openings: none found. Registry hash privacy: sound.

## 1.3 Durable Object press: feasible (23 tests, real workerd)

- One DO gives the atomicity needed; 25 concurrent same-version updates gave one winner on both the DO and Node adapters. KV does not (control test forks). Never `await` outbound calls inside a transaction.
- Orders, latest-version-deletion refusal and restore-with-journal-replay all work in the shared core. A stale backup brings deleted content back, so the deletion-order journal must be shipped off-site on every order.
- Layout proposed in the README. Limits (128 KiB per KV-backed value; SQLite-backed larger) were not verified (Cloudflare docs blocked). A 15 KB blob and 19 KB log each fit in one key.
- Gaps: stand-in signatures, unauthenticated orders; custom errors don't survive DO RPC so the core returns codes.

## Consistency check across spikes

- SCID hashing, SHA3-256 and the entry shape agree between spikes. The DO spike's `did_log` is a hash of the log bytes, not a webvh versionId; Phase 4 must pick one (recommend the versionId, as the spec says).
- The crypto spike's card key is derived from the SCID, so it survives a host move. Good.

## Next

Pause here as David asked. New question raised: how close is the design to existing identity standards (see `private-card-format/standards-alignment.md`).

## Decisions after Phase 1 (David, 2026-12-30)

- **Key envelopes live in the blob header, not in the public registry entry.** The entry stays hash-only; the blob hash covers the envelopes, so they are still certified. Readers verify that the issuer's envelope opens to the new key and matches the key commitment. Presses still never keep content keys. (This refines decision Q3.)
- Still open: whether to run the standards research step (Phase 1.5) before Phase 2.
