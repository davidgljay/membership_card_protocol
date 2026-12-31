# Private card format: crypto spike

Run: `cd /tmp/mcp/spikes/private-card-format/crypto && npm install && npx vitest run` (also `npx tsc -p .` typechecks). Pinned to the repo's libs: @noble/ciphers 2.5, hashes 1.8, curves 1.9, post-quantum 0.5.4. Not committed.

## Chosen scheme (one page)

**AEAD (`src/aead.ts`)**: XChaCha20-Poly1305 plus an explicit key commitment in the header, outside the plaintext.
`blob = ver(1) | label(1) | nonce(24) | commit(32) | ciphertext | tag(16)`; `commit = SHA3-256(label "key-commit", K)`; the encryption key is `HKDF-SHA3-256(K, salt=nonce, info="enc/"+label)`; the AAD is the full header. A reader recomputes `commit` from the key it holds and compares it before decrypting. Two keys cannot share a blob without a SHA3 collision. Because the header is inside the blob, the registry blob hash covers the commitment. The same function protects proof part, content part and key envelopes (labels 1/2/3). Overhead is 74 bytes per blob. Chosen over CTX/HtE because it uses stock XChaCha20-Poly1305 unchanged and the commitment is a visible, hashable header field. Checking is explicit and cheap.

**Two parts (`src/card.ts`)**: content plaintext = `salt(32) || canonical JSON`. Proof body holds `contentHash = SHA3(label, salt||fields)` (salted, salt inside the content part), `contentBlobHash` (hash of the encrypted content part), revoked flag, ancestors hash, etc., with an ML-DSA-44 signature over the body. The registry blob hash is `SHA3(label, proofBlob)`. Deleting the content blob leaves the proof part, its hash and the signature all valid; the salt goes with the content, so after deletion the salted hash cannot be used to test guesses (even by someone who still holds K).

**Sealing (`src/seal.ts`)**: hybrid HPKE-style. ML-KEM-768 encapsulation + X25519 ephemeral DH; `wrapKey = HKDF-SHA3-256(ssKEM||ssX, salt=H(kemCt, epk, both recipient pks), info="seal/"+ctx)`; the content key is wrapped with the committing AEAD (AAD = ctx). `ctx` = DID hash | version | role, giving domain separation per card, version and role. Recipient public key = 1184 + 32 = 1216 bytes.

**Verifiable envelope (decision for item 3)**: noble's `ml_kem768.encapsulate(pk, msg)` accepts the 32-byte encapsulation randomness, so encapsulation can be deterministic. `sealDeterministic` derives the ML-KEM message, the X25519 ephemeral secret and the AEAD nonce from `HKDF(contentKey, salt=H(recipient pks), info=ctx)`. Anyone holding the new content key (the two reader presses, the holder) recomputes the envelope from the recipient's PUBLIC key and compares bytes (`verifyEnvelope`, about 2.5 ms). Equality proves the envelope opens, for the holder of the recipient's secret key, to exactly that key. The entry digest covers the envelopes, so they are certified. Chosen over "reveal randomness" because nothing extra has to be sent or retained, and over countersigning because it needs no issuer interaction.
Trade-offs: (a) the envelope is deterministic per (key, recipient, ctx), so the same triple yields the same bytes. This is harmless because ctx includes the version and the key changes with each key change. (b) The encapsulation secrets are not independent of K, but only K-holders can compute them and they already know K. (c) Only key holders can verify; non-reader presses just check the hash. (d) Honest randomised envelopes are rejected by policy.
(e) This proves the envelope is correct for the public key given, not that the issuer still holds the matching secret key; that depends on the issuer key in its DID log being current.

**Fetch token**: `HKDF-SHA3-256(K, info="fetch-token")`; the press stores `SHA3(label, token)`; it checks a presented token by hashing. Distinct domain labels keep it unrelated to the header commitment.

**Registry privacy**: entry key `SHA3(label "card-key", SCID)`. The host is not an input, so the entry key survives a move of host (did:webvh portability). Blob hash is over ciphertext with a random 24-byte nonce.

**Ancestor list**: canonical JSON of `{did, version, blobHash, contentKey}` entries, ML-DSA-44 signed; the proof part carries `ancestorsHash`.

## Sizes (measured, `test/bench.test.ts`)
| item | bytes |
|---|---|
| AEAD overhead per blob/envelope inner | 74 (1+1+24+32 header, 16 tag) |
| Key envelope (ML-KEM ct 1088 + X25519 32 + 1 + inner 106) | 1227 (32-byte key, so 1195 overhead) |
| Two envelopes (holder + issuer) in the entry | 2454 |
| Recipient public key (ML-KEM-768 + X25519) | 1216 |
| ML-DSA-44 signature | 2420 |
| Sample proof blob (hex-encoded sig, tiny body) | 5210; content blob 115 for a 1-field card |

Timings (this container, Node 22, single run, ms): AEAD seal 1 KiB 0.18; recipient keygen 1.4; seal 2.6; unseal 2.0; verifyEnvelope 2.5; buildCard incl. ML-DSA sign 4.4; checkCard incl. ML-DSA verify 2.1. Treat as rough.

## Test coverage
- aead: round trip, tamper, wrong key/label/aad; **adversarial AES-GCM invisible-salamander**: a real constructed blob (GF(2^128) solve) authenticates under two different keys with plain AES-GCM; the committing scheme rejects the second key, header-commitment rewriting, and grafting of the GCM blob as a body.
- card: two-part, deletion of content (test 6 shape), blob-hash coverage, signer check, salted hash, both parts committing.
- seal: round trip, per-recipient difference, domain separation, tamper, verifiable envelope accept/reject cases, entry digest binding.
- fetch token (test 4), registry hash privacy (test 1 shape, test 2/9 style), ancestor tamper (test 12), plus bench.

## What remains unsolved / not shown
- **Salamander limit**: the GCM attack here gives a blob that authenticates under both keys with an attacker-chosen plaintext under K1 (after one junk block) and keystream-determined bytes under K2. It does not give an attacker-chosen second card, so the demo shows acceptance under two keys, not a fully weaponised dual-card. Spec test 5 as written (opens as two cards) is not constructed.
- **Fetch token is a bearer token**: any press that receives it can replay it to other presses. Per-press binding is not done.
- **Entry size**: two envelopes make about 2.5 KB per entry (hashes only are about 64 bytes if envelopes are stored beside the entry and the entry certifies their hashes; both are one-line changes, but the certified-entry-contains-envelope requirement is satisfied here only by inlining them).
- `canon()` is a simple sorted-key JSON stand-in; production should use RFC 8785 as the registry spec says. Signatures use a spike hex-JSON encoding.
- No constant-time claims beyond noble; no side-channel analysis; HKDF/SHA3 combiner is my own design (X-Wing-like), not an audited standard. Not reviewed by a cryptographer.
- ML-KEM implicit rejection means a corrupted KEM ciphertext yields a wrong key, caught only by the AEAD commit check (tested via bit flips).
- Content-key rotation, the reader-press protocol, key discard by presses, and the did:webvh work (test 15) are out of scope.
