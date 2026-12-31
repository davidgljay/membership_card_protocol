# Security review: Phase 1.2 crypto spike

**Artifact:** `spikes/private-card-format/crypto/` (uncommitted, reviewed 2026-12-31).
**Against:** `specs/private_card_format.md` v0.3, `specs/press_registry.md` v0.3, and the decisions in `plans/milestones/private-card-0-summary.md`.
**Method:** read all source and tests, ran the suite (18/18 pass, typecheck clean), then ran proof-of-concept attacks and source mutations on a copy in `/tmp/rv`. "Demonstrated" means a PoC ran. No spike or spec file was changed.

## Verdict: changes required

The primitives are sound: the AEAD commits to its key, the hybrid combiner is sound, and recomputing envelopes is safe for random keys. The problems are in the card layer around them, and in tests that would not notice several serious breakages. Fix H1, H2 and the mediums before this becomes the Phase 5.1 library.

| # | Severity | Finding |
|---|---|---|
| H1 | High | An old signed proof can be re-encrypted and accepted as a new version |
| H2 | High | Missing content is always accepted as "deleted", including on the latest version |
| M1 | Medium | The signature covers the encrypted content hash, so it breaks when the content key changes |
| M2 | Medium | The ancestor list, with raw content keys, is not in the card and is never checked |
| M3 | Medium | Full key envelopes in public entries: permanent harvest target, and key changes become visible |
| M4 | Medium | Fetch token is a replayable bearer secret, bound to no press, card or request |
| M5 | Medium | Tests miss the removal of core protections (eight mutations pass) |
| M6 | Medium | Home-made combiner where X-Wing is already in the installed library |
| L1-L7 | Low | See below |

---

## High

### H1. An old signed proof can be replayed as a new version
**Where:** `src/card.ts`, `readProof` and `checkCard`. **Spec:** §2.3 steps 4 and 6, §7.1; `press_registry.md` §6.1.

`checkCard(K, card, signerPk)` takes no expected DID, version or previous entry, and returns success whatever the body says. Both card parts are also sealed with empty AAD, so the AEAD does not tie them to a card or version either.

**Attack (demonstrated).** Version 1 is clean. Version 2, by the issuer, adds a negative note or a revocation. The holder decrypts the version 1 proof, re-encrypts the same signed plaintext under a new nonce or a new content key, and submits it as version 3. The blob hash is new and matches the version 3 entry. The original signature verifies. `checkCard` returns `version: 1, revoked: false`. The same works across two cards with the same signer.

A reader that also refuses updates to revoked cards and compares fields with the current version could catch this. But the function gives no warning, and **the spec has the same gap**: §2.3 step 6 checks the DID inside the card, but neither spec says to check that the version inside equals the entry's version.

**Fix.**
- Require `expected {cardKey/DID, version, prevEntryDigest}` in `readProof` and `checkCard`, and fail on any mismatch.
- Put `prev` in the signed body, so a signature is good for one position in the history only.
- Pass `cardKey | version` as AAD for both parts.
- Add the version and `prev` checks to spec §2.3 and `press_registry.md` §6.1.

### H2. Missing content is always accepted as "deleted"
**Where:** `src/card.ts`, `checkCard`, the `contentBlob === null` branch. **Spec:** §6.1; decision Q15, "the latest version of a card can never be deleted".

**Attack (demonstrated).** The holder shows a card directly (§2.3 allows this) and leaves out the content part, which holds an issuer's negative note. `checkCard` succeeds with `fields: 'deleted'`. A press can do the same by withholding the content.

The return value is also ambiguous: a card whose content is the JSON string `"deleted"` gives the same result (demonstrated).

**Fix.** Return distinct states: `present`, `deleted` (only with a valid deletion order for that version, and only when it is not the latest) and `missing`. For the latest version, `missing` must be a failure.

---

## Medium

### M1. The signature covers the encrypted content hash
**Where:** `src/card.ts`, `ProofBody.contentBlobHash` is inside the signed body. **Spec:** §4.2 ("Signatures cover the salted content hash, not the content itself"), §2.1 steps 1 and 2, §6.5.

- **Key changes break old signatures (demonstrated).** Re-encrypting unchanged content under a new key changes `contentBlobHash`. The original signature then cannot be carried into the new version, so an issuer would have to re-sign whenever a holder changes the key.
- **Order is wrong for creation.** §2.1 has issuer and holder sign first and the holder encrypt afterwards. The issuer cannot sign a hash that does not exist yet.

**Fix.** Sign a body containing the salted `contentHash` only. Put `contentBlobHash` in the encrypted proof part, outside that signature. The registry blob hash and the updater's signed header (§4.3) then cover it. H1's `prev` and version belong in the per-version updater signature, so decide which signatures are carried forward and which are per version. The spike has one signer and does not model this.

### M2. Ancestor list is outside the card and never checked
**Where:** `src/card.ts`, `SignedAncestors`, `ancestorsHash`, `checkCard`. **Spec:** §4.2, §10.1, tests 10 and 12.

The spec puts the list inside the encrypted proof part, so that one key opens everything. The spike puts only a hash there. The list is a separate plaintext object containing raw `contentKey` values, and nothing encrypts it or says where it lives. Implemented as drawn, a press or relay carrying the list gets the community's content key, which also opens later versions until that key changes.

Also:
- `checkCard` never looks at `ancestors`. Every card test but one uses the string `'anc'`, and those cards pass.
- `verifyAncestors` alone accepts a list from any other card by the same signer. Only the hash comparison prevents grafting, and the caller has to remember it.
- Nothing fetches an ancestor and checks that its blob matches `blobHash`, that `contentKey` opens it, and that its inner DID and version match.

**Integrity itself is sound** once the hash is compared: altering, reordering, adding or removing entries is detected.

**Fix.** Put the list in the signed proof body and drop the separate signature. Add a chain check that performs the three steps above for each ancestor.

### M3. Key envelopes inside public registry entries
**Where:** README "Sizes" and `test/seal.test.ts`, "certified entry binds...". **Spec:** §1.1 and §4.1 (hashes only), §8; decision Q3 (issuer copy "sits in the same certified entry").

Entries are public and append-only.
- **Harvesting.** Every content key would be published for good, sealed to long-lived receiving keys. If an issuer's receiving key leaks years later, every card it issued becomes readable to anyone who also has the blobs. There is no forward secrecy.
- **Key changes become visible.** If envelopes appear only on a key change, or `fetchTokenHash` sits in the entry and changes with the key, scanners can tell a key change (often "someone was cut off") from an ordinary update. §8 promises only hashes and timing.

**Fix.** The entry holds one `envelopes_hash`, present in **every** version. The context includes the version, so it always changes. The envelopes are stored beside the blob and served only to those named or to token holders. Keep `fetchTokenHash` out of public entries. This still meets the purpose of Q3 (certified and checkable), but David should confirm, because the decision's wording says the copy sits in the entry.

### M4. Fetch token
**Where:** `src/card.ts`, `fetchToken` and `pressCheckToken`. **Spec:** §6.3.

- **Replay.** One fixed value per content key, sent in clear to each press. Any press, TLS-terminating proxy or request log that sees it can fetch from every other press until the key changes. A press gains little, since it holds the blobs already, but a log reader or former operator does gain.
- **No card binding.** The input is only `K`. If two cards ever share a key, they share a token.
- **Wrong hash can be registered.** If an updater supplies a false `fetchTokenHash`, honest verifiers cannot download the card. The seal test's comment says the reader "recomputes fetch-token hash", but no assertion does.
- **Sound:** derivation is separate from the encryption key and the commitment. The stored hash is over a 256-bit value, so a press cannot enumerate or invert it.

**Fix.** At minimum, `token = HKDF(K, "fetch-token" | cardKey | pressId)`, with each press storing the hash of its own token. A reader computes and registers them for new presses too. Better: derive a signing key pair from `K`, let presses store the public key, and sign `pressId | cardKey | version | time | nonce`. Either way, readers must recompute what is registered, and tokens must not go in URLs or logs.

### M5. Tests do not detect removal of core protections
I changed the source and re-ran the suite. Expected result: failure.

| Mutation | Tests |
|---|---|
| Remove the commitment check, or make the commitment constant | Fail, as they should |
| **Write the salt into the proof part** | **All pass** |
| **Fixed salt for every card** | **All pass** |
| **Remove the salted content hash check** | **All pass** |
| **Drop the X25519 secret from the combiner** | **All pass** |
| **Drop the ML-KEM secret from the combiner** | **All pass** |
| **Drop ciphertexts and public keys from the combiner** | **All pass** |
| Derive the fetch token by a different hash | All pass (no known-answer vector) |
| **Return the SCID bytes unhashed as the card key** | **All pass** |

**Fix.** Add known-answer vectors for every derivation and for the envelope. Add tests that opening fails with either recipient secret replaced on its own. Assert that the salt appears nowhere in the decrypted proof and differs between cards. Assert the card key against a fixed vector. Add the H1 and H2 attacks as tests.

### M6. Use X-Wing instead of a home-made combiner
**Where:** `src/seal.ts`, `wrapKeyFor`. **Spec/decision:** Q6 ("ML-KEM-768 + X25519 hybrid HPKE").

**The combiner is sound.** It is `HKDF(ssKEM || ssX, salt = H(kemCt, epk, kemPk, xPk), info = ctx)`: fixed-length secrets, length-prefixed transcript, both ciphertexts and both public keys included. I found no attack.

| | Spike | X-Wing |
|---|---|---|
| KDF | HKDF-SHA3-256 | SHA3-256 |
| Both shared secrets | Yes | Yes |
| X25519 ephemeral and public key | Yes | Yes |
| ML-KEM ciphertext and public key | Yes | Omitted, relying on ML-KEM-768's own construction |
| Context | In `info` and AAD | None; the layer above must bind it |
| Secret key | Expanded ML-KEM key plus X25519 key | 32-byte seed |
| Public key / ciphertext | 1216 / 1120 | 1216 / 1120 |

The spike's transcript is more conservative than X-Wing's. The reason to switch is interoperability, published test vectors and outside review, not a flaw. **Note on the premise:** X-Wing is not a finished standard. As of draft 11 (September 2026) it is an individual Internet-Draft.

`@noble/post-quantum` 0.5.4, already installed, exports `XWing` in `hybrid.js`. Its `encapsulate(pk, 64-byte seed)` is deterministic, so the verifiable envelope still works (demonstrated). **Trap:** it overwrites the caller's seed buffer. Reusing that buffer for a second call silently gives a different ciphertext (demonstrated), so pass a copy.

**Fix.** Use X-Wing for the KEM, keep the committing AEAD on top, and bind `ctx` in the wrap-key derivation and AAD as now.

---

## Deterministic envelopes: assessment

Safe, within these limits:

- **Guessing.** Anyone who guesses `K` can confirm it from the envelope. The blob header's commitment already allows that. It is harmless for a uniformly random 256-bit key, and fatal if `K` ever comes from a password, a weak generator or a derivation from public data. **State as a rule: `K` must be 32 bytes from a secure random generator.**
- **Circularity.** Encapsulation randomness derived from the message being sealed is the known "encrypt with hash" pattern. It is acceptable for high-entropy messages in the random-oracle model, and is not covered by the standard HPKE or X-Wing proofs. Say so in the spec.
- **Hybrid strength survives.** The ML-KEM message and the X25519 secret are separate HKDF output blocks, so recovering one by breaking its algorithm does not give the other or `K`.
- **Reuse.** Separate contexts give independent seeds. The same key, recipient and context repeats the same bytes (demonstrated). **Use it only for certified envelopes.** For showing a card (§2.2) use randomised sealing, or a relay can see that the same card went to the same person twice.
- **Recipient identification.** A holder of `K` can test which public key an envelope is for (demonstrated). Low impact: they can read the card anyway.
- **What recompute proves.** The envelope opens to `K` for the owner of that public key. It does not prove that the key is the issuer's current one, so the reader must take it from the issuer's certified DID log. The reader must also separately confirm that `K` opens the new blob.

**A reader press learns** `K`, and so every version under it, the fetch token, both envelopes' wrap keys, and every ancestor's content key. The last means lasting access to the community's policy and issuer cards, not just the member's card. §8 does not mention this for reader presses and should. It cannot forge an update, because signatures are separate.

---

## Low

- **L1. The key commitment is a permanent label.** `commit = SHA3(K)` is identical in both parts of every version (demonstrated). Anyone with stray blobs can group them by card and see when the key changed, without any key. The README's "reveals nothing about K" is right, but this linkage is not mentioned. **Fix:** `commit = SHA3(label, K, nonce, blobLabel)`. This still commits to the key and also binds the nonce and label.
- **L2. Commits to the key, not to the AAD.** Someone who knows `K` can make one blob that opens under two different caller AADs (demonstrated; same plaintext). Not exploitable now: proof and content use empty AAD, and the envelope's context also feeds its wrap key. It matters once H1's AAD is added. **Fix:** include `H(aad)` in the encryption-key derivation.
- **L3. Signed data is re-serialised, not checked as received.** A proof with a duplicate `"revoked":true,"revoked":false`, an extra unsigned field and a trailing junk hex digit in the signature still verifies (demonstrated). A parser in another language, such as the Python verifier or Rust notary, could read "revoked" differently. `unhex` also turns invalid characters into zero, and text decoding is not strict. **Fix:** require the decrypted bytes to equal `canon(parsed)`, use strict hex and UTF-8, and reject unknown fields.
- **L4. Recipient key validation.** `verifyEnvelope` throws on an all-zero X25519 key or a wrong-length ML-KEM key instead of returning false. Installed noble 0.5.4 also accepts an ML-KEM public key of all `0xff`: its modulus check decodes and re-encodes without reducing, so it does not reject out-of-range values as FIPS 203 intends (demonstrated). Impact is mostly on the owner of the bad key. **Fix:** catch and return a structured failure, add a range check on the 12-bit coefficients, and report it upstream.
- **L5. Loose inputs.** `ctx` is a free-form string joined with `|`, and `cardKey` accepts any string, so passing a full DID instead of the SCID silently gives a different key. **Fix:** a typed, length-prefixed context (network ID, card key, version, role), and a parser that extracts and validates the SCID. The spec should state the exact card-key hash input, because the spike adds a domain label that §4.1 does not mention.
- **L6. Lengths leak.** Presses see exact content sizes, which can hint that a note was added. **Fix:** pad the content part to size steps.
- **L7. Versions not pinned.** The README says "pinned", but `package.json` uses `^` ranges. Only the lockfile pins them. Use exact versions for crypto libraries.

---

## Registry hash privacy

**Sound for its purpose.** An SCID is a hash with too much entropy to guess, so scanning the registry gives no DIDs. Anyone who has a DID, including the DID host, can find its entries, which the spec accepts. Hashing ciphertext prevents testing guessed content.

**Not covered:** the spike's entry leaves out the spec's `did_log` field. That value is public to anyone with the DID log, so it adds no new link beyond the card key, but test 1 should run on complete entries.

---

## README claims against what the tests prove

| Claim | Verdict |
|---|---|
| Real AES-GCM blob that opens under two keys | **True.** Its limits are stated honestly |
| Committing scheme rejects the attack | **Partly shown.** The test re-encrypts honestly under K1 and then tries K2, which would fail without a commitment too; it detects removal of the check only by its error message. The argument itself is correct. A stronger test builds a two-key XChaCha20-Poly1305 blob, shows it opens with the check off, and is rejected with it on |
| Spec test 5 | **Not done**, as the README admits. Step 1.2's "Done when" asks for it |
| Deletion leaves proof, hash and signature valid | **True.** It does not test that the latest version is protected (H2) |
| Content cannot be guessed after deletion | **True by design, not proven.** The test tries one all-zero salt. It passes even if the salt is leaked in the proof |
| Domain separation, tamper and envelope rejection | **True** |
| Sealing is hybrid | **Not proven.** Tests pass with either half removed |
| Envelopes are bound to the certified entry | **True** for the digest. The fetch-token recompute is described in a comment but not asserted |
| Fetch token (test 4) | **Basic properties only.** Replay limit is disclosed |
| Registry hash privacy | **Mostly vacuous.** It searches hex output for `SCID`, which hex can never contain. The "guess" test encrypts different text under a different key. One assertion compares a value with itself |
| Ancestor tampering (spec test 12) | **True for the list on its own**, not for a card carrying an altered list (M2) |
| Sizes | **Consistent** with the code. Timings not assessed |

---

## Checked and found sound

- **Two-key opening:** needs a SHA3-256 collision on the commitment. Applies to proof, content and envelopes.
- **Header:** all 58 bytes are authenticated. Bit flips in each region are rejected.
- **Nonces:** 24 random bytes per blob, and a separate derived key per nonce, so accidental reuse is not a concern. The envelope's derived nonce is safe because its wrap key is unique to the encapsulation.
- **HKDF with the nonce as salt:** fine. Labels keep all uses separate, including the uses with no salt.
- **Comparison:** constant-time in form. The compared commitment is public, so timing is not a concern there.
- **Ciphertext changes:** rejected by the tag. Someone with `K` can always re-encrypt, but the registry hash catches a swapped blob for a certified version.
- **Old proof with new content:** rejected by both content hashes.
- **After deletion:** nothing new can be forged. Someone who kept the content and salt can still prove it was genuine, which §6.3 already accepts in general terms and could state outright.
- **ML-KEM implicit rejection:** a corrupted ciphertext gives a wrong wrap key, and the commitment check catches it.

## Suggested order of work

1. H1, H2, M1 and M2 together: they all change the proof body.
2. M3: ask David to confirm hash-in-entry.
3. M6 and L1, L2: these change bytes, so do them before any vectors are fixed.
4. M5 vectors and attack tests, then M4 and the remaining lows.
