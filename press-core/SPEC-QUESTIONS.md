# Spec questions found while building press-core (step 5.1)

Specs were 0.8 when this was written; round 0.10 (PCF and press registry 0.10) resolved the items marked RESOLVED below. Each item names where the spec is unclear or inconsistent, what the code does (the most conservative reading) and where the decision lives, so a change is a one-line edit.

**Q-none-prefix. RESOLVED in PCF 0.10 (W65): the library form is on the wire, `z` is display only.** The "none" recovery text has a `z` prefix the pinned library refuses. PCF 3.2 and the 4.0 vector table give `zQmaLb9etXq9hGW1iNd1uu6M3kvTqVdbb3iKLpkymNJUpye` ("base58btc multibase, prefix z"). `@interop/did-method-webvh` 5.24.0 writes and reads hash commitments as plain base58btc multihash text with no multibase prefix (`Qm...`), and rejects the `z` form (`Unsupported multihash algorithm: 0x9`). Code: the log, the proof part's `recovery_commitment` and every comparison use the library form `QmaLb9...`; the spec text is kept as `NONE_RECOVERY_COMMITMENT_SPEC_TEXT` (= `z` + library form), checked by test 85 and by the fixtures. Real keys use the library form throughout (`nextKeyHash`). `src/multihash.ts`. Needs: spec to say which form is on the wire.

**Q-update-kind. The update header shows `update_kind` to every press** (PCF 4.4), so a revocation code (8xx, 9xx) would tell a revocation from an update (test 13). Code: the header always carries 500 (`publicUpdateKind`); the real code is only inside the encrypted proof part. `src/requests.ts`.

**Q-proof-length. RESOLVED in PCF 0.9 (W59).** The proof part has a `padding` member (not signed) and is padded to a multiple of 1024 bytes; presses accept a proof ciphertext only if (length - 16) is a multiple of 1024 (`PROOF_NOT_PADDED`). Test 13 asserts equal sizes for revoked and ordinary versions. `src/version.ts` (`padProof`), `src/blob.ts`, `src/requests.ts`.

**Q-service-endpoint. The DID document's `service` URL cannot hold the card id in the first log entry** (4.8: `https://<press host>/v1/card/<card id>`): the card id is a hash of the SCID, and the SCID is a hash of the first entry. Code: `https://<host>/v1/card/{card}` (a URI template the reader fills in) in every entry. `src/did-build.ts`.

**Q-alsoknownas. 4.8 says the DID document has "exactly these members"**, but did:webvh requires `alsoKnownAs` (old DID) after a portable move (3.2, 3.4; test 15). Code: `alsoKnownAs` is an optional member, accepted only as an array of at most 8 strings, and our verifier checks it after a move.

**Q-pad. The padding step and encoding are not stated** (4.2, 13 item 7). Code: the canonical content part is padded to a multiple of 1024 bytes (minimum 1024); the `padding` member is base64url of zero bytes, i.e. only `A` characters, of any length (a string of length 1 mod 4 is not decodable as base64 but is accepted here as zeros, because otherwise some sizes cannot be reached). Presses accept a content ciphertext only if (length - 16) is a multiple of 1024. `src/blob.ts`.

**Q-aad-header. Which bytes the AEAD authenticates.** 4.0 says the AEAD context is `aad` (net, card id, version, label) and the commitment covers `aad_hash`. The header core (nonce, commitment, envelopes_hash) is covered by the blob hash and the commitment, not by the AEAD tag. Code follows the text literally (AAD = `aad` only), unlike the spike, which also put the header into the AAD.

**Q-envelope-layout. Envelope details not in the table.** (a) `sealed` is the X-Wing ciphertext (1120 bytes) followed by XChaCha20-Poly1305(K) (48 bytes); (b) the `tag` and `sealed` of the canonical envelope list are both unpadded base64url (4.0 says only `sealed` is); (c) the deterministic form needs 64 bytes of encapsulation randomness but 4.0 defines a 32-byte seed `H("mcp/blob/v1/env-seed", K, rkh, nonce)`: code expands it with HKDF-SHA3-256 (info `mcp/blob/v1/env-rand`); (d) the X-Wing public key in a DID document is `u` + base64url of the raw 1216 bytes (no multicodec registered for X-Wing); the ML-DSA-44 key uses the library's `0x1210` form. 13 item 1 already says deterministic envelopes are outside the standard proofs; the HKDF expansion adds a second such step.

**Q-auditors. RESOLVED in PCF 0.10 (W60): `auditors` is a policy document member.** Where do auditors come from? 4.3 speaks of "each auditor (at most three)" but the policy schema in 4.8 has no auditor member and says unknown members are refused. Code: auditors are a separate input of `checkPolicyPublishable` and `requiredRecipientCards`; no schema member.

**Q-offer-core. RESOLVED in PCF 0.10 (W61): the schema is in §4.8.** The offer core's schema is in the design document 2.5, not in 4.8. The offer form of the issuance block is checked as far as 4.8 says (offer id = H of the core, issuer and policy equal the core's, issuer signature over the core without its signature, context `mcp/offer/v1/issuer`); the core is otherwise left open and needs a schema in step 5.4.

**Q-versiontime. "versionTime must not be earlier than the previous entry's"** (3.2) allows equal times; the spike's own verifier required strictly increasing. Code: equal is accepted. The library's own rule was not checked for equality.

**Q-recovery-entry. What an entry signed by the recovery key declares.** 3.2 does not say that such an entry's `updateKeys` is the recovery key itself (it must be, because did:webvh needs the signer to be in `updateKeys` and the key committed at position 0). Code: the entry declares `updateKeys: [recovery key]`; the next ordinary entry must then be signed by a key committed at position 1 or later. A recovery entry is detected as: the declared update key hashes to position 0 of the previous entry.

**Q-recovery-capacity. "16 more ordinary log entries after a recovery entry"** (3.2, 4.6) is ambiguous (per recovery, or since the last one, against a 64-entry hard cap). Not implemented; left to 5.2, where counts live in storage.

**Q-card-id-input. Card ids from a DID.** 13 item 5 says passing a full DID must fail. Code: `cardId()` accepts only `^[A-Za-z0-9]{1,128}$` (an identifier); the SCID alphabet is an assumption (base58btc is a subset).
