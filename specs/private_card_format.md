# Private Card Format — Exploratory Proposal

**Version:** 0.4 (draft)
**Date:** 2026-12-31
**Status:** Exploratory. For review. Nothing here is built.

**Changes in 0.4 (Phase 3 security review fixes; details in `plans/private-card-format/security-fix-log.md`)**

- One definition of the card key, the three hashes of an encrypted card, the certificate, and every hash and signature input (§4). Key envelopes live in the blob header and are covered by its hash (§4.2, §4.3).
- Recovery may keep the same DID with a recovery key committed in advance, required for issuer, policy and root cards (§3.5). A DID key change needs the previous ML-DSA card key or the recovery key (§3.2). Alpha DIDs use ML-DSA only, with the Ed25519 update-key fallback (§3.4).
- Revocation uses a freeze: the issuer's device builds the revoked version and the press keeps no content key (§7.2). Revoked cards never reactivate; only an issuer-signed link moves an identity to a new card (§7.3).
- Presentations are bound to the verifier (§2.2). Verifier result codes are fixed (§7.1).
- Cards are non-transferable and hold no personal details. There is no role-card type (§1.2).
- New sections: §13 Implementation requirements, §14 Risks accepted for alpha. New tests 85 onward in §12.
- Pending owner answers are marked `[pending owner: Q2]` and `[pending owner: Q6]` and are not final.

**Relationship to other documents**

- The companion to `press_registry.md` (0.4). This one covers the card; that one covers the press network. Together they are option H in `plans/chain-risk-decision.md`.
- Sub-cards and open offers: `plans/private-card-format/design-subcards-open-offers.md` (revision 3) is authoritative; §9 summarizes it.
- Would replace ADR-006 in `ARCHITECTURE.md`, which derives a card's encryption key from its public key.
- Replaces the hash-only DID idea in the 2026-12-29 interop notes: here the DID gives out the public key. It also reopens `did:webvh`, which those notes ruled out (§3).
- An alternative to `off_chain_registry_migration.md §11`, which gives every version its own key, held by the notary. This uses one key per card and no notary.

---

## 1. The idea

Today a card's public key also unlocks its contents, and the registry links to the card on IPFS. So a "public" key has to be treated as a secret, which clashes with identity standards.

This proposal separates the jobs:

| Item | Job | Who has it |
|---|---|---|
| **DID** | Names the card. Used to look up the public key and the encrypted card | Can be public |
| **Public key** | Checks signatures. Nothing else | Can be public |
| **Private key** | Signs, and proves ownership | Holder's devices and encrypted backup only |
| **Recovery key** | Takes over the DID if the private key is lost or stolen (§3.5) | Offline: a hardware key or paper. Never in the wallet keyring |
| **Content key** | Encrypts and decrypts the card | Holder, issuer, people shown the card, and the reader presses (§8). Always sent encrypted |
| **Registry entry** | Shows the hash of the latest version | Public, listed under the card key (§4.0), a hash of the DID's identifier |

**Showing a card means sending a signed presentation that names the verifier (§2.2), the DID and a sealed content key.** Logs and relays in between see nothing useful.

### 1.1 What is decided and what is proposed

| Point | Status |
|---|---|
| The registry holds hashes only, with no link to the card | Decided (David, 2026-12-30) |
| Entries are listed by the card key, a hash of the DID's identifier, so scanning the registry does not reveal DIDs | Decided |
| The public key is only for signatures; a separate content key unlocks the card | Decided |
| **One content key per card, for all versions** | Decided. A separate key per version was considered and dropped (§6.4) |
| Presses host the encrypted cards, not IPFS | Decided |
| Someone shown a card can follow later updates, including revocation, until the content key changes | Decided |
| Someone who cannot open the latest version must not rely on the card, and is told so (§7.1) | Decided |
| Cards are encrypted on the updater's device; the reader presses (alpha: the one press) get the key for the policy check and discard it. **Presses never keep a content key, including to carry out a revocation** (§7.2) | Decided |
| Key envelopes live in the blob header, not in the registry entry. The blob hash covers them (§4.3) | Decided (David, 2026-12-30) |
| Community and policy cards are private like any other. Their content keys are shared along with the card being read (§10) | Decided |
| A card's policy defines who can order a deletion (§6.2) | Decided |
| **The latest version of a card can never be deleted.** To remove harmful content, publish a clean new version, then delete older ones | Decided |
| Anyone shown a member's card may read the community's policy and issuer cards | Accepted |
| Revocation and its effective date are inside the encrypted card, not public (§7) | Decided |
| **A revoked card never becomes active again.** It may carry a pointer to a new card; only an **issuer-signed** link moves an identity (§7.3) | Decided (Phase 0 Q2, Phase 3 Q4) |
| New reader presses for each update, not a fixed pair (§8) | Decided |
| Update frequency may be visible, if it is not clear which card is updating (§8) | Decided |
| Holder and issuer both back up the content key (§5) | Decided |
| `did:webvh` is the DID method. Alpha DIDs use ML-DSA only; the Ed25519 update-key fallback is available if the draft breaks (§3.4) | Decided (Phase 0 Q8, Phase 3 Q8) |
| Recovery may keep the same DID when an offline recovery key was committed in advance. Required for issuer, policy and root cards, optional for members (§3.5) | Decided (Phase 3 Q1) |
| A community key change does not reliably cut anyone off from community cards. Say so and avoid such changes in alpha (§10.2) | Decided (Phase 3 Q5) |
| No special redaction power. A revoked card stays updatable (staying revoked) by the parties its policy allows, never the holder; harmful content is removed by a clean update then deletion of older versions. The remaining gap is an accepted risk (§14, risk 14) | Decided (Phase 3 Q7 and follow-up) |
| An independent holder keeps the hourly press log checkpoints and the governance records (`press_registry.md §8.1`, §10) | Decided (Phase 3 Q9) |
| Two-part blobs (§4), fetch tokens (§6.3), the freeze flow (§7.2), everything else | Proposed |

### 1.2 What a card is and is not

- **Cards are never transferable.** If a different person takes over a job, they get a new card and the old one is revoked.
- **Cards never contain personal details.** A card verifies one thing about a person, for example "this person is a member of this community", and nothing else. The content part holds only the fields a policy defines, and no policy may define a field that carries personal details.
- **There is no "role card" type.** Cards of any kind (member, issuer, policy, community, app) follow the same rules. Where this document or `plans/private-card-format/design-subcards-open-offers.md` mentions an issuer card, it means an ordinary card whose holder issues others.

---

## 2. How it works

### 2.1 Creating a card

1. The issuer and holder agree and sign, as today. Both sign the card's **version 0 terms**: DID identifier, policy and issuer references, `subcard_epoch`, and `content_commit` (§4.2). That value exists before anything is encrypted, so the order is possible. The holder's device makes the card's key pair, its DID and a recovery key commitment (§3.5).
2. The holder's device makes a content key: 32 bytes from a secure random generator (§13). It encrypts the proof and content parts (§4.2), builds the blob header with the key envelopes for the issuer and for every party the policy names (§4.3), and hashes the blob.
3. It **writes the new keys, the content key and the DID log to the keyring and waits for the wallet service to confirm** (§13), then sends a random press the blob, the DID log, a signed update header (§4.4) and the content key sealed to the reader presses.
4. The reader presses decrypt the card and check it against policy (`press_registry.md §6`). **In alpha there is one press, and it is both readers** (`press_registry.md §6.2`). The others, in beta, check signatures and hashes only.
5. The presses certify the entry as in `press_registry.md §5` and §5.7. Each stores the blobs and the DID log, and records the hashes. A reader press discards the content key and the decrypted card after its check. **No press keeps a content key.**
6. The holder is told the card is live. The issuer collects the content key from the envelope in the blob header (§5): it does not depend on a press having kept anything.

### 2.2 Showing a card

Showing a card means sending one signed **presentation**. It is bound to the person it is shown to, so a verifier cannot pass it on as live proof.

```json
{
  "v": 1,
  "net": "<network id>",
  "holder": "<card id>",
  "sub_obj": "<sub-card object id, or null when the card itself signs>",
  "verifier": "<verifier card id or its origin, as a text string>",
  "nonce": "<verifier's nonce, base64url 16 bytes or more>",
  "purpose": "<text: login | statement | message | ...>",
  "issued_at": "<ISO 8601>",
  "key_hash": "<H('mcp/pres/v1/key', sealed content key bytes)>",
  "statement_hash": "<H of the signed statement>",
  "signature": "<ML-DSA-44 by the card key or the sub-card key, context mcp/pres/v1>"
}
```

- The holder sends the presentation, the signed statement, the DID identifier, and the content key sealed to the verifier's encryption key (randomised sealing, §13). If a card above it has changed its key, the wallet adds that card's current key too (§10.2). If the verifier has no key on file, their request must include one.
- **Verifiers reject** a presentation with the wrong `verifier`, an unknown or reused `nonce`, a wrong `net`, a `key_hash` that does not match the key they received, or an `issued_at` outside their freshness window.
- **A one-way message with no verifier nonce** signs its recipients. It is never accepted as live proof of identity.
- A login is protected in the same way: `auth_response` signs the audience and nonce (`card_login.md`). This presentation extends that protection to every other use.
- Sub-card statements add the checks in the design document §1.9.

### 2.3 Checking a card

1. Look up the DID log at any press. Get the public key and the encrypted card. The presentation's `holder` must equal the card id computed from the DID identifier.
2. Check the presentation (§2.2) and the statement's signature with the public key from the DID log.
3. Compute the **card id** from the DID's identifier (§4.0) and look it up in the registry, following the read rule in `press_registry.md §7`. After a DID move the DID text differs from the one given, so compare the identifier, never the full DID text. Accept only DID hosts listed in the governance record, and reject a name in the path.
4. Hash the blob and check the registry entry's `blob`, and check the DID log's latest `versionId` against the entry's `did_log` value (§4.1). This shows they are the current versions.
5. Unseal the content key and decrypt the proof part. **Inner version rule:** the inner DID identifier, version and `prev` must equal the entry's. A mismatch is a failure. If the latest version's content part is missing, that is a failure too (§6.1).
6. **If the latest version will not open, stop: the card cannot be relied on** (§7.1). Use the ancestor list inside the proof part (§10) to open the policy and issuer cards, applying the inner version rule to each, and check signatures and policy up to a trusted root.
7. Confirm that the card is not marked revoked. Return one of the result codes in §7.1.

The holder may send the encrypted card directly. The verifier then needs only the registry lookup, and no press learns which card was fetched. A card or blob offered by a holder is accepted only after the head check in step 4 against a fresh head (§7.1, `unavailable`).

---

## 3. The DID: `did:webvh`

### 3.1 Why it was ruled out, and what changed

The 2026-12-29 notes ruled out `did:webvh` for two reasons:

| Reason | Now |
|---|---|
| Version 1.0 allows only Ed25519 signatures, so every card would need an extra, non-post-quantum key | A draft version 1.1 adds ML-DSA-44, the signature cards already use. A DID can start on it, with no Ed25519 key |
| It adds a second set of signed documents | Still true, but smaller. The log changes only when keys change, and it replaces address forwards and key rotation statements |

This format removes a third obstacle: publishing the public key no longer exposes the card.

**So it looks possible, and it is the proposed method.** It was built for keys that change over time, and other identity tools can read it. A custom `did:mcard` would need everyone else to write new code.

### 3.2 How it works

`did:webvh:<identifier>:<host>:<path>`

- **The identifier** (the SCID) is a hash of the DID's first log entry, so nobody can swap in a different first key. It never changes, even if the DID moves to another host. **The registry lists cards by the card id (§4.0), a labelled hash of this identifier only,** so moving a DID does not break the link. Everywhere this document says "the DID's identifier" it means the SCID string as it appears in the DID, as UTF-8 text.
- **The log** lists every key the card has had, each change signed under webvh's rules. Old statements can still be checked against the key in use at the time.
- **Next-key commitments.** Each entry commits to the hash of one or more next keys. A thief with the current signing key alone cannot take over the DID. This closes a gap noted in `key_rotation.md §2.3`. **It does not stop a thief who unlocks a wallet**, because the daily next key is normally kept in the same keyring: he gets the current and the next key together and can rotate first. The protection against that is the recovery key (§3.5), which is kept outside the keyring, and the notice rule below.
- **Key change authority (H7).** A DID log entry that changes any of the card's keys needs two things: a signature by the **previous ML-DSA card key** (or by the committed ML-DSA recovery key), and proof that the new key is held (a signature by the new key). A webvh update key alone, whatever its algorithm, is not enough. Presses verify the whole log, that it extends the certified one, and that its identifier hashes to the card id (`press_registry.md §6.3`). The older wording "or by the recovery process" is withdrawn: the only alternative is the committed recovery key.
- **Notice on every key change.** Any change to the DID's keys posts a notice sealed to the **previous** receiving key, collectable with the **previous** signing key for 30 days. The wallet service also alerts the holder's other channels when a card's DID log changes. A thief who rotates therefore cannot silence the owner's warning.
- **A key change is a new registry entry.** The entry's `did_log` field names the latest log version (§4.1), so every key change produces a new entry. A card update that changes no keys repeats the previous log version.
- **Moving.** A DID can move only if it was marked portable when created, so every card must set that. A move has the same power as a key change and is authorised the same way. Verifiers compare by identifier and accept only hosts listed in the governance record (§2.3 step 3).
- **Separate keys per card.** Each card has its own signing, receiving, update and recovery keys, and its own recovery commitment. Sharing a receiving key across cards would link them.

**The registry fixes a known weakness.** webvh warns that a host can serve an old, shortened log. Here the registry entry names the log's latest version, so a verifier can tell. webvh's own witness feature is then not needed. This protects only verifiers that read our registry. **Outside tools have no protection** and can be given a shortened or stale log.

### 3.3 Who hosts it

A webvh DID contains a web address. Proposed: one neutral address for the network, served by the presses. The host for now is `did.membershipcard.io`, with DIDs created portable so it can move to a neutral holder before beta (Phase 0 Q5).

- **Not the community's domain by default.** That would show which community a card belongs to in the DID itself. The path must not contain names either, and verifiers reject DIDs whose path holds a name.
- **Our own verifiers do not depend on it.** They can get the log from any press, or from the holder. Outside tools use the web address, so for them it is a single point of failure.
- **The host sees lookups.** Holders can send the log directly to avoid that. Whoever later owns the domain can log lookups too.
- The host must not offer a list of DIDs, because someone could hash them all and match them to the registry.
- **Allowed hosts.** The governance record lists the hosts a verifier accepts (`press_registry.md §8.1`). A move to another host is accepted only if that host is listed.

### 3.4 What is settled and what is not

- **Version 1.1 is an unfinished draft.** As of 2026-12-30 its ML-DSA rules are in an open proposal, not in the main text, and may change. Version 1.0 is the published one.
- **It works today.** Phase 1 showed (test 15 passes) that an ML-DSA-44-only DID can be created portable, change keys with a next-key commitment, move host with an unchanged identifier, and resolve, using `@interop/did-method-webvh` 5.24.0 with `method: 'did:webvh:1.1'` on Node 24 or later. A plain install on Node 22 silently gets 5.22.1, which has no ML-DSA code. **Pin the version exactly and pass the method** (§13). One library is known to read 1.1 ML-DSA logs; the Rust library (`didwebvh-rs`) was not checked.
- **Alpha uses ML-DSA only for DIDs** (Phase 3 Q8). This narrows the earlier allowance and removes the weakness of H7 in alpha. **The Ed25519 update-key fallback stays available** if the draft breaks. With the fallback, the rule in §3.2 still applies: a key change needs the previous ML-DSA card key or the recovery key, so an Ed25519 key alone can never replace the card key. Outside tools that see only the log still treat the DID as classical-only in that case.
- **Other tools must support 1.1** to read ML-DSA-only DIDs. Many may support only 1.0 today.
- **Size.** One key change is 19.2 KB (8.3 KB compressed) ML-DSA-only, and 6.2 KB (3.6 KB compressed) with the fallback. It is fetched only when keys are looked up.
- **A truncated or forked log is accepted by webvh alone** (test 16). It is caught only by the registry check. That check is required.
- **It does not make cards readable by standard tools.** They could resolve the DID and check signatures by its key, but the card is still our own format.
- **Keep our own verifier as a second check in CI,** reading serialised logs. It rejected valid in-memory logs in one trial (§13).

**If 1.1 stalls:** use the fallback above, or `did:mcard`. The fallback weakens the post-quantum position of outside tools only.

The DID document holds the card's current public key, a separate key for receiving sealed messages, and the address for fetching the encrypted card. It never holds the content key.

### 3.5 Recovery, rotation and the successor link

Phase 3 decisions Q1 and Q4 apply.

**Same-DID recovery with a recovery key.** A did:webvh log can commit to several next keys. One of them is a **recovery key**, committed in the first log entry and in every later entry, and kept **outside the wallet keyring** (a hardware key such as a YubiKey, or paper). A rotation signed by the recovery key alone is accepted by the library and by our verifier (demonstrated in the Phase 3 review). An uncommitted key is refused.

| Card | Recovery key |
|---|---|
| Issuer, policy, community and root cards | **Required.** A card without a committed recovery key is not accepted as an issuer, policy or root |
| Member cards | Optional |

- The holder of the recovery key can take over the DID. **Do not give it to the issuer of a member's card.**
- Recovery by the recovery key keeps the same DID, so every card the issuer issued, and every key envelope sealed to it, stays valid. The recovery key signs the key change, and the entry must also name the new keys (§3.2).
- After any recovery, bump `subcard_epoch` in the same step (design document §1.8, E4) and post the notice in §3.2.
- **Recovery to a new DID is the last resort for a member who has no recovery key.** The new card is a new card. The old one is revoked if its issuer can, and the issuer may link the two (below). Never pass issuer authority to a new DID automatically.
- Losing all keys with no recovery key means a new DID.

**A thief with the current keys.** If a thief rotates first, the owner uses the recovery key to take the DID back. Without one, the DID is lost. This is why the recovery key must not be in the keyring.

**Successor link (Q4).** A revoked card may point to a new active card (§7.3). The link is advice, never proof.

- Only an **issuer-signed** link moves an identity (an account at a login site, for example) to the new card. No waiting period is required.
- The new card must verify fully by itself, have the same issuer and policy, and name the old card.
- A link signed only by the holder is shown as "claimed by the holder" and moves nothing.
- Sub-cards, issuer rights and open offers never follow a link.

---

## 4. Formats

### 4.0 Hash and signature inputs

One table for every hash input. Everything in this document and in `press_registry.md` uses it. If another text disagrees, this table wins.

**The hash function.** `H(label, p1, p2, ...) = SHA3-256( u32be(len(label)) || label || for each part: u32be(len(p)) || p )`. Parts are byte strings. A value written as hex is decoded to bytes before use, and text is UTF-8. Output is 32 bytes, written as lowercase hex in JSON. The labelled, length-prefixed form is the only form: a bare `SHA3-256(x)` is not used for any identifier.

| Value | Definition | Used for |
|---|---|---|
| `scid` | The DID's identifier, as the text between `did:webvh:` and the host, UTF-8 | Input to the card id |
| **card id** (also "card key") | `H("mcp/card/v1/id", scid)` | The registry object id for a card, and the "hash of the DID" wherever older text says so. One id everywhere: the wallet, keyring and Matrix account ids use it too (Phase 0 Q14). It survives a host move |
| `content_commit` | `H("mcp/card/v1/content", salt, canonical content part)` | Signed by the updater. Lets the content be deleted later and the signatures still check |
| `key_commitment` | `H("mcp/blob/v1/commit", K, nonce, blob label)` | Commits the blob to its key. Binds the nonce and label, so two blobs of one card cannot be grouped by it (L1) |
| encryption key | `HKDF-SHA3-256(K, salt = nonce, info = "mcp/blob/v1/enc" ‖ H("mcp/blob/v1/aad", aad))` | The AEAD key. The AAD hash is inside the derivation, so the commitment also covers the AAD (L2) |
| AEAD context (AAD) | `net`, card id, version, blob label, as length-prefixed fields | Both parts are sealed with it, so a blob cannot be moved to another card or version (crypto review H1) |
| `envelopes_hash` | `H("mcp/blob/v1/envs", canonical envelope list)` | Covered by the blob hash. Lets old envelopes be deleted and the entry still check |
| **`blob`** (registry field) | `H("mcp/blob/v1/proof", header core, proof ciphertext)` where the header core contains `envelopes_hash`, nonce and `key_commitment` | The hash of the **proof blob** only (§4.2). It does not cover the content part, so deleting content never breaks it |
| `content_ct_hash` | `H("mcp/blob/v1/content", content header, content ciphertext)` | Inside the encrypted proof part. Lets a press check a content blob it holds |
| `did_log` (registry field) | `H("mcp/registry/v1/did-log", utf8(versionId), blob)` | Names the latest DID log version without showing its counter (M5). Changes with every entry, so a key change looks like any other update. Verifiers recompute it |
| **entry digest** | `H("mcp/registry/v1/entry", RFC 8785 JSON of the entry)` | What presses vote on and what signed headers cover |
| recipient tag | `H("mcp/blob/v1/rcpt", nonce, ss)` where `ss` is the KEM shared secret of that envelope | Identifies an envelope to its recipient without naming it. Derived from the sealed secret, not from the public DID, so stored blobs cannot be grouped by community (M16). The recipient finds its envelope by trying each one; a header holds at most 8 |
| fetch proof | See §6.3 | Downloading the encrypted card |
| signature context | The FIPS 204 context string is the label: `mcp/card/v1/proof`, `mcp/card/v1/update`, `mcp/pres/v1`, and so on | A signature made for one purpose cannot be replayed for another |

**Rules for every signed object.**

- It carries `net` (the network id), a `kind`, and an expiry or a freshness bound. **A restarted network gets a new network id**, so nothing signed for the old one verifies.
- Signed data is checked **as received**: the decrypted or received bytes must equal the canonical form (RFC 8785) of the parsed object; hex and UTF-8 are decoded strictly; unknown fields and duplicate keys are rejected (L3).
- Where two numbers or hashes disagree between this document and the design document or the press spec, this table is the authority.

**Test vectors** (computed with the function above; every implementation must reproduce them):

| Input | Output |
|---|---|
| `H("mcp/card/v1/id", "QmExampleScid0001")` | `ad48c1667073e4602f2e0dc0091e1ef19b5d75bf1c3c5df292e462dd96e55a41` |
| `H("mcp/registry/v1/did-log", "3-QmExampleVersionId", 32 bytes of 0x11)` | `7ca49986972ccb03fd663dd05029a13bc884338e95a51afe973116aa4701b4b6` |
| `H("mcp/blob/v1/commit", 32 bytes of 0x01, 24 bytes of 0x02, "proof")` | `5c97a91197896f8f087e90e926a7b5a2a6e05dae7911f1a4004d0bc739190567` |

The full set of vectors, including the envelope and the AEAD, is an implementation requirement (§13).

### 4.1 Registry entry

```json
{
  "kind":    "card",
  "net":     "<network id>",
  "obj":     "<card id>",
  "version": 3,
  "blob":    "<hash of the proof blob (§4.0)>",
  "did_log": "<H(label, DID log versionId, blob), §4.0>",
  "prev":    "<entry digest of version 2; 32 zero bytes at version 0>"
}
```

- `kind` names the object type (`card`, `subcard`, `offer`), because the press network also holds other object kinds with their own entry shapes (design document §1.3, §2.5). `obj` is the object id; for a card it is the card id. The earlier field name `card` is retired.
- The entry holds **no key envelope and no time**. Envelopes are in the blob header (§4.3). The time is the certificate's (`press_registry.md §5.7`).
- **The press certificate covers this entry.** Entries are append-only. **Nothing in an entry shows whether the card is revoked or whether its keys changed.**

### 4.2 The encrypted card

Each version is stored as two blobs, both encrypted with the content key and both committing to it (§4.0):

- **Proof blob.** Its encrypted body is the **proof part**: the DID identifier, version, `prev`, network id, policy and issuer references, dates, **whether the card is revoked and from when**, `subcard_epoch` (design document §1.8), an optional `successor` pointer (§7.3), an optional `replaces` link (§7.3), the update code, all signatures, the **ancestor list** (§10.1), `content_commit`, and `content_ct_hash`. It holds no free text and no personal details: a policy reference, a DID or a number, never prose. The proof blob also carries the blob header with the key envelopes (§4.3).
- **Content blob.** Its encrypted body is the **content part**: the card's fields, any notes, and the salt. It can be deleted later (§6).

**Three hashes, three jobs.**

| Hash | Covers | Lives in | Used by |
|---|---|---|---|
| `blob` | Proof blob: header core and proof ciphertext | The registry entry | Everyone. Certified |
| `content_ct_hash` | Content blob | The encrypted proof part | A press holding the content blob |
| `content_commit` | Plain content and salt | The encrypted proof part, **inside the signed body** | Signatures. Survives re-encryption and deletion |

**What is signed.** Each version's proof body (everything above except `content_ct_hash`, which is a storage detail) is signed by the updater and, where the policy requires, by the issuer. Each signature covers the DID identifier, `net`, version and `prev`, so it is good for one place in the history only (crypto review H1). A signature is not carried forward from an earlier version. Because the signatures cover `content_commit` and not the encrypted content, **a content key change re-encrypts without invalidating anything**: only `content_ct_hash`, `blob` and the envelopes change.

**Why hash the encrypted form?** Encryption uses a random nonce, so nobody can guess a card's contents and test the guess against the registry. Presses can also confirm that a blob matches without being able to read it.

**The encryption commits to its key.** With plain AES-GCM, someone who controls the keys can craft one blob that opens as two different cards under two keys. The scheme must rule this out. The commitment sits **outside** the encrypted body, in the header, and is covered by `blob` (and by `content_ct_hash` for the content blob). A commitment inside the plaintext would not work, because each key would decrypt its own commitment. Every key envelope must open to the same key as the commitment.

**Padding.** The content part is padded to size steps, so a press cannot see that a note was added from a changed length (§13).

### 4.3 The blob header and key envelopes

```
header:   ver | label ("proof" or "content") | nonce (24 bytes) | key_commitment | envelopes_hash
envelopes (proof blob only): [ { "tag": "<recipient tag>", "sealed": "<hybrid sealing of K>" } ]
```

- **Envelopes live here, not in the registry entry** (David, 2026-12-30). The entry stays hash-only. `blob` covers `envelopes_hash`, so envelopes are still certified. Readers check that the issuer's envelope opens to the new key and matches `key_commitment`.
- **Who gets an envelope.** The issuer, every party the policy names for updates or deletion, and each auditor. Envelopes are sealed to the recipient's **current** receiving key, taken from the recipient's certified DID log, never from the holder's say-so. A key change seals the new key to designated parties only (§5).
- **Sealing.** ML-KEM-768 with X25519 in a hybrid (X-Wing when its construction is final, with the context bound as now). **Certified envelopes in a header are deterministic**, so a reader can recompute and check them; this is safe only for a random 256-bit `K`. **Every other use is randomised** (showing a card, §2.2).
- **Deleting envelopes.** Deleting a version's content never touches the envelopes. The envelopes of old versions may be deleted at the holder's or issuer's request once the key has changed, because `envelopes_hash` still checks. Envelopes of the latest version are never deleted.
- **Rotation.** Receiving keys are rotated, and old ones destroyed after collection (§13). A leaked old receiving key plus a stored old blob should open as little as possible.
- **Header-only fetch.** `GET /v1/card/{card id}/header` returns only the header. The tags are opaque and the envelopes are sealed, so it reveals nothing useful. It is rate limited and asks for a challenge signature by any DID key only to count requests (design document §1.11).

### 4.4 The update header

The person making an update signs a small header, over the canonical form of:

`{ net, kind, entry_digest, updater card id, updater key versionId, update_kind, expires_at }`

- `entry_digest` already covers the card id, version, `prev`, `blob` and `did_log`, so the header cannot be applied to another card, version or network. `expires_at` stops a press from holding a lost update and publishing it later when the head has not moved.
- `updater card id` and `updater key versionId` tell a press which DID log and which key to check. When the issuer is the updater this is the issuer's DID, not the card's. **For an update that itself changes DID keys, the previous ML-DSA card key (or the recovery key) signs** (§3.2); the header names that key.
- The header has no separate time. The time is the certificate's.
- Every press can check the header. Whether the updater is **allowed** to make the update depends on the policy, so only the reader presses check that.

### 4.5 The certificate

The registry entry is certified by the presses (`press_registry.md §5.7` gives the schema). In this document a certificate is "the signed proof that enough presses committed to this entry digest, with the time the network gave it". It replaces the press signature that cards carry today.

### 4.6 Blob and DID log limits

Blob size, version count, DID log length and update rates are capped (`press_registry.md §10.2`). A cap on DID log length never blocks an emergency key change: room is reserved for it.

---

## 5. Updates by someone else

**The holder and the issuer both keep the content key, and both include it in their encrypted backups.** If one loses it, the other can supply it.

A holder must not be able to change the key and keep it from the issuer, which would block revocation. So **every version carries an envelope for the issuer in its blob header** (§4.3), built on the updater's device. The reader presses check that the issuer's envelope opens to the key that the blob's `key_commitment` commits to, and that the issuer's key used is the one in the issuer's certified DID log. A version without a valid issuer envelope is refused. **No press keeps the key or seals it later:** presses never hold a content key beyond one check. The issuer collects the key by reading the header, or from the `card_issued` and key-change notices (design document §1.11).

An issuer who updates or annotates a card uses the same content key and signs with **their own** private key.

Anyone who has the content key could encrypt a fake version. It would do nothing: without a valid signature from someone the policy allows, the readers refuse it and it never reaches the registry. Replaying an old signed proof as a new version is refused too, because the signature covers the version and `prev` and the inner version rule applies (§2.3).

**A holder can still outrun an issuer by changing the key on every update.** The issuer collects key K7, but by the time it acts the card is at K8. §7.2 handles this with a freeze, so a revocation does not depend on winning a race.

**Lost ties.** An update is built and encrypted against a specific prior version. If it loses to a competing one, the updater's device must rebuild it. Revocations avoid this problem (§7.2).

---

## 6. Keeping and deleting

### 6.1 Deleting a version

Suppose someone adds personal information to a card to dox another person.

1. **Publish a clean version.** Each version carries the card's full current state, so harmful content may have been copied forward. **The latest version of a card can never be deleted** (Phase 0 Q15). Deletion never stands in for revocation or for a clean update.
2. **Issue a signed deletion order** naming every older version that contains it (below).
3. **Every press deletes** the content part of those versions, including caches, the off-site journal and backups, by a deadline counted from the order's certificate time (proposed: 7 days for live copies, 30 for backups), and signs a receipt `{order digest, versions, deleted_at}`.
4. **The registry keeps the hashes,** so the history still shows that those versions existed and were removed.

The proof blob stays, so issuer and holder signatures still check. If harmful text is in the proof blob, for example in a DID or a policy reference, it needs a different fix. No free text is allowed there (§4.2).

**The deletion order.** A deletion order is its own object kind, certified like an update:

```json
{ "v": 1, "net": "<network id>", "kind": "deletion",
  "card": "<card id>", "versions": [0, 2], "order_id": "<random 16 bytes>",
  "requester": "<card id>", "key_ref": "<versionId>", "reason": "<code from a fixed list>",
  "expires_at": "<ISO 8601>", "signature": "<ML-DSA-44, context mcp/deletion/v1/order>" }
```

- The reader presses check the order against the card's **current** policy (§6.2) and refuse it if any named version is the **latest** (`DELETION_LATEST_VERSION`), if the card does not have that version, or if the requester's key is not current. Orders mixing allowed and refused versions are refused whole, and the result names the reason.
- **Presses stop serving content only once the order is certified.** A bogus order that fails the reader check therefore cannot make any press hide real content.
- The order is a public entry (`kind: "deletion"`, object id `H("mcp/deletion/v1/obj", card id, order_id)`). A scanner who already knows a card id can compute which orders exist for it. This is accepted.
- A card's **sub-card or offer object** can never be named in a deletion order (`DELETION_TARGET_INVALID`). A revoked open offer's package is the one stated exception, in the design document §2.6.

**Verifier result states for content (crypto review H2).** A content part is `present`, `deleted` (only with a certified order for that version, and only when that version is not the latest), or `missing`. **On the latest version, `missing` is a failure**, never "deleted". A holder who shows a card directly cannot strip a note by leaving the content part out.

**Deleting a policy version.** Cards issued under it can no longer be fully checked. A verifier then returns `issuance_policy_unavailable`, never plain `valid`. A policy deletion keeps the rule fields and deletes only text wherever possible, requires a signed reason, and warns how many cards depend on it where the community knows. The weaker check rests on the press alone in alpha (§14).

**No special redaction power.** Nobody can replace a latest version outside the normal update rules (Phase 3 Q7, it could be abused). Removing content from a card, revoked or not, is a normal update by a party the policy allows, followed by deletion orders for older versions. The remaining gap is a card whose policy names nobody but a hostile holder to update it (§14, risk 14).

**Note on "update code".** The update code is the numeric code in the proof part naming the kind of update (`update_codes.md`). It always stays, so verifiers can see that a note once existed.

### 6.2 Who can order a deletion

The card's policy says, in a new field, `deletion_permissions`. It works like `revocation_permissions`: a rule about which cards the requester must hold. A community could name the holder, the issuer or a moderator role (a moderator is a holder of an ordinary card with that standing, not a separate card type). Requiring several people to agree would need a new kind of rule, because today's rules look at one requester at a time.

- **Checked like an update.** The reader presses check the order against the community's **current** policy, so a community can fix a bad rule for cards it has already issued.
- **Policy cards** follow the policy above them.
- **The person harmed may have no standing.** Someone doxxed on another person's card must ask whoever the policy names. Policies should say how to reach them.
- **Deleting is not hiding.** The order, who signed it, the version numbers and each version's update code all stay. A holder can remove the text of a negative note, but not the fact that one was added.
- **Whoever holds deletion permission needs an envelope** in the blob header (§4.3), so they can open the card to find what to delete.

**The unit of deletion is a version's whole content part.** A single note cannot be deleted alone. The content part records, per field, which card wrote it (`authors`).

**If a policy does not say** (proposed): the issuer can delete any version. The holder can delete only a version whose content part holds **no field written by anyone else**. A version that carries forward an issuer's note can therefore be deleted by the issuer only. This closes the route by which a holder could delete a version they authored and so remove an earlier negative note. Letting holders delete everything would let them remove criticism of themselves.

**Out of scope:** cases where the people a policy names are the ones causing the harm. These are handled separately (David, 2026-12-30).

### 6.3 Stray copies

| Someone kept | Can they read it? |
|---|---|
| The encrypted blob, no content key | No. But if they ever get the card's content key, yes |
| The blob and the content key | Yes. Deletion cannot undo this |
| The decrypted card | Yes. No system prevents this |

To make the first case rare, **presses do not hand blobs to everyone who knows a DID.** A **fetch proof** is required (Phase 0 Q11), and blobs are served by card id only, never by blob hash, so a scanner cannot download every blob.

- **Derivation.** The device derives a signing key pair from the content key: `fetch seed = HKDF-SHA3-256(K, info = "mcp/fetch/v1/seed")` seeds an ML-DSA-44 key pair. The public key is carried in the update request, and the reader presses check that it is the one derived from `K` (readers recompute what is registered). **Every press stores the public key**, so a press added later can check proofs too (M15).
- **Use.** To fetch, the verifier's software signs `{press id, card id, time, nonce}` with the derived key and sends it in a header, never in a URL or a log. The press checks the signature, the time window and that the nonce is new. A proof for one press is useless at another, and a replayed proof expires.
- The press cannot work out the content key from the public key.
- Someone with only the DID can still get the DID log (public keys) and check signatures. They just cannot download the encrypted card.
- A key change sends a new public key in the same update.

This limits casual copying. It does not stop a dishonest press from leaking its blobs, and a request log at a press can show who fetched.

### 6.4 Why not a key per version?

With a key per version, locked by a longer-lived read key, destroying one key would make every stray copy of that version unreadable. But anyone with the read key could already have saved the version key. It helps only if blobs spread more widely than version keys, as they would on IPFS. Since presses host the blobs and can delete them, it adds complexity for little gain.

**What is given up:** a stray blob stays readable by anyone who has, or later gets, the content key.

### 6.5 Cutting off past viewers

Choose a new content key with the next update and send it, sealed, to those who should keep access, as new envelopes in the blob header (§4.3). Others:

- can see that the card changed, and are told they no longer have access, so they cannot rely on it (§7.1)
- are not told whether it was later revoked
- cannot read new versions
- can still read versions they had the key for, if they saved them or if presses still host them

Old versions are not re-encrypted. To close them off as well, delete them.

**This works for the card itself, not for the cards above it.** Changing a member's own content key cuts off whoever should not see that card. Changing a community's or issuer's key does **not** reliably exclude anyone from the community cards, because the next member shown a card carries the community's current key (§10.2).

**Two kinds of key change.** A *routine* change goes to the same parties as before. An *exclusion* change goes to designated parties only. Which one it is, is the updater's statement inside the update, never inferred.

---

## 7. Revocation

Revocation and its effective date are inside the encrypted card. The registry shows only that an unknown card got a new version, the same as for any update.

### 7.1 If you can't read it, don't trust it

A verifier always checks the **latest** version. Software returns exactly one of these results (Phase 3 M9), keeps them apart, and shows them plainly:

| Result | Meaning | What the person sees |
|---|---|---|
| `valid` | Opens, not revoked, checked against a **fresh head** | Valid |
| `revoked` | Opens, revoked | Revoked, from this date (and the certificate time, §7.2) |
| `unreadable` | The latest version does not open, or access was refused and the head changed | **"You no longer have access to this card. Don't rely on it. Ask the holder to share it again."** |
| `not_latest` | The version offered is not the head | The card was updated; ask for the current one |
| `unavailable` | The registry or presses could not be reached, or no fresh head could be had | "Could not confirm. Don't rely on it yet" |
| `content_missing` | The latest version's content part is missing (§6.1) | Don't rely on it |
| `issuance_policy_unavailable` | The policy version it was issued under was deleted (§6.1) | Valid by signatures only; weaker check |
| `GOVERNANCE_EXPIRED` | The governing record has expired (`press_registry.md §8.5`) | Do not treat as valid; only trust-reducing results are final |

So if a card's content key is changed and the card is then revoked, someone with the old key is not told about the revocation, but is told to stop relying on the card. That is the safe result. If the holder shares it again, the new key shows the revocation.

**Rules that keep this right**

- Software never falls back to the last version it could read, and never returns cached data as current. Cached data carries its `as_of` time.
- A refused fetch proof together with a changed head is `unreadable`, never "network error".
- A blob supplied by a holder is accepted only against a fresh head (§2.3). A holder's old blob without a current head is `not_latest` or `unavailable`.
- The verifier remembers the highest version it has seen per card and rejects a lower one.
- A site that keeps a login session re-checks the card within the session's `max_age` and ends the session when access ends.
- It must not guess why access ended, because a key change is not a sign of wrongdoing.

**Revoked stays revoked.** Once a card is revoked, every later version stays marked revoked, and presses and verifiers refuse any update that clears it (`REVOKED_FINAL`). A revoked card stays updatable by the parties its policy allows to update it, except the holder, who can no longer update it (David, Phase 3 follow-up). Every such update must keep the card revoked, and its issuer and policy are checked as for any update. This is how harmful content is removed from a revoked card: publish a clean version that is still marked revoked, then delete older versions with deletion orders (§6.1). The latest version is never deletable. A revoked card never becomes active again; a new card is a new card (§7.3).

### 7.2 Getting a revocation published: the freeze flow

This is about the step **before** any verifier is involved. A revocation is a new version of the card, and presses accept only one new version at a time. If the holder changes the content key in every update, the issuer's key could be one step behind forever: the issuer collects key K7 but the card is already at K8. **Presses never keep a content key**, so the press cannot build the revoked version itself (it would have to read and re-encrypt the card, and keep what it read). The fix is to stop the card moving, then let the issuer's own device finish.

1. **The order.** The issuer's device signs a **revocation order** that names the card and a **certified version V that the issuer can open**, and carries the content key for V sealed to the reader presses, plus the ancestor keys needed to check policy. It also carries an order id, the network id and an expiry, bound to the card (`kind: "revocation-order"`, context `mcp/revocation/v1/order`).
2. **Authority check.** The reader presses open version V with the sealed key and check that the signer is the card's issuer (an issuer never changes) and that the **current** policy's `revocation_permissions` allow it. They discard the key.
3. **The freeze.** A valid order **freezes** the card in the same transaction. While frozen the press accepts **no ordinary update and no key change** (`CARD_FROZEN`). The press keeps only the freeze and the order. **It keeps no key.** Nothing is added to the registry entries, certificates or public logs; the freeze is private to the presses. The holder is told by a notice (`card_frozen`, design document §1.11).
4. **The issuer gets the current key.** The issuer fetches the frozen head's header, opens its issuer envelope (§4.3, which every version has) and gets the current content key.
5. **The issuer's device builds the revoked version.** It builds it on the frozen head, signs it and sends it as an ordinary update from the issuer. **The press writes nothing into the card.** When the revoked version is certified the freeze ends, because the card is revoked and final.
6. **Length.** The freeze lasts **7 days, and can be renewed** by a new order from the issuer. It cannot be replaced or shortened by another order. `[pending owner: Q6]` The length (7 days, renewable) is the reviewer's proposal; the owner has not answered.
7. **An offline issuer** has to come back once, to finish steps 4 and 5. A holder cannot use that gap: a person allowed to freeze is already allowed to revoke, so the freeze adds no new power.

Presses taking part can infer that an order is a revocation. That must not appear in the certificates or public logs. In alpha, with one press, the order is checked and the freeze recorded in one transaction. In beta the order goes to every press (the key inside it is sealed to the readers only), and every press refuses ordinary updates to the card while the freeze stands (`press_registry.md §5.4`).

**Dates.** The revocation date inside the card is stated by the issuer and can be backdated. Verifiers show **both** the stated date and the certificate time (L8).

**Beta.** Each press that saw a revocation keeps a private final flag for that card and refuses anything but a deletion order. Issuer wallets watch the entries of cards they revoked. A verifier may run a full-history check over the proof parts (M2).

### 7.3 After revocation: the successor link

A revoked card never reactivates. It may carry a **pointer** to a new active card. Rules (Phase 0 Q2, Phase 3 Q4):

- The pointer is advice, never proof. The new card must verify fully by itself, have the **same issuer and policy**, and **name the old card** (`replaces`, in the new card's proof part).
- **Only an issuer-signed link moves an identity.** The link is `{net, old card id, new card id, old version, issuer key_ref}` signed with the issuer's key, context `mcp/card/v1/successor`. The new card's proof part carries it, so the issuer can sign after the old card was revoked. No waiting period is required.
- A link signed only by the holder is shown as **"claimed by the holder"** and moves nothing.
- Sub-cards, issuer rights and open offers never follow a link. They are registered fresh on the new card.

---

## 8. What each party can see

| Who | Sees |
|---|---|
| Someone scanning the registry | Hashed entries, and when and how often each changes. No DIDs, no contents, no key envelopes, and no sign of which are revoked or which changed keys (`did_log` is a hash that changes with every entry). Deletion orders are public entries (§6.1) |
| Someone who knows a DID | When that card changes, and its public keys. Not its contents or whether it is revoked |
| Someone with an older content key | The above, plus any old versions they kept. They are told not to rely on the card |
| Someone shown the card | The card, its future versions until the key changes, and its status. Also its policy and every card above it (§10). **They can link the person across sites by the DID.** If they keep the content key they can read later versions and all ancestors until the keys change |
| A verifier or login site | The same as "someone shown the card", plus the presentation (§2.2). It cannot pass the presentation on as live proof |
| Relays and logs between them | A DID at most. Sizes, timing and route ids |
| Presses that did not read it | The DID log, the public key, who signed updates, and lookups. Not its contents |
| Presses that read it for a policy check | The card **and every ancestor card** (policy, issuer, community). See below |
| Every press, for a freeze | That a revocation order exists for a card (§7.2). Not the content |
| The hosting provider and its account holder | Everything the press can see: it runs the code and holds the press keys |
| The wallet service | Which cards share one wallet account, device and card links. It cannot read the keyring or forge a manifest |
| Former viewer | Versions they had keys for; when the card changes; the device list until the key changes |

**In alpha one person may run the press, wallet service, relay, DID host, off-site store and committee.** The separations in the table then do not exist. Communities must be told this as one fact (§14).

**One key opens every version, so reader presses gain lasting access.** Each update goes to the readers (alpha: the one press). In beta, two presses read each update, one of them chosen by rule, so after ten updates nearly every press has held the key at some point. Presses must discard it after each check, but nobody can prove that they did. A reader also receives the keys of every ancestor card the update needs (policy, issuer, community), so the lasting access extends to those cards too. Changing the content key resets it for that card; for an ancestor it takes a key change of that card (§10.2). Today's design has the same exposure, because a press reads each card it updates. Using new readers each time is the chosen approach (David, 2026-12-30), so no pair has lasting control over a card.

**Update frequency.** Scanners cannot tell which card is updating. Someone who knows a card's DID can, because they can compute its card id. This is accepted (Phase 3 risk 13). If it were not, the registry could list cards by a hash that also uses a secret inside the card, so only people shown the card could find its entries.

**Timing.** On a quiet registry, activity can be linked by timing: a new card certified while an offer was open is a candidate member of that offer's community (design document §2.8).

---

## 9. Effect on the rest of the specs

`press_registry.md` (version 0.4) reflects this format. Version numbers: this document and `press_registry.md` are both 0.4.

**Sub-cards and open offers are designed** in `plans/private-card-format/design-subcards-open-offers.md` (revision 3, authoritative for both). In short:

- A **sub-card** is a signed document plus a one-way registry entry. It has no DID, no blob, no content key and no directory in the primary card. The primary card holds only `subcard_epoch` (a number the holder can raise to invalidate all older sub-cards).
- An **open offer** is a signed core and details inside an encrypted package opened by a link key, plus one public registry object that shows only existence, state, epoch and blob hash. Counters are private to the press. A claim writes only the new card's entry.
- Neither is a card, and neither follows a successor link (§7.3).

Still to change if adopted: ADR-006, `object_specs/ipfs_card.md`, `protocol-objects.md` §1 to §5, `key_rotation.md`, messaging and login. They all assume that the public key opens the card. The full list is in the design document §3.2 (Phase 4).

---

## 10. The chain of trust

Checking a card means also reading its policy, the issuer's card, and so on up to a trusted root. Those cards are private too, so whoever is shown a card needs their content keys as well.

### 10.1 How the keys are shared

Each version of a card carries an **ancestor list** inside its encrypted proof part, **inside the signed proof body** (crypto review M2). It is not a separate object and it has no signature of its own. For each card needed to reach the root it gives the card id, the version relied on, that version's `blob` hash, and its content key.

- **The holder still sends one key.** It opens their card, and the card holds the keys to the rest.
- **The list is signed** along with the rest of the card. A swapped key or version fails the signature or the hash check.
- **Every reader and verifier checks each ancestor in three steps:** fetch its entry and check that `blob` matches the ancestor list; check that the listed key opens it (and matches its `key_commitment`); check that its inner DID identifier, version and `prev` equal the entry's (the inner version rule). A list taken from another card by the same signer fails, because it is inside this card's signed body.
- The reader presses open the chain the same way.
- Ancestor keys come only from that ancestor's **current** key envelope, never from a holder's say-so.

This matches today's `ancestry_pubkeys`, which gives the same access using public keys.

### 10.2 When a community changes its key

**Plainly: changing a community's key does not reliably cut anyone off from community cards** (Phase 3 Q5, M1). A person cut off from the community card gets the new key from the next member they meet, because every member who shows a card includes the community's current key. Changing the key hides only later versions from people who never see the new key. Exclusion works for a **member's own card** (§6.5), not for ancestor cards.

It also causes an outage. While members' wallets have not collected the new key, every member is unverifiable. Anyone who holds the community's keys can cause that on purpose.

**Decision: avoid community, policy and issuer key changes in alpha.** Treat them as routine or emergency only, and make them in two steps: deliver the new key to members first, then publish the version that uses it. Issuers must back up their list of issued cards, because nothing else can produce it.

Two different questions need two different versions of the community's card:

| Question | Version needed | Key |
|---|---|---|
| Did this card follow the policy when it was issued? | The policy in force **at issuance** (`card_protocol_spec.md`, "Policy compliance is always anchored to `policy_id`") | In the member's card already |
| Is the community or issuer card still good **today**? | The **latest** version | The current key |

So after a community changes its key, members need the new one, or people they meet will be told the community's status cannot be confirmed.

1. The community's device seals the new key to each card it issued, as a notice in each member's mailbox (design document §1.11, queue `keys`). The copies wait with the presses until collected. Nothing is added to the registry entries.
2. Each member's wallet collects it automatically.
3. The wallet includes the current key whenever it shows the card. The member's card does not need reissuing.
4. An issuer further down the chain passes the new key on to the cards it issued in the same way.

A member whose wallet has not collected the new key cannot fully prove their card until it does. The same key is needed to update a card, because updates are checked against the current policy. Open offers carry stale ancestor keys after such a change; the issuer rotates them (design document §2.6).

This makes changing a community's key a real event for everyone below it. It should be rare.

### 10.3 What this means for communities

- **Community cards are private from the public, not from people its members meet.** Everyone shown a member's card can read the community's policy and every card above it. Changing the key hides only later versions, and does not exclude people (§10.2).
- **An issuer's own card is exposed the same way.** Like every card it holds no personal details (it verifies one thing: that the holder has this standing in the community), so exposure reveals that, and the issuer's DID. A new person taking over the work gets a new card; cards are never transferred, and the old one is revoked.
- **A policy version cannot be deleted without cost.** Cards issued under it could no longer be fully checked, and verifiers return `issuance_policy_unavailable` (§6.1). Such a deletion should warn how many cards depend on it, where the community knows.
- **The app-certification branch is public by design** (Phase 2 Q3). Its DIDs and content keys are published through the governance record's app list (`press_registry.md §8.1`), with no exception in the registry.
- **Cards get slightly larger,** by roughly 200 bytes for each ancestor.

### 10.4 Alternatives not chosen

- **Making community and policy cards public.** Simpler and closer to standard tools, but ruled out: they should not be public (David, 2026-12-30).
- **A press-certified summary of the chain.** Ancestors would stay hidden from verifiers, but verifiers would have to trust the presses for it. It could be offered later to communities that need more privacy.

---

## 11. Open questions

Most questions were answered between 2026-12-30 and 2026-12-31 (§1.1). Closed: fetch proof required (Q11); DID host for now (Q5); the update-frequency exposure is accepted (§8); a revoked card never reactivates (§7); sub-cards and open offers are designed (§9). Remaining:

1. **`[pending owner: Q2]` Committee keys.** Replace the single committee key and its copy with a 2-of-3 committee on separate hardware keys, at least one held by a second person, from the first real governance record (`press_registry.md §8.1`). The reviewer recommends yes. If the owner keeps one key, each record must commit to a different offline successor key that is required for committee changes.
2. **`[pending owner: Q6]` Freeze length.** May a valid revocation order freeze a card for 7 days, renewable, while the issuer finishes (§7.2)? The reviewer recommends yes.
3. **DID method.** Is it acceptable to depend on a draft of `did:webvh`, and to wait for it to be final before real use? Alpha uses ML-DSA only with the Ed25519 fallback (§3.4). One library is known to read 1.1.
4. **Header-only fetch.** The rule for serving a header to a recipient who has lost the notice is in §4.3; whether it needs a stricter check is a Phase 4 choice.
5. **Who holds the independent copy** of the hourly checkpoints and governance records (`press_registry.md §8.1`, §10): a second trusted person or a community (Phase 3 Q9 requires one; the person is not named yet).

---

## 12. Tests to add to the prototype

**Numbering.** Tests 1 to 18 are below. **Tests 19 to 84 are in `plans/private-card-format/design-subcards-open-offers.md` §3.3** (sub-cards, open offers, and the review fixes of revision 2). **Tests 85 onward are new in version 0.4** and cover the Phase 3 security review. Press-network rules have their tests here as well (marked PR) so that the numbering stays in one place; `press_registry.md §11` lists the scenario tests for voting.

1. Scanning the full registry reveals no DID and no link to a stored card.
2. A person with only the DID can check a signature but cannot read the card.
3. Showing a card through a logging relay leaks no content key.
4. An old version shown after an update or a revocation is detected.
5. A blob built to open as two different cards is rejected.
6. After a deletion order, no press serves the content, and the card's current version still checks.
7. After a content key change, a past viewer is told they no longer have access and must not rely on the card, whether or not it was then revoked. The software never falls back to an older version.
8. A revocation succeeds while the holder is submitting updates continuously (see 101).
9. A press that is not a reader can check a signature but not decrypt.
10. A verifier given one content key can check a card all the way to the root.
11. After a community changes its key, a member whose wallet has collected the new key can prove and update their card without reissuing. One whose wallet has not gets "community status cannot be confirmed".
12. A card with an altered ancestor key or version is rejected.
13. From the registry and public logs, a revocation cannot be told apart from an ordinary update.
14. After a holder changes the content key, the issuer can still get it and revoke.
15. A `did:webvh` 1.1 DID using only ML-DSA-44 can be created, change keys with a next-key commitment, move host and resolve. (Passes in Phase 1.)
16. A shortened DID log is detected using the registry.
17. A deletion order from someone the policy does not allow is refused.
18. After a holder deletes a negative note they are allowed to delete, verifiers still see that one existed.

**Tests 19 to 84:** see the design document §3.3.

**New in 0.4 (Phase 3 security review)**

*Formats and crypto*

85. (§4.0) The three test vectors reproduce byte for byte; an id built with a bare `SHA3-256` instead of the labelled `H` is rejected; the card id uses the identifier only, not the DID text.
86. (crypto H1) A signed proof moved to another card or version, or re-encrypted as a newer version, is rejected: the signature covers the version and `prev`, and the AAD binds net, card id, version and label.
87. (crypto H2) The latest version's missing content part is a failure; `deleted` is returned only with a certified order for a non-latest version; a content part that is the text "deleted" is a different result.
88. (crypto M1) A content key change leaves every signature valid and changes only `content_ct_hash`, `blob` and the envelopes. The issuer's creation signature is made before encryption.
89. (crypto M2) The ancestor list is inside the signed body: a list grafted from another card fails; an ancestor whose blob hash, key or inner DID and version does not match is rejected; no plaintext copy of the keys exists.
90. (§4.3) The registry entry contains no envelope; the blob hash covers `envelopes_hash`; deleting an old version's envelopes keeps its entry valid; the latest version's envelopes cannot be deleted; an issuer envelope that opens to a different key than the commitment is refused.
91. (L1, L2) The commitment differs between the proof blob and the content blob and between versions; one blob cannot open under two different AADs.
92. (M16) Two blobs for the same recipient carry different tags; the recipient finds its envelope by trial opening; a holder of stored blobs and a community's DID cannot group them.
93. (M5) `did_log` is a hash that recomputes from the log's versionId and the blob; a scan cannot count a card's key changes; a key change looks like any other update.
94. (M4, M15) A fetch proof works at one press for one card for a short time; a replayed proof, a proof for another press, and a proof sent in a URL are refused; a press added later can check proofs; a registered public key that does not derive from the content key is refused.
95. (L3) A signed object with a duplicate key, an unknown field, a non-canonical form, invalid hex or invalid UTF-8 is rejected.
96. (L4) Envelopes in certified headers are deterministic and checked by readers; every envelope made for showing a card is randomised (two shows of one card differ); a content key not from a secure generator is refused where checkable.

*DID keys, recovery and notices*

97. (H7) A key change signed only by a webvh update key (Ed25519 fallback included) is refused; it needs the previous ML-DSA card key or the committed recovery key; the "recovery process" exception is absent; a log that does not extend the certified one, or whose identifier does not hash to the card id, is refused.
98. (H1, Q1) A rotation by the committed recovery key keeps the same DID: every card the issuer issued and every envelope sealed to it stays valid; an uncommitted key is refused; an issuer, policy or root card without a committed recovery key is not accepted.
99. (H6) A key change posts a notice sealed to the previous receiving key and collectable with the previous signing key for 30 days; when a thief rotates first, the owner sees the notice and takes the DID back with the recovery key; the recovery key is not in the keyring backup.
100. (H6) The wallet writes new keys and the content key to the keyring and gets confirmation before it submits a rotation or a content key change. (Implementation test.)
101. (H4, test 8) A revocation succeeds when the holder changes the content key in every update: the order names a certified version V; the freeze refuses ordinary updates and key changes; the press store holds no content key; the issuer opens the head's envelope, builds and sends the revoked version; the freeze ends.
102. (H4) A second order cannot replace or shorten a freeze; a renewal by the issuer extends it; an order with zero lifetime, another network id, or another card cancels nothing; the holder gets a `card_frozen` notice. `[pending owner: Q6]` The 7-day length.
103. (M2, L8) A version that clears `revoked` is refused (`REVOKED_FINAL`); a revoked card can still receive an update from a party its policy allows (not the holder) as long as it stays revoked, and then older versions can be deleted; verifiers show both the stated revocation date and the certificate time.
104. (Q7, M3) No special redaction path exists: an update by a party the policy does not allow is refused even on a revoked card; a deletion order naming the latest version is refused (`DELETION_LATEST_VERSION`).

*Presentation, results and links*

105. (H5) A presentation shown to one verifier and forwarded to another fails (wrong `verifier`); a reused or unknown nonce, a `key_hash` that does not match, or a stale `issued_at` is refused; a one-way message with no nonce is not accepted as live proof.
106. (H3, Q4) An issuer-signed link moves an account to a new card with no waiting period; a holder-only link is shown as "claimed by the holder" and moves nothing; the new card must verify by itself with the same issuer and policy and name the old card; sub-cards, issuer rights and offers do not follow.
107. (M9) Verifiers return the eight results of §7.1 and no others; a cached card is never returned as current; a refused fetch proof plus a changed head is `unreadable`; the highest version seen per card is remembered; a long login session is re-checked.
108. (L2) A DID that moved host verifies by identifier; a host not in the governance record is refused; a name in the path is rejected.
109. (L3) No two cards share a receiving, update or recovery key or a recovery commitment.
110. (§1.2) A card with a field that carries personal details, or free text in the proof part, is rejected by the readers; there is no role-card type and no transfer operation.
111. (M1, Q5) After a community key change, a person cut off from the community card still obtains the new key from the next member; the two-step delivery works; alpha policy forbids such changes.

*Deletion*

112. (§6.1) Presses stop serving content only after the deletion order is certified; a bogus order that fails the reader check hides nothing; an order mixing allowed and refused versions is refused whole; each press returns a receipt; the order reaches the journal and backups within the deadlines.
113. (§6.2) A holder cannot delete a version whose content part holds a field written by another card; the issuer can.
114. (M13) A card issued under a deleted policy version returns `issuance_policy_unavailable`, never `valid`; the deletion needed a signed reason.

*Press network (PR)*

115. (PR §6.2) With one press the reader set is that press alone; with `n >= 2` the two-pass vote runs even when `f = 0`.
116. (PR §5.7) A certificate verifies with the data in it and the governance chain only; an alpha certificate has the bytes of a beta `commit`; the reader class is absent from certificates and logs; certificate time is the (f+1)-th smallest clock reading.
117. (H8) A checkpoint is published at least hourly to the independent holder; a certificate carries the log size and root; certificates of a retired press key count only with an inclusion proof in its final checkpoint.
118. (H10) Restore from a backup older than a revocation, a key change, a deletion order and a full offer: the journal replays blobs, DID logs, freezes, deletion orders, token checks, mailbox items and the adopted governance version in order; one failed item keeps the press closed; a journal shorter than the published checkpoint refuses service; deletion orders also apply to the journal's blobs.
119. (H2, Q3) The app-list key and the login-site key cannot change presses, roots or the committee; a record whose `not_before` is earlier than the previous one's plus the required delay is rejected; the records are published at a second place the press does not control. `[pending owner: Q2]` A record signed by fewer than 2 of 3 committee keys is rejected.
120. (M8, Q10) After a record expires, trust-reducing actions (revoke, deregister, delete, remove a press) still work, nothing else does, and verifiers return `GOVERNANCE_EXPIRED`; alerts fire at 30, 14 and 3 days; no record lasts more than 90 days.
121. (M11) A DID log cap leaves room for an emergency key change; a large forward clock jump is refused for ordinary writes and does not block revocations; an off-site store failure returns `committed_not_backed_up` with an alarm for trust-reducing actions; heads are served from a cache outside the Durable Object.
122. (M14) A server signs for an app only after attestation bound to the same nonce, holder and key; a T1 app sub-card is shown as "app not verified"; an expired app list is refused.
123. (M10) The off-site journal is encrypted before it leaves the press with a key kept elsewhere; claim detail is dropped when no longer needed for retries.
124. (L5) The press sealing key rotates monthly, and old keys are destroyed; the governance record lists the current one.
125. (L6, L7) CI pins the did:webvh library exactly, passes `did:webvh:1.1`, and runs our own verifier against serialised logs; `wipe`, `rawPut` and `setClock` do not exist on the production class.
126. (M4, M7) An offer claim yields a press-signed receipt `{net, offer_id, card_obj, claim_no}` for the holder and issuer; two cards with one number, or a number above the limit, show misconduct; a rotation marked "compromised" freezes open offers signed by older keys until the new key confirms each; "list my offers" is authenticated. (Design document §2.6.)
127. (H9) Collection and cursor moves are signed by a device sub-card with a narrow capability; the primary signs a manifest only when devices, keys or the epoch change; there is no 24-hour refresh rule; a thief's early deletion of notices still fails. (Design document §1.11, §1.12.)
128. (M6) `wallet_id` is random, the account key can be replaced, and every full recovery replaces it; approvals and cancellations in the recovery spec use it, not a card key.
129. (L1) A primary's revocation does not trigger automatic bulk deregistration of its sub-cards.

---

## 13. Implementation requirements

Findings that are rules for the code, not for the format. They are binding for the Phase 5 library and wallet. The press side is in `press_registry.md §13`.

1. **Content key.** 32 bytes from a secure random generator. Never from a password, a weak generator, or a derivation from public data. Envelopes are deterministic only in certified headers (§4.3); the encapsulation randomness is derived from the message, which is acceptable for a high-entropy key and is not covered by the standard HPKE or X-Wing proofs. State this in the library's documentation (crypto review, deterministic envelopes).
2. **Keyring first.** Before a rotation or a content key change is submitted, the wallet saves the new keys to the keyring and gets confirmation (H6). The same rule covers card creation and offer claims.
3. **Recovery key outside the keyring.** The wallet must not offer to store it in the keyring or in the wallet's backup (H6).
4. **Sealing library.** Use X-Wing from `@noble/post-quantum` (already installed) for the KEM, with the committing AEAD on top and the context bound as in §4.0 (crypto M6). `encapsulate(pk, seed)` overwrites the caller's seed buffer, so pass a copy. Catch invalid recipient keys and return a structured failure; add a range check on the 12-bit ML-KEM public key coefficients, because the installed version accepts out-of-range values (L4). Report it upstream. X-Wing is an individual draft, not a standard.
5. **Typed contexts.** Contexts are typed and length-prefixed (network id, card id, version, role). `cardKey` and card id are parsed and validated from a DID identifier; passing a full DID must fail (L5).
6. **Known-answer vectors and mutation tests.** Vectors for every derivation and for the envelope. Tests that fail when: either half of the hybrid is dropped; the salt appears in the proof part; a fixed salt is used; the salted content hash check is removed; ciphertexts and public keys are dropped from the combiner; the card id is returned unhashed. Add the attacks of crypto H1 and H2 as tests (crypto M5).
7. **Padding.** Pad the content part to size steps (L6).
8. **Versions.** Exact versions for crypto libraries, no `^` ranges. Pin `@interop/did-method-webvh` exactly and pass `method: 'did:webvh:1.1'`. Keep our own verifier as a second check in CI, reading serialised logs (L6, Phase 1).
9. **Verifier results.** Implement §7.1 as eight separate results. Label cached data with its `as_of` time. Remember the highest version seen per card. Test each path: unreachable press, refused token, changed head, holder-supplied old blob, long login session (M9).
10. **Key hygiene.** Rotate receiving keys and destroy old ones after collection (M16). Fetch proofs never go in URLs or logs (M4).
11. **Test hooks.** `wipe`, `rawPut` and `setClock` live in a test-only class, never the production class (L7).
12. **Attestation.** The server that signs for an app (including the wallet vendor's) checks platform attestation bound to the same nonce, holder and key before signing (M14).
13. **Sub-card revocation hygiene.** Do not deregister all sub-cards automatically when a primary is revoked: it creates a public burst (L1).
14. **Per-card keys.** Generate separate receiving, update and recovery keys and a separate recovery commitment for every card (L3).

---

## 14. Risks accepted for alpha

These are the risks the owner accepts for the alpha test, and **that every alpha community must be told, in one plain statement** (including that in alpha one person may be all of them at once). Fixing some of them is a beta task; none is hidden.

| # | Risk |
|---|---|
| 1 | The operator, and the hosting provider (Cloudflare), can read every card and policy, and see each lookup |
| 2 | One operator may run the press, relay, wallet service, DID host, off-site store and committee, so the privacy separations between them do not apply |
| 3 | If the press is down, nothing can be revoked |
| 4 | The press can break policy, exceed an offer's limit or drop a claim. Some of this cannot be proven afterwards (the issuer's claim receipts and notices help detect it) |
| 5 | Certificate time is the press's clock |
| 6 | Presses cannot prove that they discarded keys or deleted content |
| 7 | Anyone shown a card, including each login site, can read later versions until its key changes, and can link the person by DID |
| 8 | Anyone shown a member's card, or holding an open-offer link, can read the policy and issuer cards. Community key changes do not reliably end that (§10.2) |
| 9 | Someone with only the DID, including outside tools, cannot tell that a card was revoked. Outside tools can also be given an old DID log |
| 10 | A holder who loses all keys and has no recovery key gets a new DID |
| 11 | The format relies on a draft DID method that one library is known to read |
| 12 | Deleted content survives with anyone who saved it. A deleted policy version weakens checks on its cards |
| 13 | Card activity can be linked by timing on a quiet registry |
| 14 | **Harmful content in the latest version of a card whose policy lets only a hostile holder update it cannot be removed.** The latest version is never deletable and there is no special redaction power (Phase 3 Q7). A revoked card can be cleaned by a party its policy allows to update, which keeps it revoked |

---

## Sources

- [did:webvh specification repository](https://github.com/decentralized-identity/didwebvh), including the version 1.0 text and the version 1.1 draft
- [did:webvh 1.1: proposal to add ML-DSA](https://github.com/decentralized-identity/didwebvh/pull/324) (read from its source files; the discussion page could not be loaded)
- [did-method-webvh, TypeScript library](https://github.com/interop-alliance/did-method-webvh)
- [didwebvh-rs, Rust library](https://github.com/decentralized-identity/didwebvh-rs)
- [2026-12-29 interop notes](https://app.notion.com/p/4454481583f781c59933c9c08eb4e235) (private)
