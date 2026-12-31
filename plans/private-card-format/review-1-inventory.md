# Review 1: Inventory of conflicts between the private card format and the other specs

**Scope.** `specs/private_card_format.md` v0.3 and `specs/press_registry.md` v0.3 (the header says 0.3, although `private_card_format.md §9` calls it 0.2) against every other spec in `specs/`. Read-only review. Line numbers are approximate and taken from the checkout at `/tmp/mcp`.

**Severity key**
- **BLOCKS** = blocks alpha: the single-press (n=1, f=0) alpha cannot be built or verified without resolving it.
- **LATER** = needs a rewrite before beta or production, but alpha can proceed with a documented gap.
- **COSMETIC** = wording, naming or cross-reference only.

**What the new format changes (shorthand used below)**
1. The key that opens a card is a random `content_key`. It is no longer `HKDF(recipient_pubkey)`.
2. The identity is a DID (`did:webvh`). The registry key is `SHA3-256(DID identifier)`, no longer `keccak256(recipient_pubkey)`. A DID log replaces `past_keys`, `successor` and `forward_to`.
3. The registry holds hashes only: `{card, version, blob, did_log, prev}`. There are no CIDs, no `log_head_cid` and no event log with timestamps.
4. Presses host encrypted blobs. IPFS and Filebase are gone for cards.
5. Each version is a full state (proof part plus content part), built and encrypted on the updater's device. This replaces the press-assembled `LogEntry` chain with `card_state`, `history` and `prev_log_root`.
6. The certificate (`q` press signatures) replaces `press_signature` and the on-chain write gate. There is no gas, no sequence number and no `approved_presses`. One network-wide press list lives in the governance record.
7. Revocation lives inside the encrypted card. Time comes from the median of the press clocks, not from block time.
8. Every card carries an ancestor list `{DID, version, blob hash, content key}`. This replaces `ancestry_pubkeys`.

---

## A. Cross-cutting facts the other specs all depend on

These hold in nearly every file. They are listed once here and referenced as **[X1]** to **[X8]** in the tables.

| ID | Assumption in the existing specs | New-format status |
|---|---|---|
| X1 | A card's public key is the identity and the decryption credential: `address = keccak256(recipient_pubkey)`, `content_key = HKDF-SHA3-256(recipient_pubkey, "card-content-v1")` (ADR-006) | Broken. The address is `H(DID identifier)`. The key is random and is sent only sealed. |
| X2 | A signed statement carries only `SignatureEntry { public_key, signature }`, and the verifier derives the signer's address from `keccak256(public_key)` | Undefined. The verifier needs a DID or a DID-log lookup, plus a sealed content key. Nothing in `private_card_format.md §2.2` says which envelope carries them. |
| X3 | Every ancestor is reached by `ancestry_pubkeys` and the `keccak256(entry_pubkey) == address` binding check | Replaced by the ancestor list (§10), whose binding is `blob hash` plus `version`. Nothing replaces the address-binding check. |
| X4 | Objects are addressed by CID: `policy_id`, `press_card`, `issuer_card`, `scip_cid`, `card_cid`, `offer_cid`, `log_entry_cid`, `sub_card_doc_cid`, `schema_cid` | Cards have no CIDs. Policy snapshots, press cards and the other CID-addressed objects need a new addressing rule (DID, version, blob hash). |
| X5 | Chain time (`block.timestamp`, `block_number`, `deadline_block`, `registered_at`, `suspension_expires_at`) decides expiry, revocation effective dates, timelocks and notary close | Replaced by the certificate's median time (`press_registry.md §10`). Block numbers do not exist. Alpha uses the press's own clock. |
| X6 | The press is per policy (`approved_presses`, `PressAuthorizations`, `press_card`, `press_signature`, `press_pubkey`) and assembles and signs the card or log entry | One network-wide list. The submitting press does not sign inside the card. The certificate is the approval. |
| X7 | The registry is public and on-chain, with `CardEntry` events (`CardRegistered`, `CardHeadUpdated`) that anyone, including notaries, can enumerate | Hash-only entries listed under hashed DIDs. There is no enumeration by policy, no `last_press_address` and no per-policy listing. |
| X8 | Gas is paid by presses and apps (`checkGasBalance`, app gas accounts, `BatchUpdateCardHeads`, paymaster) | Dropped. Sub-card spam control, which gas used to provide, has no replacement. |

---

## B. Per-spec tables

### B1. `specs/ARCHITECTURE.md` (v1.3, 1167 lines)

| Section | What it says | Why it conflicts or is undefined | Sev. | Suggested resolution |
|---|---|---|---|---|
| Overview, ~L40-52 | "verifiable by anyone with IPFS and Arbitrum One access"; the card is "content-addressed and immutable on IPFS" | Verification now needs the DID, a sealed content key, a press and the governance record. The card is not content-addressed on IPFS, and the current version is mutable per object. | LATER | Rewrite the overview once H is chosen. |
| ADR-001 (L66-108) | Arbitrum One registry, secp256r1 via RIP-7212, "paymaster pattern", "press wallets hold ETH" | The substrate becomes presses plus a governance record. There is no gas. The ADR is superseded in full, not amended. | LATER | Mark ADR-001 Superseded by option H. Keep it as history only. |
| ADR-002 (L110-135) | "Use IPFS for all off-chain content"; presses pin; Filecoin archival | Presses host the blobs. IPFS cannot delete content, which breaks deletion orders (§6.1). The ADR also covers non-card content: policy documents, annotations, notarizations, program WASM and attachments. Those need an explicit "stays on IPFS or moves" decision. | BLOCKS | Split the ADR: "cards: presses" and "public artifacts: IPFS or presses". State which. |
| ADR-003 (L138-205) | The log is a "linked chain of IPFS CIDs", each entry carrying `prev_log_root`, and "on-chain anchoring of the head CID provides a trusted timestamp and rollback resistance" | There is no CID chain. Each version is a full state, with `prev` as an entry digest in the registry. Rollback resistance comes from the certificate quorum and the entry `prev` chain. The timestamp comes from the median press clock. The LogEntry `history`, `card_state` and `prev_log_root` fields are replaced. | BLOCKS | Rewrite ADR-003 around versions, entries and certificates. Decide whether any CID-like linking survives. |
| ADR-004 (L208-250) | Two-curve model: secp256r1 on-chain, ML-DSA-44 "for all content signed to IPFS". "Harvest now, break later" is the stated reason for ML-DSA on content. | Vote and certificate signatures are undecided (`press_registry.md §12.7`: P-256 versus ML-DSA-44). Certificates are long-term evidence, so the ADR-004 asymmetry argument now applies to them. The DID method needs ML-DSA (webvh 1.1 draft). | LATER | Add a certificate-signature decision. Cross-reference the webvh/ML-DSA risk. |
| ADR-005 (L252-302), esp. L281-290 | Presses authorized per policy via `PolicyAuthorizerKeys` and `PressAuthorizations`. "On-chain CIDs are public; card content is encrypted … content key derived from the card's public key". Presses message auditors with `PressIssuanceRecord`. | There is one network-wide press list. The press-per-policy model and `approved_presses` go away. The audit-record message is undefined, because the issuer and auditors now need the content key and DID, not a public key. | BLOCKS | Rewrite ADR-005. Specify what the `PressIssuanceRecord` carries (X1). |
| **ADR-006 (L304-358)** | `address = keccak256(recipient_pubkey)`; `content_key = HKDF-SHA3-256(recipient_pubkey, "card-content-v1")`; "the public key is the single credential needed to derive the address and decrypt"; no per-card decryption key; the whole **`ancestry_pubkeys`** section; the sub-card boundary fields `holder_primary_card_pubkey` and `app_card_pubkey` | Wholesale conflict (X1, X3). `private_card_format.md` already says it replaces this ADR. Undefined in the new docs: how a sub-card's parents are reached (see subcards row) and how the offer phase is handled. | BLOCKS | Mark ADR-006 Superseded. Write ADR-006b "DID plus content key". Define the offer-phase document (it has no DID yet and no content key until the holder countersigns) explicitly. |
| ADR-007 (L361-402), L381-384 | "`card_hash → current log-head CID` … is on-chain … `CardEntries[card_address].log_head_cid`". A card's address is also its messaging address. | The registry value is now `{version, blob hash, did_log}`. The messaging address must be derived from the hashed DID identifier. That is not equal to a hash of the key, and it is public to anyone who knows the DID (§8). | BLOCKS | Redefine the messaging address as `SHA3-256(DID identifier)` (or a separate stable id) and check that the message-routing use of it does not leak (X1). |
| ADR-008 (L404-433), EAS | Annotations are EAS attestations on Arbitrum, content on IPFS. The verifier Stage 6 reads them. | Not covered by either new spec. There is no chain in H, so EAS is unavailable. Annotation attestations, `8xx/9xx` blocking annotations on app cards and recommended annotators have no home. | LATER | Decide: annotations as press-hosted objects, or EAS stays as a separate chain dependency. |
| ADR-009 / ADR-009-AMEND (L435-501) | The keyring blob holds "every card private key". Recovery depends on `keyring_id = keccak256(blob)`. | The keyring must now hold, per card, the **content key** and (for webvh pre-rotation) the **next key**, and `private_card_format.md §5` has the holder and issuer both back up the content key. Not stated. Whether the holder's key backup includes ancestor keys is also undefined. | LATER | Extend the keyring entry schema. Cross-reference `wallet_backup_and_recovery.md`. |
| ADR-010 | RFC 8785 JSON | No conflict. The new formats are also JCS JSON and SHA3-256, while old specs use SHA-256 and keccak256 in places. | COSMETIC | State one hash for the new registry (SHA3-256) and where keccak256 survives. |
| ADR-011 (L843-964) | `PolicyAuthorizerKeys`, `PressAuthorizations`, governance bodies and 7-day and 48-hour timelocks on chain. L909-915: the policy card's IPFS `approved_presses` is an "audit surface". | Superseded by the governance record. `press_registry.md §9` maps most operations. The 48-hour verifier upgrade is folded into `rules`, but the 48-hour delay itself is lost (the doc proposes 7 days for rules). | LATER | Mark as superseded and cross-link `press_registry.md §8`. |
| ADR-012 (L966-1027) | secp256r1 on-chain keys, `RotateOnChainKeyScheme`, `deadline_block` payload field | Dropped (`press_registry.md §9`). The ADR text should say so. | COSMETIC | Mark as superseded. |
| ADR-013 (L1029-1130), notaries | Enclave reads contributors' cards by public key. Programs, notarizations and job logs are pinned to IPFS. EAS anchors job logs. Close needs chain time. | See the notary rows below (`notary_host.md`, `notary_lifecycle.md`). The architecture-level statement that the enclave decrypts cards with a derivable key is false. | BLOCKS if the notary is in the alpha; LATER otherwise | Decide notary scope for alpha. |
| Key Data Flows (L600-700) | Flow 1: `derive content_key = HKDF(holder_primary_card_pubkey…)`; the walk fetches CIDs "via cached chain array + `ancestry_pubkeys`"; step "`confirm keccak256(…) == address`" | Every step changes. There is no cached chain array. The chain walk is by ancestor list. | LATER | Rewrite the diagrams. |
| Open questions L753-777 | OQ-3 minimum IPFS replication; risk "IPFS content not pinned" | Moot for cards. New risk (reader-press key accumulation) is not listed. | COSMETIC | Move to the risk register. |

### B2. `specs/object_specs/ipfs_card.md` (v0.1, 149 lines)

The whole file is about IPFS cards. It becomes obsolete or needs a replacement spec ("press-hosted card").

| Section | What it says | Why it conflicts or is undefined | Sev. | Suggested resolution |
|---|---|---|---|---|
| §1 Overview | "IPFS is the sole store of record for card content; Arbitrum One is the sole store of record for which CID is current" | Presses are the store of record. The registry stores hashes. | BLOCKS | Replace with a `press_card.md` (or rename and rewrite). |
| §2 Card structure | Required fields include `recipient_pubkey`, `ancestry_pubkeys`, `press_card`, `issuer_signature`, `holder_signature`, `press_signature`; "address is `keccak256(recipient_pubkey)`" | The new proof part has: DID, version, policy, issuer, dates, revoked flag and date, update code, signatures, ancestor keys and a salted content hash. `press_signature` does not exist (the certificate replaces it). `recipient_pubkey` moves into the DID document. The three-signature genesis sequence and its exclusion lists are undefined in the new format: what do issuer, holder and press sign, and in which order, before the DID and key exist? | BLOCKS | Define the new genesis signing sequence (offer, holder countersign, no press signature). |
| §3 Content Encryption | `content_key = HKDF(recipient_pubkey)`; "a content-obfuscation scheme, not an access-control scheme"; each key rotation gives each `past_keys` entry its own content key | Replaced by one random content key per card for all versions, plus key commitment (§4.2). Rotation of the signing key no longer changes the content key. | BLOCKS | Rewrite. |
| §4 Content addressing and pinning | CIDs, Filebase, `pinToIPFS`, `P-10` CID validation | Replaced by blob hash `SHA3-256(ciphertext)`, press storage and deletion. | BLOCKS | Rewrite. |
| §5 Card log | `LogEntry` with `card_state`, `history`, `prev_log_root`, `intent_signature`, `press_signature`; the 1xx-9xx code mapping | Replaced by versions and entry `prev` digests. The `history` field is "a claim self-reported by the press", and the new design has the registry as ground truth. Open: whether update codes (1xx-9xx) still appear and where. They are in the proof part, per §4.2, but the `entry_type` mapping is not defined. | BLOCKS | Define the per-version proof-part schema, including update code. |
| §6 On-chain anchor | The `CardEntry` table: `log_head_cid`, `policy_address`, `last_press_address`, `exists`, `forward_to` | The new entry has `card, version, blob, did_log, prev`. `policy_address` and `last_press_address` have no replacement, and verifiers and the notary use both. | BLOCKS | Specify where the policy binding comes from (inside the card) and what replaces `last_press_address`. |
| §7 Versioning | `forward_to` and `successor` as parallel mechanisms; `past_keys` per-key content keys | Replaced by the DID log (key changes) and, for key changes in the content key, by §6.5 and §10.2 of the private format. | LATER | Rewrite after `key_rotation.md`. |
| §8 Dependencies | Cites ADR-006 as authoritative | Dead link after ADR-006 is superseded. | COSMETIC | Update. |

### B3. `specs/protocol-objects.md` (2109 lines)

| Section | What it says | Why it conflicts or is undefined | Sev. | Suggested resolution |
|---|---|---|---|---|
| Common: SignatureEntry (L82-100) | "carries only the public key and the signature; the signer's registry address is derived as `keccak256(public_key)`" | X2. The new verifier needs the DID (or DID plus version) to find the log, check that the key was valid at the time, and fetch the card. The public key alone cannot be mapped back to a hashed DID identifier. | BLOCKS | Add `did` (and optionally `did_version`) to SignatureEntry, or define a signed-statement envelope that carries DID, signature and sealed content key. |
| §1 CardDocument (L102-201), table at L150-167 | Fields: `policy_id` (CID), `ancestry_pubkeys`, `past_keys`, `press_card`, `press_pubkey`, `press_signature`, `recipient_pubkey`, `expires_at` ("compared with **chain time**"), `protocol_version` | See B2 §2 and X3, X4, X5, X6. `expires_at` needs a new time source. `policy_id` as a CID snapshot needs a new rule: the ancestor list names a version and blob hash. `past_keys` is replaced by the DID log. The §1.0a signature-check procedure (L184-192) is entirely keyed on `keccak256(ancestry_pubkeys[0]) == issuer_card`. | BLOCKS | Rewrite §1 and §1.0a/§1.0b. |
| §1 "Content encryption and the offer phase" (L176) | Encryption begins when the press posts the registered card | There is no press step that builds the card. The holder's device encrypts. Also unspecified: how the offer is conveyed when the issuer cannot yet send a content key (the DID and key do not exist before the holder generates them). | BLOCKS | Define the offer exchange. |
| §1.0b Open-offer cards (L194-201) | Press assembles the card from `proposed_fields` plus `ancestry_pubkeys`; checks `keccak256(open_offer.issuer_pubkey)` | `press_registry.md §9.1` makes the claimant's device build the card. `issuer_pubkey` as an untrusted hint cannot be checked against a hash of a DID identifier. | BLOCKS | See the open-offer rows. |
| §1.1 Reserved fields | `active_subcards` (list of sub-card pubkeys with `keccak256` addresses), `successor` | `successor` is replaced by the DID log. `active_subcards` is keyed by pubkey. Sub-cards have no DID design yet (`private_card_format.md §9`). | BLOCKS for sub-cards | Design sub-cards. |
| §2 PolicyCardDocument | `approved_presses`, `auditors` (press card CIDs), `preferred_services`, `icon` as a CID, `policy_id` of a meta-policy | `approved_presses` is removed (`press_registry.md §9`: "a cleanup task of its own"). `auditors` and any pointer to another card by CID need DIDs. Add `deletion_permissions` (§6.2), which is a new required policy field and has no schema here. | BLOCKS (policy schema) | Add `deletion_permissions`. Remove `approved_presses`. Re-point `auditors`. |
| §2.1 Notary section, §2.2 Derived-card templates | `program_cid`, `source_policy` (cid), `ancestry_pubkeys: [notary card key, template key]`, `press_pubkey`, "the notary card is the press" | The notary-as-press model rests on `approved_presses` and per-policy press authorization. `press_registry.md §9` says a notary permission "should remain as a separate permission in the community's policy", with no design. | LATER | Specify the notary permission and its encoding. |
| §3 LogEntry (L479-558) | `prev_log_root` CID, `history` array of CIDs, `card_state`, `press_signature`, `version` | Replaced. See B2 §5. | BLOCKS | Remove and replace by the Version/proof-part object. |
| §4 UpdateIntentPayload (L560-601) | Updater signs an intent. The press adds `version`, `prev_log_root`, `press_signature`. | The updater now builds the whole version. The press adds nothing inside the card (`press_registry.md §6.1`). New "update header" (§4.3) replaces the intent. | BLOCKS | Replace with the update header. |
| §5 SignedMessageEnvelope, §5.1 ForwardPackage | Signatures are `SignatureEntry`; sender identity via `keccak256(public_key)` | X2. Also the word "forward" in `ForwardPackage` is message forwarding and is unrelated to `forward_to`. | BLOCKS (X2) | See X2. |
| §6 OpenCardOffer, §7 OpenOfferClaimSubmission (L675-763) | `issuer_pubkey` hint with `keccak256` binding; the offer-ID is the key into the on-chain `OpenOfferUseCounts`; the press assembles the card | The offer must carry ancestor keys without exposing the community policy to everyone who sees the link (`press_registry.md §9.1`, "not designed yet"). The on-chain counter is replaced by an offer object with versions. | BLOCKS for open offers | Design. |
| §8 AuthenticationRequest and §9 AuthenticationResponse (L765-902) | `requester_pubkey` with `keccak256(requester_pubkey) == requester_card`; "policy match": resolve `policy_id` to registry address `A`; `request_hash = keccak256(...)` | Same X2 problem. The DCQL policy match compares registry addresses. The policy's DID-identifier hash is the new address, but how a verifier learns a presented card's policy without reading it is addressed (the card is read after unsealing). Whether the response must include the sealed content key is undefined. | BLOCKS | Extend the response with DID and sealed key, per `private_card_format.md §2.2`. |
| §10 SCIP, §11 PressIssuanceRecord (L903-978) | `card_cid`, `scip_cid`, `recipient_pubkey` as "the messaging address and the key to its content" | Both are CID-addressed. `recipient_pubkey` no longer opens the content. The record must carry the DID and content key sealed to the issuer, policy holder and auditors. `private_card_format.md §2.1 step 6` says the issuer gets the key sealed, but via which message is not stated. | BLOCKS | Redefine the record. |
| §12-13 AuditEpoch objects | Removed already | None. | n/a | |
| §14 CardEntry (L992-1046) | `log_head_cid`, `policy_address`, `last_press_address`, `exists`, `forward_to`; "address is always `keccak256(recipient_pubkey)`" | Replaced by the entry in `private_card_format.md §4.1`. | BLOCKS | Rewrite. |
| §15 SubCardRegistration (L1048-1085) | `registered_at`, `deregistered_at` (Unix timestamps), `registration_log_head` CID, `sub_card_doc_cid` | X4, X5. Time source undefined. The scope-attenuation check uses the primary card's log head at registration time. There is no log head CID. | BLOCKS for sub-cards | Design. |
| §16 SubCardDocument (L1086-1160) | `holder_primary_card_pubkey` and `app_card_pubkey` as the keys that unlock the parents; "posted to IPFS" | The ancestor-list mechanism (§10) replaces both fields. Whether sub-cards get DIDs is open. | BLOCKS for sub-cards | Design. |
| §17-19 Domain, LoginServiceMetadata, WalletRegistrationToken | `admin_card_pubkey` hints with `keccak256` binding | Same X1/X2. Domains are out of scope for the test version, but binding checks still rely on key hashes. | LATER | Re-do with domains. |
| §20-34 Notary objects | `chain_ref { block_hash, block_number }`, `block_timestamp`, `state_root`, `snapshot_block`; `evidence: [{cid, bytes}]` "every IPFS object needed to check the contributor"; `output_recipient_keys` "lets the enclave read the recipient's card"; "Time: chain time is used" | The enclave needs the content key of each contributor's card, and of every ancestor. That is a different disclosure from today's. Chain-state fields (`state_root`, `snapshot_block`) have no meaning without a chain. EAS-anchored job logs. | LATER (BLOCKS if notary in alpha) | Decide notary scope. If included, define "input sealed with content key and ancestor keys". |
| Object Relationship Summary (L2010+) | Shows `approved_presses` and IPFS links | Stale. | COSMETIC | |

### B4. `specs/key_rotation.md` (534 lines)

| Section | What it says | Why it conflicts or is undefined | Sev. | Suggested resolution |
|---|---|---|---|---|
| §2.2-§2.3 (L103-125) | "`recipient_pubkey` is a protocol-required field that **cannot be modified by any update after issuance**"; rotation = new card with `past_keys` and `successor` | The DID log carries key changes inside one card. A key change no longer produces a new card or address. The "immutable `recipient_pubkey`" trust property needs restating: what is the stable identifier (the DID identifier). | BLOCKS | Rewrite §2 around the DID log. |
| §2.4 (L125-137) "address forward" and §4a (L189), L207 | `RegisterAddressForward`, `forward_to`, `AddressTransition` event; "forward under compromise" | Dropped (`press_registry.md §9`). Problem: `private_card_format.md §3.2` says next-key commitments close the gap in "`key_rotation.md §2.3`" for a thief holding the current key. Nothing says what happens when the **pre-rotation next key is also lost** (both compromised or lost). | BLOCKS (alpha needs a recovery path) | Define a webvh-based recovery. At minimum, state who can re-key a DID when the next key is lost. |
| L137-151 | `past_keys` derive old content keys. "A party who holds only an old public key can still decrypt historical content" | The opposite of the new design. A viewer without the content key cannot open anything. Content-key change (§6.5) is a different event from a signing-key rotation, and the spec has no rule that a signing-key rotation does not change the content key. | BLOCKS | State that signing-key rotation leaves the content key unchanged unless the holder chooses otherwise. |
| §2.5 steps (L170-210) | A dual-signed rotation statement posted to IPFS; its CID goes in `updater_message`; step 6 re-uploads the keyring to IPFS | No IPFS. Step 6 also conflicts with ADR-009-AMEND (keyring is not on IPFS), an existing inconsistency, not new. | LATER | Re-do. |
| §3 recovery (L211-250), code-102/103 flow | Issuer-initiated recovery rotation with a 72-hour `pending_until` and a cancel entry referencing the pending entry by log CID; "CID of the pending code-102 log entry" | Needs a time source (X5). There are no log CIDs. Whether an issuer can rotate a DID's key at all in webvh is undefined: webvh authorizes updates by the DID's own update keys, so an issuer-initiated rotation needs the issuer to hold update authority or a witness role. | BLOCKS | Decide who holds update-key authority in a DID (holder only, or holder plus issuer), because the whole recovery model depends on it. |
| §4 hygiene (L270-300) | Re-encrypt keyring blob and "upload to IPFS" | Existing stale text (ADR-009-AMEND). | COSMETIC | |
| §5 press key rotation (L360-440) | Press has a secp256r1 and an ML-DSA key, `AuthorizePress`, `mldsa44_key_hash`, `RotateOnChainKeyScheme` with `deadline_block` | The press key set is in the governance record. `RotateOnChainKeyScheme` is dropped. | LATER | Replace by governance-record rotation. |
| §7.1-7.3 codes and the statement (L460-520) | The 1xx codes, "Key Rotation Statement (IPFS Document)" | The 1xx update codes may remain for cards. Rotation statements need a new home. | LATER | |

### B5. `specs/messaging_protocol.md` (771 lines)

| Section | What it says | Why it conflicts or is undefined | Sev. | Suggested resolution |
|---|---|---|---|---|
| Address model (L25) | A card's registry address is its messaging address, always `keccak256(recipient_pubkey)` | X1. The recipient is now a DID. Both `recipients` and `senders` fields in every envelope use this hash, and the hash is derived from a public key, so it is stable across key rotation only if the DID identifier is used. | BLOCKS | Redefine as the DID-identifier hash. |
| Envelope signatures / `senders` (L50-60; MSG-OQ-2 at L710) | "the signer's card hash is `keccak256(public_key)`" | X2. Without a way to go from a signing key to a DID, receivers cannot attribute messages. | BLOCKS | |
| Encryption target | Messages encrypted to "the recipient's static ML-KEM public key on their card" (MSG-OQ-3a) | The new DID document holds a separate key for receiving sealed messages. That fits, but the spec must name it (the same key family serves messaging and sealing the content key) and say how a sender gets it when they have the DID only. | LATER | Reference the DID document key. |
| `card_offer` / `card_accepted` / `card_declined` (L160-210) | "`offer_cid`: IPFS CID of the signed CardDocument offer", "posted to IPFS first", "stored in plaintext at that CID" | No IPFS for cards. The offer-phase document is an inline message payload instead. | BLOCKS | |
| `card_update` and sub-card messages (L220-290) | `log_entry_cid` ("IPFS CID of the new LogEntry"), `code-510`, `511`, `512` entries | No log entries or CIDs. The message must refer to `{DID hash, version}`. | LATER | |
| Attachments, `mcp.resource`, `evidence_cids`, announcements via "a shared CID" (L81, L447, L555, L492) | Non-card IPFS content | These are not cards. They survive only if IPFS remains for non-card content (ADR-002 decision). | LATER | Decide with ADR-002. |
| MSG-OQ-14 (L746) | "Cards are public; there is no per-card decryption key to grant or revoke" | Now false. The new format reintroduces exactly this, as the content key and sealed sharing. | COSMETIC but misleading | Update the note. |
| `report` flow (L555-564) | Press receives "pointer of the card in question" and IPFS evidence | The press cannot read the card without a content key. Abuse reports need a rule. | LATER | |

### B6. `specs/card_protocol_spec.md` (v0.4+, 1621 lines)

| Section | What it says | Why it conflicts or is undefined | Sev. | Suggested resolution |
|---|---|---|---|---|
| Overview (L30-52) | "mutable pointer in the Card registry contract on Arbitrum One … full history lives in a (log) on IPFS" | X-wide. | LATER | Rewrite the top-level overview last. |
| Address and Content encryption (L50-64) | Verbatim copy of ADR-006: "The public key is the single credential needed to derive the address and decrypt the content" | Contradicted outright. The spec duplicates the ADR text, so it needs the same replacement. | BLOCKS | |
| Field table (L79-85) | `ancestry_pubkeys`, `expires_at` (chain time), `issuer_signature`, `holder_signature`, `press_signature` | X3, X5, X6. | BLOCKS | |
| L91 "Policy compliance is always anchored to `policy_id`" | The policy snapshot CID at issuance governs | Kept in `private_card_format.md §10.2` as "the policy in force at issuance", but `policy_id` is a CID. The new design must say how to name and fetch that version (DID, version, blob hash) and that its content key stays available. A deleted policy version makes issued cards unprovable (§10.3). | BLOCKS | Redefine `policy_id` as a versioned reference (see X4). |
| Presses (L282-290) | Presses hold a secp256r1 key and an ML-DSA key and post to IPFS | | LATER | |
| `approved_presses` throughout (L332, L414, L496-503, L558, L623-626, L669, L802, L838, L899, L966, L981) | Press authorization by `approved_presses`, "a press whose press card does not appear in `approved_presses` cannot write", "resilience against press downtime is achieved by listing multiple approved presses" | Removed. Resilience now comes from n=6/q=4, and alpha has n=1 where one press outage stops everything including revocation. Checklist items that test `approved_presses` become invalid. | BLOCKS (alpha test checklists) | Replace by governance-record checks. |
| Issuance and offer flows (L588-627) | Press assembles the card, calls `getProtocolVersion()`, adds `protocol_version`, signs, calls `ClaimOpenOffer`, posts to IPFS | `protocol_version` now comes from the governance record. The device builds the card. | BLOCKS | |
| PressIssuanceRecord and auditors (L640-678) | "A card's messaging address and the key that decrypts its content both derive from `recipient_pubkey`. The record gives the issuer and the policy card's holder that key"; auditor "derives `content_key = HKDF(...)`" | The record now carries the sealed content key. Policy: should auditors read cards? `private_card_format.md §8` has presses reading only for policy check. Auditors as content-key holders is a new disclosure to decide. | BLOCKS | |
| Updates (L960-1000) | Presses `appendLogEntry`, `UpdateCardHead`, "On-chain anchoring … trusted timestamp" | Replaced. L997-998 timestamp claim is false (median press time). | BLOCKS | |
| Roadmap L689-692 | Batched registry writes, paymaster | Obsolete. (David's note: "batched" refers to the batch of sub-card/offer features, not gas.) | COSMETIC | |
| Verification, chain walk (L1086-1181, L1232-1236) | Steps 2-3 (derive keys by HKDF, walk `ancestry_pubkeys`, hop limits, `ancestry_pubkeys: []` for a root, `PolicyAuthorizerKeys` as the root test) | X1, X3. The root test changes to `root_policies` in the governance record. The cache "cached chain array of version CIDs" has no equivalent. | BLOCKS | |
| Revocation text (L890-960) | Revocation is public: a revoked card is visible to anyone with the public key via the log | Now inside the encrypted card. The statuses in `private_card_format.md §7.1` ("does not open") are new and the spec's checklists do not allow them as an outcome. | BLOCKS | Add the three-result model. |
| Notary section (L1359-1495) | Chain-time close, "Contract prerequisite" (registry write gate binds every signed field) | See notary rows. | LATER | |

### B7. `specs/subcards.md` (421 lines)

| Section | What it says | Why it conflicts or is undefined | Sev. | Suggested resolution |
|---|---|---|---|---|
| Step 5 (L96-106, L136-150) | Binding checks on `holder_primary_card_pubkey` and `app_card_pubkey`; "deriving `HKDF-SHA3-256(app_card_pubkey, "card-content-v1")` to decrypt the app card"; `RegisterSubCard` with `sub_card_doc_cid`; "Gas is paid from the app's pre-funded gas account" | X1, X3, X8. `private_card_format.md §9` and `press_registry.md §9` both say "how sub-cards get DIDs and content keys is **not designed yet**". The user decision to keep sub-cards is recorded in the briefing, so a design is required. | BLOCKS | Write the sub-card design before alpha. |
| L154, L181, L410-413 | Gas and rate-limiting as spam protection (SM-SPAM) | X8. With no gas, a malicious app can register unlimited sub-cards. The only rate limit in `press_registry.md §6.5` is per press, counted from certificates. | LATER | |
| L315-336 deregistration | `DeregisterSubCard`, an on-chain boolean, "must be made together" with a code-511 update | Needs a new object type for sub-card registrations (versions of a sub-card object, `press_registry.md §9`) and a rule against clearing `deregistered_at` (a permanent rule in §8.4). Atomicity between the two changes is undefined. | BLOCKS for sub-cards | |
| L381-396 checklist | `sub_card_doc_cid`, runtime check that `keccak256(sub-card public key)` is in `active_subcards` | | LATER | |

### B8. `specs/update_codes.md` (161 lines)

| Section | What it says | Why it conflicts or is undefined | Sev. | Suggested resolution |
|---|---|---|---|---|
| Code tables (L30-125), esp. 103 (L40), 820 and 920 (L108, L123, L125) | Codes referenced by "log CID"; 820/920 propagated revocations posted by a notary as log entries | Update codes sit inside the proof part (`private_card_format.md §4.2`) and are not visible to the registry, which is consistent with "revocation not distinguishable". But the update codes also feed the **priority** class in voting (`reader_approval`: `priority` for a revocation). The doc does not define how the reader detects revocation codes, and 8xx versus 9xx loud/quiet distinction is lost to public view. | LATER | Add a column: "ends the card? (priority)". |
| Undefined | "Can a revoked card become active again?" | `private_card_format.md §11.5` and `press_registry.md §12.10` leave it open. `update_codes.md` has `supersedes` for un-revocation (per `ipfs_card.md §2`). The new text says "every later version stays marked revoked", which contradicts un-revocation. | BLOCKS (decide before any code) | Pick one. |
| Document-wide | Log-entry terminology | "LogEntry" and "log CID" vocabulary. | COSMETIC | |

### B9. `specs/holder_details.md` (364 lines)

| Section | What it says | Why it conflicts or is undefined | Sev. | Suggested resolution |
|---|---|---|---|---|
| L19-20, L35, L53, L65, L147, L294 | Details are never stored in IPFS or on chain; the card is stored on IPFS and "registered on-chain exactly as today" | Compatible in spirit: details stay on devices. Wording "IPFS" and "on-chain" is stale. The new "content part" of the card could tempt storing details there; the spec should keep the prohibition and extend it to presses. | COSMETIC | Replace the storage list with "press-hosted blobs, registry entries". |

### B10. `specs/object_specs/press.md` (1049 lines)

| Section | What it says | Why it conflicts or is undefined | Sev. | Suggested resolution |
|---|---|---|---|---|
| §1-§2 (L82-123) | Press authorized per policy on-chain; keys: ML-DSA identity, secp256r1 for on-chain writes, a separate gas-wallet key; a press card on IPFS (`PRESS_CARD_CID`) | In the new model a press is an entry in the governance record (`press_id`, `public_key`, `url`, `operator`). The gas-wallet key and secp256r1 key go away. | BLOCKS | New press spec section on the governance-record identity. |
| §3.1-3.3 Nitro serverless, KV (L127-215) | "Each function invocation is stateless … reads/writes all durable state (rate limit counters, offer records, log heads, app gas balances) to the KV store", `press:log_head:<policy_cid>` | Votes and locks must not be in KV (`press_registry.md §3.1`). One Durable Object per object is the chosen store, and alpha runs on a Cloudflare Durable Object (David's decision 6). The `press/wrangler.toml` KV config is for a different purpose and must not hold votes. In alpha (no votes) the single DO is still needed for the version-increment check (two concurrent updates to one card). | BLOCKS | Specify the storage interface (conditional write per object) so the code runs on other hosts. |
| §3.4-3.5 IPFS and reconciliation (L216-252) | Filebase, `IPFS_PROVIDER`, `reconcile-cids.ts` reading `CardRegistered` events | Replaced by blob storage plus deletion. Reconciliation by chain events does not exist. A new job is needed: copy certificates and blobs for a new press (`press_registry.md §8.2`). | BLOCKS | |
| §4 Endpoints (L256-282) | `/press` returns `press_card_cid`, `policy_cids`, `log_heads`; `/app-gas/:address` | New endpoints: submit update, fetch blob (with fetch token), DID document and log, entry lookup by hashed DID, certificate, governance record, deletion order. | BLOCKS | |
| §5.0 Verifier integration (L286-327) | `RpcProvider` and `IpfsProvider` | The press needs the new verifier providers (press-network provider). | BLOCKS | |
| §5.1 Card issuance (L329-500) | Steps: resolve policy card from IPFS **without decryption** ("the policy card is a public document"), check `approved_presses`, "populate `ancestry_pubkeys`" by walking the chain, add `protocol_version`, `RegisterCard` with `sequence`, `checkGasBalance` | Policy cards are private now and the press is a reader only if it gets the content key sealed to it. In alpha the single press is both readers. The press does not build the card. Step "populate `ancestry_pubkeys`" is the device's job. | BLOCKS | |
| §5.1 `encryptAndPin` (L417-428) | `HKDF(recipient_pubkey)`, AES-GCM, upload to Filebase | The device encrypts. The press stores only. Key commitment (§4.2) is a new check. | BLOCKS | |
| §5.2 Open offers (L500-570) | `publishOpenOffer` pins to IPFS; `ClaimOpenOffer` on chain with counters | Replaced by offer objects (§9.1), "not designed" for key distribution. | BLOCKS for open offers | |
| §5.3 Updates (L571-660) | `appendLogEntry` fetches and decrypts the head, builds a LogEntry, `press_signature`, `pinToIPFS`, `UpdateCardHead`, `BatchUpdateCardHeads` | Entirely replaced by reader checks, certificate and deletion. The press cannot "fetch and decrypt the head" except as a reader. | BLOCKS | |
| §5.4 Sub-card registration (L663-760) | `RegisterSubCard`, app gas, `DeregisterSubCard`, resolving the primary card's key "from its `CardEntry`/`CardDocument`" | Sub-card design is open. | BLOCKS for sub-cards | |
| §5.5-5.6 Log management, auditors, audit epochs (L760-810) | `press:log_head`, resolve `policy.auditors` via Filebase | | LATER | |
| §5.7 On-chain ops (L812-860) | `getNextSequence`, `SEQUENCE_MISMATCH` E-07, batch increments `next_sequence` by 1 | Press sequence numbers are dropped, replaced by object versions. Note: the grep term "press sequence" appears here and in `registry_contract.md`. | BLOCKS | |
| §5.8 Rate limiting (L861-914), §6 Rate limits (L945-962) | Per-press counters in KV | `press_registry.md §6.5`: counting must come from certificates across logs, lagging slightly. Not specified for alpha (n=1 is simple). | LATER | |
| §5.9 Gas (L915-944), §7 error codes (`P-16`, `P-20`, `P-10`, `P-24`) | Gas errors, CID mismatch, Filebase failure | Obsolete. New error codes are needed (blob hash mismatch, version conflict, token invalid, deletion refused, content key commitment failure). | LATER | |
| Whole-spec | `press_signature` is the press's signature inside every card | Replaced by the certificate. Verifiers check `q` signatures against the governance record. | BLOCKS | |

### B11. `specs/object_specs/registry_contract.md` (2574 lines)

Superseded in full by `press_registry.md` if H is adopted (that spec says so). It remains the system of record until then. Items that need a decision, not just deletion:

| Section | What it says | Why it conflicts or is undefined | Sev. | Suggested resolution |
|---|---|---|---|---|
| §3.1 CardEntries | Entry keyed by address, with `log_head_cid`, `forward_to`, `policy_address`, `last_press_address` | `policy_address` and `last_press_address` are consumed by the verifier (Stage 5) and the notary host (snapshot). See B2 §6. | BLOCKS | |
| §3.3, §4.7-4.8 PressAuthorizations, `next_sequence` | Per-policy press authorization with a sequence counter | Dropped. | LATER | |
| §3.5, §4.5 OpenOfferUseCounts, ClaimOpenOffer | Atomic on-chain counter | Replaced by a versioned offer object. A busy offer is slow (`press_registry.md §9.1`). | LATER | |
| §4.12, §4.15 gas, `BatchUpdateCardHeads` | | Dropped. | COSMETIC | |
| §4.13 RegisterAddressForward | | Dropped. | COSMETIC | |
| §4.16 `DisablePolicyDeletePermanently`; §6.0 chain and registry binding; §6.0a `valid_until` | `valid_until` payload expiry uses chain time | `press_registry.md §9` maps `DisablePolicyDeletePermanently` to `root_policies` but does not say whether permanent disabling survives. `network_id` replaces chain binding. | LATER | |
| §4.9 RotateAuthorizerKey | | `press_registry.md §9` says "No write check was found that uses this key; confirm before removing". Not confirmed here. | LATER | Confirm. |
| §3.8-3.11, §4.17-4.24 domains | Eight domain operations, `suspension_expires_at` | "Must be added back later" (`press_registry.md §1.2`). Alpha leaves out DNS resolution of `mcard://domain/path` entirely. | LATER | Alpha scope statement needed. |
| §7 events | `CardRegistered`, `CardHeadUpdated` | Consumers (press reconcile job, notary host, verifier `getCardEventLog`) lose their source. | BLOCKS (for those consumers) | |
| Permanent rules (§8.4 of the press spec) | Storage contract enforces them | Must be re-implemented in each press **and** each verifier. Not specified for n=1. | LATER | |

### B12. `specs/object_specs/card_verifier.md` (1087 lines, the verifier npm package)

The verifier is the first of the two components David confirmed ("Wallet and SDKs SHOULD only touch this change through the verifier and presses"). Several findings below show the claim is **not yet true**.

| Section | What it says | Why it conflicts or is undefined | Sev. | Suggested resolution |
|---|---|---|---|---|
| §4.1 `RpcProvider` | `getCardEntry`, `getCardEventLog`, `getSubCardEntry`, `getPressAuthorization`, `getEasAnnotations`, `getGovernanceKeyset`, `getDomainRegistration`; `CardEntry.forward_to`; `SubCardEntry.registered_at` | A new provider ("PressNetworkProvider") is needed: entry lookup by hashed DID, DID document and log, certificate, governance record. Most RPC methods have no analogue. | BLOCKS | New provider interface. |
| §4.2 `IpfsProvider` | `fetch(cid)` | Replaced by a blob fetch with a fetch token. | BLOCKS | |
| §6.1-6.2 `verifyEnvelope`, `verifyCard` inputs | Input is a signed envelope with `public_key` | Input must carry a DID and a sealed content key (X2). The caller's decryption key (the holder's or verifier's ML-KEM key for unsealing) must be configured. A verifier with no recipient key cannot unseal, which is new. | BLOCKS | New inputs. |
| §7.2 Stage 2 (L660-693) | Steps 5-16: derive keys by HKDF; "the press pins [the sub-card document] plain"; app-certification chain walk by `app_card_pubkey` | X1, X3. Sub-card design absent. | BLOCKS for sub-cards | |
| §7.3 Stage 3 (L695-715) | Walks `ancestry_pubkeys`, checks `keccak256`, `PolicyAuthorizerKeys` as the root test, "cached chain array" | Replace with the ancestor list and `root_policies`. | BLOCKS | |
| §7.4 Stage 4 revocation (L716-747) | "Determine the authoritative effective date from the on-chain event matching `log_head_cid`, not the IPFS content's self-reported date" | The reverse of the new model. The date is inside the encrypted card, and the only independent time is the certificate's median time. The three-result outcome (opens/revoked/does not open) needs a new result type. The "don't fall back to the last readable version" rule is a new requirement. | BLOCKS | |
| §7.4 L738 `expires_at` | chain time | X5. | LATER | |
| §7.5 Stage 5 policy compliance (L748-769) | Fetch the policy snapshot at `policy_id` CID; `getPressAuthorization`; `issuer_card == press_card` for notary-derived shape | `approved_presses` gone. The press authorization check is a governance-record check. | BLOCKS | |
| §7.6 Stage 6 EAS | | ADR-008 decision. | LATER | |
| §7.8 Non-compliance reporting (L799-845) | Report includes `ipfs_card_document`, `ipfs_cid` | A reporter needs the content key to include the card, which discloses it. | LATER | |
| §8 results (L846+) | `chain` is `ChainLink[]` with on-chain address, public key, IPFS head content | | LATER | |
| Also | The package claims "no contact with the signer, issuer, or press" (L77) | The new check needs presses, or the holder to send the encrypted card directly (`private_card_format.md §2.3`). | COSMETIC | |

### B13. `specs/object_specs/wallet.md` (wallet service, 600 lines)

| Section | What it says | Why it conflicts or is undefined | Sev. | Suggested resolution |
|---|---|---|---|---|
| Data model (L160-215) | `card_hash = keccak256(card_pubkey)` as account key; `subcard_hash = keccak256(subcard_pubkey)`; `registered_at` | The primary key of the account table changes with X1. Existing deployments' data can be discarded (David, decision 2), so this is a schema redefinition only. | BLOCKS | |
| L180-188 blobs | Keyring blob `keyring_id = keccak256(encrypted_blob)`; a 256-bit-random `blob_id` pattern | The hash is the same kind of lookup key as the registry's blob hash. Note: the wallet service must not become a store for card content blobs. | COSMETIC | |
| L297 (§6.x sub-card proof) | "resolves the sub-card's public key via the on-chain registry (`getSubCardEntry`) → IPFS fetch (`sub_card_doc_cid`)" | Replaced by whatever the sub-card design is. | BLOCKS for sub-cards | |
| L305-307 peers | `wallet_service_id = keccak256(peer_public_key)`; a wallet service is itself a card in the registry | The wallet-service card needs a DID. | LATER | |
| §7.10 Matrix (L482-488) | `card_hash` is the creating card's registry address | | LATER | |
| Whole spec | The wallet service holds no content keys today | Holder devices keep the content key, the issuer keeps it too, and both back it up (`private_card_format.md §5`). The wallet service stores the backup. Collecting new community keys "automatically" (`§10.2`) requires a mailbox for sealed keys and a wallet-side job. Neither exists. | BLOCKS (alpha must say how a holder's device gets the content key after recovery) | |

### B14. `specs/object_specs/wallet_sdk.md` (935 lines) and `client_sdk.md` (720 lines)

| Section | What it says | Why it conflicts or is undefined | Sev. | Suggested resolution |
|---|---|---|---|---|
| §5.x keyring (`wallet_sdk.md` L145-153; `client_sdk.md` L299-303) | `encryptKeyring`, `computeKeyringId = keccak256`; keyring entries hold card keys | Keyring entries must add the content key and the next key. | BLOCKS | |
| Offer acceptance (`wallet_sdk.md` L460-484; `client_sdk.md` L351-368) | "keccak256 binding check (`ancestry_pubkeys[0]`/`issuer_card`…)"; `policyApprovedPresses (advisory)`; `acceptOpenOfferForExistingWallet` | X3, X6. The wallet now builds, encrypts and signs the whole card. That is the largest change in the SDK. | BLOCKS | |
| L366 | "Sub-card" binding checks per `subcards.md` | | BLOCKS for sub-cards | |
| Notary (`wallet_sdk.md` L628-760) | `evidence` of IPFS objects; `keccak256(pubkey)` addresses; "Wait for `keccak256(D_pub)` to appear in the registry" | The derived card's DID or address is no longer `keccak256(D_pub)`. | LATER | |
| L776-779 `SubCardMessageTarget` | `address = keccak256(pubkey)` for each `active_subcards` entry | Sub-card messaging address undefined. | BLOCKS for sub-cards | |
| Design principle (L83, `app_sdk` L75) | "Chain walking, revocation, policy compliance all go through the shared `CardVerifier`" | This is what makes David's claim true: SDKs touch the change through the verifier. **Counter-evidence:** both SDKs also implement `keccak256`, `hkdfSha3256` for "content-key derivation shape" and signed-offer assembly directly, outside the verifier. Those must change too. | BLOCKS | List this for David: the claim holds for verification, not for card creation and signing. |

### B15. `specs/object_specs/app_sdk.md` (684 lines)

| Section | What it says | Why it conflicts or is undefined | Sev. | Suggested resolution |
|---|---|---|---|---|
| L101, L256-257 | The crypto module exposes `keccak256` for "address derivation" and `hkdfSha3256` for "message content-key derivation" | Address derivation is replaced by hashing the DID identifier. Message key derivation is a different use and is unaffected. | LATER | |
| L274, L439, L633 | `ipfs` provider defaults to `FilebaseIpfsProvider`; `verifier-ipfs-provider` package | Remove or replace by a press provider package. | BLOCKS | |
| L317-319 | `assembleAndSignTargetedOffer`, `offerId = keccak256(canonicalize(doc))` | The offer needs DID creation and content-key delivery. | BLOCKS | |
| L450-452 | Room discovery chain-walks `cardHash` via the shared verifier; predicate documents fetched from IPFS | | LATER | |

### B16. `specs/object_specs/login_router.md` (259 lines) and card login (`specs/process_specs/card_login.md`, 322 lines)

| Section | What it says | Why it conflicts or is undefined | Sev. | Suggested resolution |
|---|---|---|---|---|
| `card_login.md` L98 step 12 and L270 | `keccak256(requester_pubkey) == requester_card` else `LOGIN_REQUESTER_BINDING_MISMATCH` | X2. The requester presents a card to a service. The service needs a DID-based binding. Also unspecified: **a login service verifies cards, so it needs the content key**, and a user logging in to many services shares the content key with each. That widens the exposure in `private_card_format.md §8`. | BLOCKS if card login is in the alpha | Define what a login response contains (DID, sealed key to the service) and whether a service may be given a reduced "presentation key". |
| `card_login.md` L153 | "the live head of the policy card, not the `policy_id` snapshot — services are discovery data" | The login flow reads the policy's **latest** version, which needs the policy's **current** content key. This is exactly the `§10.2` "community changed its key" case. | LATER | |
| `login_router.md` L181 | `registered_at` | A timestamp on a router record, not chain-dependent. | COSMETIC | |
| `protocol-objects.md §8-§9` (see B3) | Auth request and response | See B3. | | |

### B17. `specs/object_specs/notary_host.md` (284 lines), `notary_runtime.md` (479 lines), and notary process specs

| Section | What it says | Why it conflicts or is undefined | Sev. | Suggested resolution |
|---|---|---|---|---|
| `notary_host.md` §8 (L182) | Snapshot lists "every `CardRegistered` and `CardHeadUpdated` under the policy, giving each card's address, current head CID, last press address, head-event history `events: [{cid, timestamp}]`" | X7. The hashed-DID registry cannot be enumerated by policy. This is the core of the notary's contributor check. | LATER (BLOCKS if notary is in alpha) | |
| `notary_host.md` §4, §9 (L112, L115, L62) | Reuses the press's IPFS providers, `viem` registry client; `ENCLAVE_CIDS`; EAS anchoring; `GAS_BALANCE_LOW_WEI`; `chain_submit` op `batch_update_card_heads` | The notary's own artifacts (programs, notarizations) may stay on IPFS. The `chain_submit` operation is replaced by an update submission to presses. | LATER | |
| `notary_lifecycle.md` L205-224, L462-465 | "`HKDF-SHA3-256(requester_pubkey, "card-content-v1")`", "private: the enclave reads the recipient's card through `fetch` (head decrypted with the content key derived from the job's `output_recipient_keys`)", `policy_state_cid` | The enclave needs content keys supplied by contributors. `output_recipient_keys` becomes "recipient DIDs and sealed content keys". A contributor must hand their content key (and ancestor keys) to the enclave, which no spec yet prices as a disclosure. | LATER | |
| `derived_card_revocation_propagation.md` L106-115, L188, L232-234, L259 | Evidence is "every IPFS object the enclave needs"; "decrypting proves little, because the content key comes from the source card's **public** key"; `press_signature` of a "certified press of the source policy" in `approved_presses`; `source_effective_time` = block timestamp | (a) Decryption with a random content key now **does** prove access, so the E4 reasoning changes. (b) `press_signature` verification is replaced by a certificate. (c) The successor rule ("the enclave can't read the successor's entries") no longer applies the same way: a DID keeps one card across key changes. (d) Block timestamps are replaced by certificate time. | LATER | Rewrite the E2/E4 amendments. |
| `notary_replication_and_recovery.md` | Enclave state blobs, EAS | Mostly independent of the card format. | COSMETIC | |

### B18. `specs/object_specs/matrix_encryption.md` (161 lines), `matrix_room.md`, `matrix_synapse_module.md`; `process_specs/matrix_room_membership.md`

| Section | What it says | Why it conflicts or is undefined | Sev. | Suggested resolution |
|---|---|---|---|---|
| `matrix_encryption.md` L61, L99-108, L134 | "signer's card hash is derived from `signatures[].public_key` via `keccak256`"; shadow-account id `keccak256(card_hash || "matrix-shadow-account-v1" || server_name)` | X2. The shadow-account derivation uses `card_hash`, so its input changes with the address definition; the shadow accounts themselves are derived, and existing data can be discarded. | LATER | |
| `matrix_room.md` L26-127; `matrix_room_membership.md` L30-72, L99-100 | Predicate document and `policy_id` are IPFS CIDs; the Synapse module "refreshes via Arbitrum RPC + IPFS gateway"; "IPFS gateway unreachable → deny" | Room predicate documents are not cards, so they may stay on IPFS (ADR-002 decision). But the module reads a joiner's chain, which needs the joiner's content key, so each join request needs a sealed key. Revocation enforcement time (TTL) now includes the delay of the key being shared. | LATER | |
| `matrix_join_attestation_and_revocation.md` | | Same. | LATER | |

### B19. `specs/object_specs/relay.md`, `relay_data_model.md`; `process_specs/notification_relay.md`

No grep hits for IPFS, CID, chain time or key derivation. `last_registered_at` fields are unrelated push-token timestamps. **No change expected.** (COSMETIC check only: push payloads must not contain DIDs, which would reveal who is notified.)

### B20. Remaining process specs

| Spec | What it says | Why it conflicts or is undefined | Sev. | Suggested resolution |
|---|---|---|---|---|
| `card_validation.md` L17, L33, L51-79 | Same chain-walk steps as the verifier ("fully independent … IPFS and Arbitrum"), steps 5, 6, 8, 14, 15 (HKDF, keccak256, cached chain array) | Duplicates `card_verifier.md` §7. | BLOCKS (same as the verifier) | Rewrite together. |
| `card_updates.md` (whole file) | Updater signs an intent. The press fetches the head from IPFS, assembles and signs the `LogEntry`, posts to IPFS, calls `UpdateCardHead` with `sequence`; the optimistic concurrency of `prev_log_cid`; "IPFS post fails → retry; do not write on-chain until CID is confirmed" | Replaced by the update header, reader check, certificate. The lost-tie rebuild (`private_card_format.md §5`) is new client behaviour not described here. | BLOCKS | |
| `card_offering_and_acceptance.md` L28-39, L60-62, L113-157, L173 | Press signs the card, posts to IPFS and registers on-chain; "The press's Arbitrum One wallet is funded for gas"; predicates resolved from "the policy snapshot at `policy_id` CID"; `scip_cid`; completed card "pinned with a stable CID" | Rewrite for the device-built, press-certified flow. The issuer and auditor key delivery is in the issuance record (B3 §11). | BLOCKS | |
| `card_signing.md` | Signing flows (it only matched on `forwards`, `keccak256`) | Depends on X2. | BLOCKS (X2) | |
| `card_migration.md` L35-86 | `card_hash = keccak256(card_pubkey)`, "`keccak256(public_key) == card_hash`", `keccak256(public_key)` equals `wallet_service_id` | The cardholder proves control of the primary key against a registry address. With a DID, the proof is a signature by a key valid in the DID log, not a hash match. | BLOCKS (X1) | |
| `message_routing.md` L25-89 | `registry_address = keccak256(recipient_pubkey)` as a routing key; the wallet-service card; `pubkey_hash` | Routing keys must be stable across signing-key rotation. DID-identifier hash is. Routing table entries visible to wallet services would let them link a DID hash to a service, which already exists today. | BLOCKS (X1) | |
| `open_offer_creation.md` L87-91, L115-123; `open_offer_acceptance_existing_wallet.md` L49-53, L108-142; `open_offer_acceptance_new_wallet.md` L58-62, L131-167 | `offer ID = hash(canonical JSON incl. issuer_signature)` as the key in `OpenOfferUseCounts`; offer pinned to IPFS; the recipient "derives the issuer card's content key as `HKDF-SHA3-256(issuer_pubkey, …)`"; press checks `IsPressActive` on chain; "card is pinned on IPFS and registered on Arbitrum One" | The open offer is the unsolved case: a public link must let the claimant read the issuer card chain, yet policy cards are private. `press_registry.md §9.1` says "not designed yet". | BLOCKS for open offers | Design. |
| `policy_creation.md` L45-132 | Phase 0 governance bootstrap registers the policy address in `PolicyAuthorizerKeys`; "the policy JSON is the card's IPFS content"; "pin to the minimum replication count" | `root_policies` in the governance record replaces it. A policy is a private card, so its content key must reach the first issuer and administrator. | BLOCKS | |
| `subcard_creation_policy.md` L20-73 | `DeregisterSubCard` as the sole mechanism; gas for deregistration sponsored by the issuing press | | BLOCKS for sub-cards | |
| `log_auditing.md` L15-96 | Auditors derive `content_key = HKDF(recipient_pubkey)` from the `PressIssuanceRecord` and verify `keccak256(recipient_pubkey) == card address` | Auditors receive a sealed content key instead. | BLOCKS | |
| `wallet_backup_and_recovery.md` L37-62, L304 | Keyring `keyring_id = keccak256(blob)` | Needs the new keyring contents (X1 consequence, B1 ADR-009). | LATER | |
| `dns_governance_verifier.md`; `dns_resolution.md` L45-124 | `mcard://<raw-CID>` URI form "references the policy card's IPFS content directly"; `block.timestamp < suspension_expires_at` | A raw-CID reference to a card is impossible. Domains are out of scope for alpha. | LATER | Alpha: disable Form A and the domain form. |
| `off_chain_registry_migration.md` §3-§11 | The gossip design and the §11 per-version-key option held by a notary | `private_card_format.md` says it is an alternative to §11. Both specs describe a different off-chain registry; two competing documents. | COSMETIC | Mark which one is chosen. |
| `mutual_aid_mvp.md`, `product_prd.md`, `protocol-versioning.md`, `Send Tokens.md` | | No substantive conflicts found. `protocol-versioning.md` should be reread when `protocol_version` moves into the governance record. | COSMETIC | |

---

## C. Gaps that no existing spec covers (undefined, not conflicting)

1. **Signed-statement packaging.** What a holder sends to show a card: DID, signature, sealed content key, optional encrypted card. Which envelope, with what fields, and who unseals.
2. **Recipient encryption key lookup.** "If the recipient has no key on file, their request must include one" (`§2.2`). Where is a key "on file"?
3. **Offer phase.** No DID or content key exists when the issuer first signs.
4. **Sub-cards and open offers.** Design is explicitly missing in both new specs. David's decision 1 asks for them to be designed.
5. **Content-key commitment scheme.** `§4.2` says "for example". There is no chosen scheme.
6. **did:webvh 1.1 with ML-DSA-44.** The prototype failed on a next-key commitment, so the DID method is unproven. David's decision 4 allows an extra key if ML-DSA does not work. Where that extra key lives (DID document or card) is not said.
7. **DID host and moves.** Who owns the neutral web address. Moving portable DIDs must be set at creation.
8. **Un-revocation.** Open (`§11.5`).
9. **Fetch token derivation.** "Computed from the content key" has no formula. A press that stores a hash of the token cannot serve alpha's backup restore unless the holder or issuer supplies the key.
10. **Alpha backup and restore** of the single press store, including how a DO restore interacts with certificates and the log.
11. **Time in alpha.** The press's clock, with no median. Expiry, 72-hour pending windows and revocation dates all depend on one clock.
12. **Governance record for alpha.** Who signs it, where version 1 is "built into released software".
13. **The wallet-side job** that collects reissued community keys (`§10.2`) and the mailbox it reads from.
14. **Deletion orders versus ancestor lists.** `§10.3` warns, but no spec defines the dependency count or the reissue process.
15. **Abuse reporting** against private cards (the press cannot read them).

---

## D. Ten most consequential conflicts (deduplicated)

1. **ADR-006 and its copies assume the public key is the decryption key and the address source** (`ARCHITECTURE.md` ADR-006, `card_protocol_spec.md` L50-64, `ipfs_card.md §3`, `protocol-objects.md §1, §14`, `key_rotation.md §2.2-2.3`, `verifier §7.2-7.3`, `card_validation.md`, `message_routing.md`, `wallet.md` account keys, `card_migration.md`, `matrix_encryption.md`). Every one of these needs a DID-based replacement. This is X1. Sev: BLOCKS.
2. **Signed statements identify the signer by `keccak256(public_key)` only** (`SignatureEntry`, `SignedMessageEnvelope`, `AuthenticationResponse`, `card_validation.md`, `matrix_encryption.md`, `messaging_protocol.md`). The new design does not say how a verifier gets from a key to a DID and a sealed content key. This is X2 and is the point where "wallet and SDKs touch this only through the verifier and presses" is **not** true: the wire formats change. Sev: BLOCKS.
3. **The LogEntry model (`prev_log_root`, `history`, `card_state`, `press_signature`, `UpdateIntentPayload`) conflicts with device-built full-state versions and the certificate** (`protocol-objects.md §3-§4`, `ipfs_card.md §5`, `card_updates.md`, `press.md §5.3`, `ARCHITECTURE.md` ADR-003). Where update codes, `entry_type` and the 1xx-9xx mapping live is not defined. Sev: BLOCKS.
4. **`ancestry_pubkeys` and the `keccak256` binding check are replaced by the ancestor list with no equivalent binding rule** (ADR-006, `protocol-objects.md §1.0a`, `card_verifier.md §7.3`, `card_validation.md` steps 14-15, `subcards.md`, `open_offer_*`). The root test (`PolicyAuthorizerKeys`, `ancestry_pubkeys: []`) also needs `root_policies`. Sev: BLOCKS.
5. **Sub-cards and open offers have no DID or key design** (`subcards.md`, `protocol-objects.md §6, §7, §15, §16`, `press.md §5.2, §5.4`, `open_offer_*`, `wallet_sdk.md` L776). David has confirmed they are needed. The open-offer problem is hard: a public link must let a stranger read a private policy chain. Sev: BLOCKS for those features.
6. **IPFS for cards versus deletion and the Filebase-based press** (`ARCHITECTURE.md` ADR-002, `ipfs_card.md §4`, `press.md §3.4-3.5`, verifier and SDK `IpfsProvider`, `FilebaseIpfsProvider`). Also undecided: which non-card artifacts stay on IPFS (policies are cards now; annotations, attachments, notary programs and room predicates are not). Sev: BLOCKS for cards.
7. **Per-policy press authorization (`approved_presses`, `PressAuthorizations`, `press_card`, `press_signature`) versus one network-wide press list and certificates** (`card_protocol_spec.md` at 12 places, `protocol-objects.md §1, §2`, `press.md`, `registry_contract.md`, `card_verifier.md §7.5`, `derived_card_revocation_propagation.md`). Also the notary-as-press permission has no replacement. Sev: BLOCKS (alpha checklists), LATER (notary).
8. **Time: chain time, `deadline_block`, `registered_at`, and block-timestamp revocation effective dates** (`protocol-objects.md §1 expires_at`, `§15`, notary `§20-34`, `card_verifier.md §7.4`, `key_rotation.md §3` and §5.5, `dns_resolution.md`). Revocation date moving inside the encrypted card removes the independent date the verifier uses. Alpha has one clock. Sev: BLOCKS for revocation semantics, LATER for the rest.
9. **Recovery and rotation: no `forward_to`, `successor` or `past_keys`, no defined recovery if the webvh next key is lost, and an issuer-initiated 72-hour recovery that needs update authority the DID may not grant** (`key_rotation.md §2-§3`, `ipfs_card.md §7`, `update_codes.md` 100-103). The webvh/ML-DSA prototype also failed. Sev: BLOCKS (an alpha needs some answer).
10. **Content-key custody is undefined in the wallet, backup and login layers.** Holder and issuer must both keep the content key (`private_card_format.md §5`), the keyring and backup specs only hold private keys (`ADR-009`, `wallet.md`, `wallet_backup_and_recovery.md`), community key changes need a collection mailbox (`§10.2`), login services and Matrix modules need keys to verify, and auditors and notaries get content keys through `PressIssuanceRecord` and `NotaryInput` with no stated disclosure policy. Sev: BLOCKS (wallet and issuer paths), LATER (login, notary).

**Follow-ups worth confirming.** The briefing says "Wallet and SDKs SHOULD only touch this change through the verifier and presses". This review finds that false for card **creation, signing, keyring and message envelopes**, which are SDK code outside the verifier. It holds only for verification.
