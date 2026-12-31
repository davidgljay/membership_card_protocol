# Review: Phase 2 design for sub-cards and open offers

**Artifact:** `plans/private-card-format/design-subcards-open-offers.md` (reviewed 2026-12-31, commit 61c310d).
**Against:** `private_card_format.md` (PCF) v0.3, `press_registry.md` (PR) v0.3, `subcards.md`, the sub-card and open-offer process specs, `review-4-edge-cases.md`, `review-phase1-crypto.md`, and the Phase 0 and Phase 1 decisions (treated as binding).
**Method:** reading and cross-checking only. Nothing was run. No attack below was demonstrated in code. Beta findings are reasoning about a sketch.

## Verdict: changes required

The overall shape is right: the sub-card document travels with a one-way registry entry, the link is the capability, and alpha validates before one atomic write. No high finding needs a binding decision reopened. Several protections do not work as written, and some privacy claims are false.

| # | Rating | Finding |
|---|---|---|
| H1 | High | No proof of possession: someone else's sub-card key can be registered under another holder |
| H2 | High | The unauthenticated delivery endpoint turns public card ids into DIDs and device lists |
| H3 | High | Senders cannot see epoch or primary revocation, so rogue devices keep receiving messages |
| H4 | High | Stapling and `max_age` have nothing to measure, so an old "active" certificate can hide a deregistration |
| H5 | High | `claim_code_hash` can be brute-forced offline by any link holder |
| H6 | High | Certificate times link each counted claim to its new card; log jitter does not help |
| H7 | High | The issuer cannot fetch the key envelopes it needs, for issued cards or for its own offer |
| H8 | High | The verbatim offer in the proof part makes free text and card fields undeletable |
| M1-M16 | Medium | See below |
| L1-L10 | Low | See below |

---

## High

### H1. Cross-holder replay: the sub-card key never consents to its binding
**Where:** §1.2 `sub_obj`, §1.4 steps 2-6, §1.6 R1-R14, §1.9 V1-V10, §1.10.

The document is signed by the app and the holder, never by the sub-card key. T2 attestation covers only `H(sub.pubkey)`, and the proof is printed in the document, so it can be copied. Today the registry id is the hash of the key alone, so a key registers once. The draft adds `holder.scid` to the id, which removes that uniqueness.

**Attack.** Mallory receives one of Alice's documents. He builds a new one with his own `holder`, an app card he controls or a cooperating app, Alice's `sub.pubkey`, and her copied attestation. R1-R14 pass. Every statement Alice's device signed now verifies under Mallory's document. `messaging_protocol.md` says a signing sub-card "maps to exactly one sender primary card"; that is no longer true. The signed `senders` field would catch this for message envelopes, but V1-V10 never compare it, and other signed objects may not have it.

The same gap affects `kem_pubkey`: neither the key nor the attestation covers it.

**Fix.**
1. Add `sub_signature` by the sub-card key (context `mcp/subcard/v1/pop`) over the document before the other signatures. Check it at the wallet, in R2 and in V4.
2. Bind T2 attestation to `H(label, net, holder.scid, nonce, sub.pubkey, kem_pubkey)`.
3. Require every sub-card statement to sign the holder's identifier or `sub_obj`. Add a V-check that it equals `document.holder.scid` (`SUBCARD_HOLDER_MISMATCH`).
4. Require a fresh key per registration. Delete the §1.8 advice to reuse a device key after recovery. Reuse also undoes an 810 (key compromised) deregistration, because the same key gets a new, active object, and it gives old and new cards the same `route_id`. Item 2 makes the old attestation unusable anyway.

### H2. The delivery endpoint undoes the hashed registry
**Where:** §1.12, §3.1 (`GET /v1/delivery/{card_id}`, authentication "None").

Card ids are public: they are the `card` field of every registry entry. The endpoint returns full sub-card documents, each containing `holder.scid`, app identities, device keys and capabilities.

**Attack.** Scan the registry and query each card id at the known wallet services. The result is a table of card id to DID, with each person's apps and devices and their registry objects. This breaks PCF §1.1 ("scanning the registry does not reveal DIDs"), PCF test 1, and §1.14's claim that someone with only the primary DID learns "nothing about sub-cards". It is also a public version of the directory that decision B1 removed.

**Fix.**
- Require a delivery token derived from something only people shown the card have, for example `H("mcp/delivery/v1", K, service_id)`, with the service storing a hash. This follows the fetch-token rule.
- Return only what a sender needs (`route_id`, `kem_pubkey`), inside the signed manifest of H3, not the full documents.
- Correct §1.12 step 4: a sender then does need the recipient's content key or a token given by the recipient.

### H3. A rogue device keeps receiving messages after an epoch bump, revocation or recovery
**Where:** §1.12 step 2 (senders check V4 and V5 only), §1.8.

Epoch and primary revocation are inside the encrypted primary card. The registry entry stays `active` in both cases, by design. A sender who checks only V4 and V5 cannot tell.

**Attack.** A thief with the primary key registers a sub-card with their own `kem_pubkey` and adds it to the delivery list. The holder rotates keys and bumps the epoch, believing this ends it. The rogue document still passes V4 and V5, and senders keep encrypting a copy to it. The holder may not know its id, so cannot deregister it. Deregistration is also the only thing the service is said to be unable to undo.

**Fix.** Replace the list with a **delivery manifest signed by the primary's current key**: `{net, scid, epoch, seq, issued_at, devices:[{sub_obj, route_id, kem_pubkey}]}`. Senders verify it against the current DID key, reject a lower `seq` than they have seen, and check V5 for each device. When they hold the content key they also run V6 and V7. This limits silent withholding too, because the list itself is signed. After a key rotation the wallet must publish a new manifest before anything else.

### H4. "Fresh" certificates do not exist, so deregistration can be hidden
**Where:** §1.7 last bullet ("a heartbeat"), §1.9 V5 and "Stapling", tests 37 and 29.

A certificate is made once, when the entry is certified. A sub-card registered six months ago has a six-month-old version 0 certificate. Under a 5-minute `max_age` it always fails. If an implementer relaxes that, a deregistered sub-card can be presented with its genuine "active" certificate indefinitely. No spec defines a signed "this is still the latest" statement. The same gap affects ordinary cards.

**Fix.** Define `head_attestation = {net, kind, obj, version, entry_digest, as_of, gov_version}`, signed by a press under its own context. Return it from every head lookup. A staple is the certificate **plus** attestations from the number of presses the read rule needs (one in alpha, four of six in beta), and `max_age` applies to `as_of`. Reject a bare certificate as proof of current state. This belongs in `press_registry.md` §7 for all object kinds.

Even with this, a staple hides a deregistration for up to `max_age`. The suggested 24 hours for messages is long for code 810.

### H5. The claim code gives no protection against the leak it is meant for
**Where:** §2.5 `claim_code_hash`, §2.10, Q9.

The hash and its salt (from `offer_nonce`) are both inside the package, which every link holder can open. A 6-digit or short word code falls to an offline search in under a second. No press rate limit applies. The draft calls this "the best answer to a link leaked into a public channel".

**Fix.** Leave it out of v1. If it is wanted, either require a generated code of at least 128 bits, which is just a second link sent another way, or keep the verifier only at the presses, with a hard limit on failed attempts. The second option trusts the press not to search it. In both cases seal `claim_code` to the readers; `ClaimRequest` currently carries it unsealed.

### H6. Certified time links claims to cards
**Where:** §2.8 timing row, §2.7 step 13, Q10, test 60.

The offer entry and the card entry are certified in one transaction. PR §10 puts a time in each certificate, and certificates are public. Two entries with the same or adjacent times are a direct match, on busy offers as well as quiet ones. Delaying the log line by 60 seconds changes nothing. The press log in the Phase 1.3 spike also records the time and is one hash chain written in the same transaction.

**Consequence.** A scanner can group the cards claimed under one counted offer, learn a community's size, and watch later waves of changes to those cards. "PCF test 1 now holds, apart from the timing residual" understates this.

Two related sources of linkage:
- **New wallet, step 15:** the first sub-card is registered seconds after the card.
- **New device:** a holder with 20 cards registers 20 sub-cards at once, which reveals how many cards one unknown person holds. Create them on first use instead.

**Fix.** Drop the jitter: it adds a crash-unsafe write path (M7) for no benefit. State plainly that counted claims are linkable to the cards they create, and offer uncounted offers with a short expiry where that matters. If the owner wants real protection, publish coarse certificate times and keep exact time private to the press, but that affects expiry and the beta median, so it is a separate decision.

### H7. Issuers cannot collect the keys sealed to them
**Where:** §2.5 "Issuer envelope", §2.7 steps 10 and 14, §1.11, test 56.

- **Issued cards.** The issuer's envelope with `K` is in the card blob's header. Fetching the blob requires a token derived from `K`. The mailbox notice carries only "DID, version, envelope index". So the issuer of an open-offer card never gets `K` and cannot revoke it. That defeats Phase 0 Q3 and PCF test 14.
- **Offers.** An issuer who lost the link must fetch the package to recover `k`, but the fetch token is derived from `k`.

**Fix.** Put the actual sealed envelope, plus the blob hash, in the mailbox notice (the press copies it; it is certified by the blob hash). Also allow a **header-only** fetch authenticated by a signature from a recipient's DID key. Keep `k` in the issuer's keyring backup.

### H8. Copying the offer into the proof part breaks deletion
**Where:** §2.7 step 10 ("the verbatim offer document" in the proof part), §2.5.

PCF §6.1: deletion removes only the content part, and "no free text should be allowed" in the proof part. The offer contains `proposed_fields`, `display_message`, `terms` and `redirect_url`. Every card issued under it keeps these for good, in every version, even after a clean version is published and old content deleted. That defeats the owner's rule for removing personal information.

The offer package has a similar problem. Rotation must keep the same signed offer, and the latest package can never be deleted as drafted (B5). So harmful text in an offer can never be removed.

**Fix.**
- Split the offer: a signed **core** (issuer, policy, limits, nonce, `details_hash`) and **details** (fields and all text) with a salt. The proof part carries the core. The content part carries the details. `offer_id` is computed over the signed core.
- Let a **revoked** offer's package be deleted. Its revocation is public and permanent, so deletion cannot stand in for it, and the "latest version" rule was made for cards. Ask the owner to confirm (see "Missing owner questions").

---

## Medium

### Sub-cards

**M1. Old keys keep their power after rotation.** R2, R3, D2, D3 and P2 accept any `key_ref` in the DID log. R3 checks only `request_signature` against the current key.
- A stolen, rotated-out **app** key can still sign documents that show the real app's identity on the consent screen.
- A stolen, rotated-out **issuer** key can still publish offers.
- A stolen, rotated-out **primary or app** key can permanently deregister any sub-card whose document it has.

*Fix:* at certification, every signing `key_ref` must be the current one, checked inside the transaction. For a revoked card, accept its last key for deregistration. Verifiers keep accepting historic keys, because the entry proves the check was made. The wallet must check this for the app key as well.

**M2. `subcard_epoch` has no rules on who changes it or in which direction.** Today only the holder's own key may change the sub-card directory, whatever the community's `update_policy` says. The draft drops that rule. An issuer allowed to update the card could raise the epoch (kill every device) or lower it (revive old ones). A community whose policy forbids holder updates could block a needed bump. *Fix:* the epoch never decreases; only the holder's current key can change it; the change is always allowed for a live card. Readers and verifiers enforce it. Require a key rotation in the same or an earlier version when the bump is for compromise, otherwise the thief re-registers at the new epoch.

**M3. Backdated statements, and inconsistent treatment of old ones.** V5 lets the caller accept a statement that "predates" deregistration, but the statement's time is chosen by whoever holds the key. A thief backdates it. In contrast, an epoch bump or primary revocation rejects **all** past statements, including good ones. *Fix:* reject by default. Accept an old statement only if the relying party has its own trusted record of receiving it before the deregistration, and apply the same rule to V6 and V7. Document that an epoch bump invalidates the holder's past signatures.

**M4. The alarm can be silenced by the thief it is meant to expose.** The mailbox is read and emptied using the primary key. A thief with that key registers a sub-card and deletes the notice. Filling the 256-item limit also works. The same limit drops `card_issued` notices for an offer with more than 256 claims, and could drop community key updates (PCF §10.2). *Fix:* security notices cannot be deleted early and stay 30 days; each device keeps its own read position; use separate queues; never drop issuance or key-delivery items. Add an `offer_published` notice, because a rogue offer signed with a stolen issuer key currently raises no alarm.

**M5. Inner version checks are missing.** The crypto review's H1 showed that an old signed proof can be re-encrypted as the newest version, hiding a revocation. R5, V6 and C8 check the inner DID only. *Fix:* also require the version and `prev` inside the card to equal the registry entry, and treat missing content on the latest version as a failure (crypto review H2). Do the same for every ancestor and app card.

**M6. The app chain goes stale.** Documents carry fixed content keys for app and certifier cards and cannot be changed. If any of those cards changes its content key, V10 fails for every sub-card of that app at once. *Fix:* the certifier policy forbids content-key changes on the public-read app branch, or presentations may carry current app-chain keys alongside the document.

**M7. Alpha rollback protection is incomplete and cannot work as described.** (§1.7)
- The off-site copy is said to be "synchronous with the transaction". Phase 1.3 found that nothing may be awaited outside storage during a transaction.
- Only "terminal entries" are journaled. After a restore from backup, card revocations, epoch bumps, offer rotations and **claim counts** roll back. An offer at 100 of 100 could reopen with most places free.

*Fix:* journal **every** entry and certificate; they are small and public. Write an outbox row in the same transaction, ship it, and return success only after the off-site store confirms. After a restore, refuse writes until the journal is replayed to its last known head.

**M8. Re-seeding from a holder's deregistration certificate needs limits.** A genuine certificate is safe. But a stolen **alpha** press key could sign a backdated deregistration for any object, and permanence makes it irreversible. *Fix:* accept only when supplied with the version 0 entry it extends. After beta starts, accept a single-signature certificate only if it is included in the signed alpha cut-over log head.

**M9. Privacy statements in §1.14 are wrong in three places.**
- "A relay cannot join `route_id` to `sub_obj`": the wallet service holds the documents, so it can compute both.
- `doc_hash` is a public field of the registry entry. Sending it as the short reference (§1.9, §1.15 A4) links a message to an entry wherever it is visible. Keep it inside the encrypted envelope.
- "The press discards the document" conflicts with R12 and P9, which need a per-card count of active sub-cards and offers. Say what is kept. Use a counter by card id, not a list of objects.

### Open offers

**M10. Rotation is oversold.** §2.3 and §2.10 say issuers cut off a leaked link by rotation. Rotation stops new **claims**. Anyone who opened the old link keeps the content keys for the policy, the issuer's own card and every ancestor. Those keys also open **future** versions until each card changes its key. Accepting the disclosure was decided (Phase 0 Q10), but the lasting access must be stated. *Fix:* correct the text, recommend issuing offers from a role card with little personal data (PCF §10.3), and tell communities that ending read access takes a community key change.

**M11. Rate limits let outsiders block an offer, and contradict the tests.**
- `offer_obj` is public. The "global per-offer request limit" lets anyone without the link send junk and lock out real claimants.
- The default of 10 claims a minute fails tests 48 (25 concurrent), 49 (100 concurrent) and 57 (20 people at once).
- `claim_rate` is said to be settable in the offer document, which has no such field.

*Fix:* first check a cheap proof of `k` (a MAC over the request), and count nothing that fails it. Return "retry after" instead of an error. Raise the default or make it issuer-set, add the field, and align the tests.

**M12. Offer checks and update orders have gaps.**
- No check says the entry's `max` equals the document's `max_acceptances`, at publish or claim. C3 covers only expiry. A wrong copy would let every later check pass. Later verifiers should compare with the document too.
- Rotation does not say the new package must contain the **same** signed offer. Require `offer_obj` to be recomputed from it.
- §2.6 and §2.12 define different `OfferUpdateOrder` fields. Neither says how `k2` reaches the readers.
- The policy holder is meant to be able to revoke only, but the wire object allows that role to rotate.
- Orders should name the current version or `prev`.

**M13. Validation and the write are separated.** Signature checks, chain checks and platform attestation run before the transaction, and other requests run in between. *Fix:* inside the transaction, re-read and compare everything relied on: offer head, issuer, policy and ancestor heads, the primary head and its epoch, `scid` unused, counters and time. Any change means re-validate. Do the heavy checks in the stateless Worker so the single object is not blocked.

**M14. Lost responses strand the claimant.** If the reply to a successful claim is lost, a retry gets `SCID_IN_USE`, and the wallet cannot tell success from failure. *Fix:* make claim, registration and deregistration idempotent. The same request digest returns the stored certificates.

**M15. Headers name the parties in plain text.** The package header has `to: "<issuer scid>"`. If card blobs do the same, a press, a backup or a leaked blob shows who issued each card, so cards can be grouped by community without any key. *Fix:* use opaque recipient tags, for example `H(label, K, recipient scid)`. Recipients find theirs through the mailbox notice.

**M16. The beta pair vote is not safe as sketched, and the reason for rejecting the alternative is weak.** One voting instance is keyed by `(offer_obj, version+1)`, yet it also certifies the card's version 0. A claimant can submit the same new card, with different contents, to two offers. Two instances could then certify two different version 0 entries for one card. Making it safe needs locks on both objects, which lets a claimant jam an offer on purpose. Conversely, "garbage claims burn slots" applies only if a place is reserved **before** the card is checked. If readers fully validate the card and store its blob first, a claim certificate can always be completed by any press. *Fix:* do not choose now. Record two requirements: no place is taken before full validation, and one card can have only one version 0. Decide with the model check.

---

## Low

- **L1. No network id in signed objects.** Documents, requests, orders, offers and claims are signed without `net`, so a test-network signature may be valid on the real one. Put `net` in every signed object. Add an expiry to `SubCardRegisterRequest`.
- **L2. Fetch token.** The offer token is the same at every press and can be replayed, which the crypto review's M4 advised against. Bind it to `offer_obj` and the press id, and have readers recompute what is stored.
- **L3. The link's `p` is untrusted.** A crafted link can send the wallet to any server, exposing its IP address. Check `p` against the governance press list first. The fragment also stays private only if the router's own script is honest: that script reads it, and it now carries a real capability. §2.3's "nothing" is too strong.
- **L4. Contradictions to fix.** Step 12 sends `s`; §2.12 says it is not in the request. "Absent means no limit" conflicts with defaults of 20 offers and `allow_unbounded: false`. §3.1 says both one Durable Object per object and one for the whole press; only the second gives the atomic write.
- **L5. Lost requirement.** `subcards.md` Step 5 requires a separate domain-admin signature when the primary is a DNS admin card. The draft does not mention it. State that it is deferred with domains, and refuse such primaries until then.
- **L6. Who signs offers changes.** Today the issuer's sub-card signs. The draft uses the card's own key without saying so. That is safer, but it needs the primary key for each offer.
- **L7. Regex limits.** `limitations` patterns come from apps and run on every verifier. Require a linear-time engine and a length limit.
- **L8. Clock faults.** Refusing a time earlier than the last one means a clock that once jumped ahead blocks later updates, including revocations. Alarm and clamp for revocations and deregistrations.
- **L9. Issuer status at claim time.** V-O1 to V-O5 do not say what happens when the issuer was already revoked at claim time. Add a check against the revocation date in the issuer's card.
- **L10. Attestation proof.** `subcards.md` accepts T2 only if the proof verifies. V10 checks only the level. Say whether verifiers check the proof or rely on the press.

---

## Attacks asked about: result

| Question | Result |
|---|---|
| Forge a sub-card without the primary key | Not possible. Needs both holder signatures |
| Rebind a key to another holder | **Possible** (H1) |
| Replay after recovery or key change | Old documents fail V6 or V7 for full verifiers; **not for message senders** (H3). Old keys: M1 |
| Undo a deregistration | Not at an honest press. **Hidden by an old certificate** (H4), **rolled back by a restore** (M7), **bypassed by key reuse** (H1, item 4) |
| Misuse a holder-held deregistration certificate | A genuine one only states the truth. Risk is a stolen alpha key (M8) |
| Link or brute-force the claim commitment | Not from the commitment: `s` is 128 random bits. Linked by time instead (H6). Anyone shown a card can find its offer's public counters, because the card contains the offer |
| Replay or front-run a claim | Not possible to alter: the new card's key signs it. A malicious press can drop it and claim for itself, since it sees `k`. Unavoidable with one press; state it |
| Burn places with garbage | Not in alpha. Valid cards from bots, and blocking by junk requests: M11 |
| Exceed capacity | Not under concurrent claims in one object. Possible after a restore (M7) or if `max` is copied wrongly (M12) |
| Rotation correctness | Epoch and `k` checks are right for claims. Reading is not cut off (M10) |
| Expiry | Sound in alpha. Note L8 |
| Cascade on primary revocation | Sound for full verifiers, not for senders (H3) |

## Conflicts with binding decisions

| Decision | Result |
|---|---|
| No `active_subcards` directory | Kept in the card, but the open delivery list recreates it publicly (H2) |
| Hashed registry reveals no DIDs | Broken by H2 |
| Latest card version never deletable | Kept. Its purpose, cleaning up personal data, is defeated by H8 |
| Key envelopes in the blob header | Kept, but recipients cannot reach them (H7) |
| Presses never keep content keys | Kept |
| Revoked cards never reactivate | Kept, except through a restore (M7) |
| Fetch token required | Kept, with a replayable token (L2) |

## Feasibility

- **Alpha:** the two-entry write works in the single press object, as Phase 1.3 showed for one entry. It has not been tested with two entries plus the real checks. Needs M7, M13 and M14.
- **Load:** all claims, reads and mailboxes share one thread. Keep checks and cacheable reads outside it. Measure test 57 with real ML-DSA signatures.
- **Beta:** cross-press counts are approximate, as the draft admits. The claim vote is open (M16).

---

## The 12 questions

| # | Draft | My answer | Why |
|---|---|---|---|
| Q1 Who may deregister | (b) all three | **Differs: (c)** holder and sub-card key | The wallet's own app card is the `app` on every device sub-card, so one stolen vendor key could permanently kill every user's devices. An app can already remove itself with the sub-card key, and a compromised app is stopped by revoking its card. If (b) is kept, require the current app key and notify the holder |
| Q2 Finding devices | (A) wallet service | **(A), changed** | Only with a signed manifest and a delivery token (H2, H3) |
| Q3 `subcard_epoch` | yes | **Yes, with M2's rules** | Tell the owner that it also invalidates past signatures |
| Q4 Alarm | mailbox | **Yes, with M4's rules** | As drafted the thief can delete the alarm |
| Q5 App branch public-read | yes | **Yes**, for that branch only | It is an exception to "community cards are private", so it needs explicit approval. Forbid key changes on it (M6) |
| Q6 Plaintext counters | yes | **Yes, with a corrected explanation** | "Shows nothing that names a community" is too weak. Say that claims can be grouped with their cards (H6) |
| Q7 Register at publication | yes | **Yes** | Also notify the issuer (M4) |
| Q8 Caps and kill switch | add | **Yes** | Fix the defaults (L4) and rate limit (M11) |
| Q9 Claim code | include | **Differs: not in v1** | A short code gives no protection (H5) |
| Q10 Timing link | both | **Differs: (a)** accept and disclose | Jitter does not work (H6) |
| Q11 Beta claim vote | pair vote | **Differs: decide later** | Record the two requirements and model both (M16) |
| Q12 First device sub-card | defer | **Yes** | Also define the wallet account id: Phase 0 said it equals the card id, but the account exists before any card. Avoid treating the first community card as the wallet's main card, since its issuer could then disable the wallet's devices by revoking it |

**Which are real owner decisions:** Q1, Q3, Q5, Q6, Q8, Q10 and Q12. Q2, Q4, Q7 and Q11 are engineering choices to report, not ask. Q9 disappears if the code is dropped.

**Missing owner questions:**
1. May a revoked offer's package be deleted, although it is the latest version? Recommended: yes (H8).
2. Is it acceptable that someone who opened a leaked link can keep reading later versions of the policy and issuer cards until those cards change keys? Recommended: yes, stated clearly to communities (M10).
3. Should an epoch bump invalidate all earlier signatures from the holder's devices? Recommended: yes, except where the other party has its own record of receipt (M3).

## Tests to add

- Register another holder's key with a copied attestation: refused.
- Query delivery for every public card id without a token: nothing returned.
- After an epoch bump, a sender does not encrypt to an older device.
- A bare version 0 certificate for a deregistered sub-card: refused as proof of current state.
- The issuer gets `K` for a card claimed while it was offline, then revokes that card.
- Rotated-out app, primary and issuer keys: refused for new registrations, deregistrations and offers.
- Restore an old backup: claim counts, card revocations and epochs are all current before writes resume.
- Lose the reply to a claim and retry: same certificates, one card, one place used.
- Junk requests without `k` do not slow or block a valid claim.
- Lowering the epoch, or an issuer changing it: refused.
- Delete an old version of an open-offer card: no offer text or fields remain in its proof part.
- The same new card submitted to two offers: one version 0 only.
- Test 31 should cover all entry types. Test 60 should compare certificate times, not log position.

## Checked and found sound

- `sub_obj` and `offer_obj` cannot be guessed from the registry, and nobody else can take a victim's object id under the same holder.
- One-way state machine, terminal rule, and hash-only entries that a deletion order cannot reach.
- `doc_hash` binds the entry to one complete document; a swapped app-chain key breaks the signatures.
- The claim commitment has no circular dependency and cannot be tested without `s`.
- Validate-then-write consumes nothing on failure in alpha.
- Routine primary key rotation leaves documents valid.
- Uncounted offers write nothing per claim on the offer.
- Expiry uses certified time with no block numbers.
