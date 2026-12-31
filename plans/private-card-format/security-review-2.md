# Second security review: private card format (Phase 3.5)

**Date:** 2026-12-31. **Text reviewed:** commit `7242bf7`, the head of `origin/press-registry-spec`.
**Scope:** `private_card_format.md` 0.4 (PCF), `press_registry.md` 0.4 (PR), the sub-card and open-offer design revision 3 (DSO), the fix log, the owner decisions, the earlier reviews and the three spikes.
**Method:** reading and cross-checking against the current text. Three things were run, on a scratch copy outside the repo (§7), and are marked "Demonstrated". Everything else is reasoning. Beta voting was not re-analysed.

## Verdict: not ready to freeze

**No, not for Phase 4 or Phase 5 as the text stands.** The structure is sound and I found no critical issue. But several fixes from the first review do not do what the fix log says. The most serious is that the recovery key fails in the case it was added for.

The remaining fixes are edits, not a redesign. §8 lists the conditions. Work that does not depend on them can start now.

| ID | Rating | Finding |
|---|---|---|
| H1 | High | A thief who rotates first can drop the recovery key, and the owner is locked out (demonstrated) |
| H2 | High | The latest version carries no issuer signature, so a press can invent members unnoticed |
| H3 | High | **[TOUCHES DECISION, optional part]** One stolen issuer key moves every member's accounts at once |
| H4 | High | An issuer who lost their keyring can take back the DID but cannot revoke or update any card |
| H5 | High | A retired, stolen key can still sign card updates, revocation orders and links |
| H6 | High | A thief can permanently revoke an issuer, policy or root card, and no recovery undoes it |
| H7 | High | **[TOUCHES DECISION]** The governance delay can be bypassed by backdating |
| H8 | High | The freeze can be held forever, is hidden from verifiers, and blocks emergency recovery |
| M1 | Medium | **[TOUCHES DECISION, part]** A revocation made after governance expiry gets an invalid certificate |
| M2-M16 | Medium | See §3 |
| L1-L9 | Low | See §4 |

---

## 1. Did the first review's fixes work?

All High and Medium rows of the fix log were checked. "Closed" means the text is there and does the job.

| Finding | Result | Why |
|---|---|---|
| H1 same-DID recovery | **Partial, new problems** | New H1, H4, H6 |
| H2 committee and limited keys | **Partial** | The delay rule fails (H7). List pinning contradicts itself (M5). Q2 is still marked pending although the owner accepted it |
| H3 successor link | Applied as the owner chose; **gaps** | H3 below |
| H4 freeze | The race is closed for issuers; **new problems** | H8, M2 |
| H5 presentation | Closed, with one missing wallet rule | M9 |
| H6 wallet theft | **Not closed** | PCF §3.5 "the owner uses the recovery key to take the DID back" is false today (H1) |
| H7 update key alone | Closed for the update key | The new signer rule does not cover other updates (H5) |
| H8 checkpoints | **Partial** | No checkpoint format, no field for the final checkpoint, nothing for the auditor to check (M6) |
| H9 hot primary key | **Partial** | The press cannot know the device keys it must seal to (M7) |
| H10 restore | **Partial** | Up to an hour of loss goes unseen, and there is no way out of the closed state (M8) |
| M1 community key change | Closed (disclosed) | |
| M2 un-revocation | Applied | The verifier check cannot work as written (M3) |
| M3 no redaction power | Applied as decided | Lost the rule that fixed the revocation date (M3) |
| M4 claim receipt | Closed (partial detection, disclosed) | |
| M5 `did_log` | Closed | Recomputed; a scanner cannot test guesses |
| M6 account key | Closed in DSO | `wallet_backup_and_recovery.md` still to be changed in Phase 4 |
| M7 rogue offers | **Partial** | No message exists for "confirm" (M10) |
| M8 governance expiry | **Partial** | M1 below |
| M9 verifier results | **Partial** | No result for a forged card (M4) |
| M10 journal encryption | Closed | |
| M11 limits | **Partial** | Card limits have no values anywhere (M11) |
| M12 hash table | **Partial** | Several inputs are missing (M12) |
| M13, M14 | Closed | |
| M15 fetch proof | Closed | Small gap (L2) |
| M16 envelopes | **Partial** | Header fetch reopens bulk collection (M13) |
| L1-L8 | Closed | |
| Crypto H1, H2, M2, L1 | Closed | |
| Crypto M1 | **Contradicts crypto H1** | H2 below |
| Crypto L2 (commit to AAD) | **Claim is false**, demonstrated | L1 below |

The three published test vectors reproduce. Test numbers run 1 to 129 with no gaps or repeats across PCF and DSO.

---

## 2. High findings

### H1. A thief who rotates first can drop the recovery key
**Where:** PCF §3.2, §3.5 ("committed in the first log entry and in every later entry"), test 99; PR §6.3, §8.4.

Each did:webvh entry sets its own list of next-key hashes. The spec says the recovery hash is in every entry, but no press or verifier check requires it. A thief with the unlocked wallet holds the current card key and the daily next key, which pass every listed check.

**Demonstrated** with the pinned library, using two commitments, daily and recovery:

| Step | Result |
|---|---|
| Owner recovers before any theft | Accepted |
| Thief rotates and keeps the recovery hash; owner recovers | Accepted |
| Thief rotates and **leaves out** the recovery hash | Accepted by the library and by our own verifier |
| Owner then tries to recover | **Refused**: "Not found in nextKeyHashes" |

The owner cannot fork from the earlier entry either, because presses require the log to extend the certified one. The thief can also commit a recovery key of his own.

There is a second gap. The list is unlabelled hashes, so nobody can tell whether an issuer card has a recovery key. "A card without a committed recovery key is not accepted as an issuer" cannot be checked.

**Fix (PCF §3.2, §3.5; PR §6.3 item 6, §8.4):**
- Mark the recovery hash, for example by a fixed position in the list plus a `recovery_commitment` field in the signed proof part.
- An entry not signed by the recovery key must repeat the same recovery hash. **Only the recovery key can change or remove it.** Presses and verifiers both check this over the whole log.
- Using the recovery key reveals it, so the same entry must commit a new one.
- Rewrite test 99 so that the thief tries to drop the hash.

### H2. The latest version does not prove that the issuer ever approved the card
**Where:** PCF §2.1 step 1, §2.3 step 6, §4.2 ("A signature is not carried forward from an earlier version"), test 88; PR §6.4.

The issuer signs version 0. Later versions are signed by whoever made the update. Because signatures are never carried forward, a card last updated by its holder contains only the holder's signature. Verifiers read only the latest version, and a full-history check is optional.

**Scenario.** A hostile press, or someone with its key, works with an outsider. They certify version 1 of a card that names a real community as issuer, signed by the outsider only. Every required verifier check passes. PR §6.4 says two dishonest readers "cannot invent one nobody signed". They can, and no verifier following the required steps will notice. Accepted risk 4 covers breaking policy, not inventing members.

The same text contradicts test 88. A content key change is a new version with a new `prev`, so old signatures do not cover it, yet the test says every signature stays valid.

**Fix (PCF §4.2, §2.3, §2.1):**
- Every version carries an unchanged **issuance block**: the signed version 0 terms with the issuer's and holder's signatures. For open-offer cards it also carries the issuer-signed offer core.
- Verifiers check the block on every version, including that its DID, policy and issuer equal the current ones, and that the issuer key was valid when version 0 was certified.
- Keep the per-version updater signature as it is. Correct test 88 to say that the issuance block stays valid and the updater signs again.
- Cost: about 5 KB per version.

### H3. A stolen issuer key moves every member's accounts at once
**[TOUCHES DECISION: only option 5 below, Q4]** **Where:** PCF §3.5, §7.3, test 106; PR §10.2.

An issuer can already issue and revoke. With immediate links it can now also **take over accounts**. A thief with the issuer's key issues a card to himself for each member, revokes the member's card and signs a link. Every login site then moves the account.

**What limits this today:** almost nothing.
- PR §10.2 asks for per-issuer rates but gives no numbers, and revocations are never rate limited.
- No notice about a link goes to the old holder.
- The spec does not say the old card must be revoked before a link counts.
- It does not say a site must check that the issuer key was current (H5).
- Two links can name the same old card and two different new ones.
- Rotating the issuer key as "compromised" freezes offers but does not cancel links.

**Fix, keeping "issuer-signed, no waiting period":**
1. **The link must be in both cards.** It counts only if the old card's latest version is revoked and its issuer-signed `successor` field names the new card, and the new card's `replaces` names the old one. Revoked cards are now updatable by the issuer, so this is possible. It gives one successor per card and a certified time, and the issuer can correct it later.
2. The issuer's key must be current when the old card's entry is certified.
3. Post a `successor_link` notice to the old card's `security` queue and to the holder's other channels.
4. Set a limit on links per issuer per day. Above it, require the issuer's **recovery key**. A "compromised" rotation suspends links made since a stated time until the new key confirms them. Sites keep the old binding so that a move can be undone.
5. **[TOUCHES DECISION]** Optional and stronger: the old holder's key, or the issuer's recovery key, must co-sign every link. That adds no wait, but it changes "issuer only".

### H4. Same-DID recovery does not give back the issuer's reading keys
**Where:** PCF §3.5 ("every key envelope sealed to it, stays valid"), test 98, §7.2 steps 1 and 4.

The recovery key only **signs**. Envelopes are sealed to a separate receiving key, whose secret is in the keyring. If the keyring is lost, recovery returns the DID but not that secret.

**Scenario.** A community officer loses every device and the backup, then recovers with the offline key. Their 300 members' envelopes are sealed to the lost receiving key. The officer cannot open a head, cannot name a version they can open, and so cannot freeze, revoke or update any card. That is the case first-review H1 was meant to solve.

Theft has the mirror problem: a thief who copied the old receiving key can still open every existing envelope after recovery.

**Fix (PCF §3.5, §4.3, §7.2):**
- For cards that must have a recovery key, also publish an offline **recovery receiving key**. Every version of a card they issue carries an envelope to it.
- After a recovery following theft, the issuer re-seals cards to the new receiving key and changes content keys, starting with its own card.
- Define "destroy old receiving keys after collection" as: after the issuer has backed up the key of **every** card whose head still names the old one.
- Correct test 98.

### H5. Retired keys keep their power over cards
**Where:** PCF §4.4, §7.2 step 2, §7.3; PR §6.1 item 5, §6.3 item 5. Compare DSO §0.2 (current-key rule).

DSO requires the signer's **current** key for sub-cards and offers. PCF requires it for deletion orders only. For card updates, revocation orders and successor links, the header "names" a key version and the press checks "the public key in the updater's DID log", which still lists retired keys.

**Scenario.** An issuer's key is stolen. The issuer rotates as told. The thief keeps signing with the old key: revoking members, editing cards and signing links. Rotation does not end the theft.

The older rule that the updater's own card must not be revoked (`card_protocol_spec.md`, update step 3) is also missing from PR §6.1.

**Fix (PCF §4.4, §7.2, §7.3; PR §6.1, §6.3, §8.4):** move the current-key rule to PCF §4.0 and apply it to every signed request. Check it inside the transaction, together with "the signer's card is not revoked". For key changes, the signer is the key in the certified log just before the change. Add a test for each kind of request.

### H6. A thief can destroy an issuer, policy or root card for good
**Where:** PCF §3.5, §7.1; PR §8.4; `card_protocol_spec.md` `revocation_permissions` (default: the holder may use 8xx codes).

Revocation is final. By default a holder can revoke their own card with the daily key. A thief with a community issuer's key does so in one request. The recovery key returns a dead card, and every member's chain fails for good. The required recovery key therefore does not protect these cards against sabotage.

**Fix (PCF §3.5, §7.1; PR §8.4):** for any card that must have a recovery key, a self-revocation needs the recovery key, or the issuer above it. Members keep today's rule. "Revoked never reactivates" is unchanged. The recovery key can still be stolen or misused; that is a residual risk.

### H7. The governance delay can be bypassed by backdating
**[TOUCHES DECISION: gives the independent holder of Q9 an active role]** **Where:** PR §8.1 "Delay rule", §8.2, §8.3, §10, test 119.

The rule compares the new `not_before` with the **previous record's** `not_before`. A record is normally weeks old. If the last one started 60 days ago, a record signed today may say it began 53 days ago. It passes the check and takes effect at once. "A flood of bad presses is visible first" does not hold.

The rule also covers only added presses and rule changes. A new committee, new root policies, new limited keys, new DID hosts, a new independent holder and a changed `f` have no delay at all. Whoever captures the committee can replace it, and the auditor, in one step.

**Fix (PR §8.1 to §8.3):**
- Count the delay from when the record was **first published**, as time-stamped and signed by the independent holder. The effective time is the later of `not_before` and that time plus the delay.
- Use the holder named in the **previous** record.
- Apply the delay to every change that adds trust. Press removal stays immediate.
- Say what clients do if the holder has not seen a record. "Suspect" is not a result code.
- If the holder must not be able to block changes, let a longer unwitnessed delay be the fallback, measured by each client from when it first saw the record.

### H8. The freeze can be permanent, is hidden, and blocks recovery
**Where:** PCF §7.2 steps 3, 6 and 7; PR §5.4, §7 (last paragraph before "Offline verification").

PCF says the freeze "adds no new power" because the issuer could revoke anyway. That is not right. A revocation is final, dated and visible to anyone who can open the card. A freeze is silent, has no cap on renewals and never has to end in a revocation.

- **Lock-out.** A hostile or stolen issuer key can renew for years. The holder cannot update, change keys or raise the epoch.
- **It helps a thief.** If the holder's key is stolen while the card is frozen, even the recovery key is refused (`CARD_FROZEN`). The thief keeps using the card for the whole freeze.
- **Mass freeze.** There is no stated rate, and PR §13 item 13 says limits never block a revocation. One stolen issuer key can freeze a whole community.
- **No way out.** An honest mistake cannot be cancelled for 7 days.
- **Replay.** The order has an expiry but no maximum, and nothing says order ids are remembered. A saved order could freeze the card again.
- **Verifiers still see `valid`.** PCF says the freeze is private to presses. PR §7 says a press "should tell anyone who proves they can open the card". These conflict, and §7.1 has no result for it.

**Fix (PCF §7.2, §7.1; PR §5.4, §7, §10.2):**
1. Allow one kind of update during a freeze: a key change signed by the committed **recovery key** that raises the epoch and keeps the same content key. The issuer's envelope still opens, so the revocation race does not return.
2. Allow one renewal, so 14 days at most. After that the same issuer cannot freeze the card again for 30 days, unless it sends the revoked version.
3. The issuer's current key can cancel. A "compromised" issuer rotation ends all freezes made with older keys.
4. Orders expire within 10 minutes of signing, and ids are remembered at least that long.
5. Limit open freezes per issuer. Reserve capacity for complete revocations, which need no freeze.
6. Choose one rule for verifiers. I recommend a signed `revocation_pending` flag, given only to someone with a valid fetch proof.

---

## 3. Medium findings

**M1. A revocation after governance expiry gets an invalid certificate.** PR §8.5 allows revocation after expiry. PR §5.7 and §10 accept a certificate only if its time is inside the record's period. So the revocation is certified and then rejected by every verifier, even after renewal. An implementation that skips invalid entries falls back to the last unrevoked version. Two side effects: any card entry made in that period is recognisably a revocation, and an owner whose keys are stolen cannot rotate until renewal.
*Fix:* accept a later certificate time only when the opened content is trust-reducing, and never fall back past a head whose certificate fails. State the privacy loss. **[TOUCHES DECISION, Q10]** Add recovery-key rotations to the actions allowed after expiry.

**M2. Only the issuer can beat a holder who keeps changing keys.** PCF §7.2 step 2 requires the signer to be the card's issuer. Policies may also let others revoke, such as moderators. They cannot freeze, so the original race remains for them. They may also have no key: §4.3 gives envelopes to parties named for "updates or deletion", not revocation. And a policy names a **rule** ("holds a moderator card"), not a list of people, so the updater cannot know whom to seal to, and a header holds at most 8 envelopes. Cleaning a revoked card (Q7 follow-up) depends on the same missing key.
*Fix:* policies list up to six concrete `key_recipients` by card id. State whether non-issuer revokers may freeze (owner question 4).

**M3. "Must stay revoked" leaves other important fields open.** PCF §7.1 and PR §8.4 fix only the revoked flag. A permitted updater can still move the revocation date (making later signatures look good, or earlier ones bad), change the reason, change keys, or add a `successor` pointer to a card of their choice. Separately, presses report `REVOKED_FINAL`, but a verifier that reads only the latest version cannot see that an earlier one was revoked.
*Fix:* after revocation, freeze the policy, issuer, epoch, DID keys and revocation code. The date may only be corrected by the issuer, with both dates kept. Only the issuer may set `successor`. Other parties may only remove or replace content. Verifiers remember "seen revoked" per card, as they already remember the highest version.

**M4. The eight results leave out the most basic failure.** PCF §7.1 says software returns exactly one of eight results. None covers a bad signature, a broken chain, a policy violation or a bad certificate. PCF §10.2 needs "community status cannot be confirmed", which is missing too, as is M1's case. An implementer has to choose a wrong result. `REVOKED_FINAL` and `PRESS_RULE_VIOLATION` are described as verifier reports but are not in the list. DSO's result says it uses the same codes.
*Fix:* add `invalid` (with a reason code) and `chain_unconfirmed`, plus `revocation_pending` if H8 item 6 is adopted. Fix the order in which results take priority. Use one naming style.

**M5. The app and login-site lists are pinned and unpinned at once.** PR §8.1 says the record's `latest_hash` "pins the current one" and also that a new app needs no new governance version. Both cannot be true. If the hash is strict, limited keys are useless. If it is ignored, a press can serve an older list for up to 30 days and bring back a removed app or site. The **login-site list has no format, context or hash label in any document**. A stolen login-site key can add a phishing domain.
*Fix:* the record gives a **minimum** version. The current version of each list is also published through the independent holder. Give both lists a full schema with `net`, version and previous hash. An app counts only if its own card signatures chain to the root, not because the list names a `parent`. Show new login sites publicly before use.

**M6. The outside witness is named but not specified.** PR §3.2 and §10 need signed checkpoints, but there is no format or signature context. The governance record has no field for a retired press's **final checkpoint**, so the backdating fix cannot be carried out. PR §10 says head attestations carry the log position and root; the schemas in PR §7 and DSO §1.9 do not. It is not said what a log leaf is, and the certificate contains its own log receipts, which is circular. The holder "keeps copies" but is not told to check that each checkpoint extends the last.
*Fix:* define the checkpoint, the leaf (certificate without `log`) and `retired_presses[{press_id, key, final_checkpoint}]`. Add size and root to attestations. The holder checks consistency and counter-signs. A certificate counts under an old record only up to the time the next record took effect.

**M7. The press cannot seal notices to device keys.** DSO §1.11 seals each notice to every active device's key and lets a device sub-card collect. DSO §1.14 says the press keeps only counters, with no list of sub-cards, and discards the documents. It therefore does not know the device keys, and it cannot check that a device belongs to the card without the card's content key.
*Fix:* the primary signs a mailbox recipient list (device object id, receiving key, epoch, sequence number) and the press stores it. Correct the privacy table: the press then knows each card's devices. Alternatively, have the wallet service pass notices on.

**M8. Restore has a blind hour and no exit.** Checkpoints are hourly. A journal cut short after the last one looks complete, so revocations from the final hour can vanish. In the other direction, an update that returned `committed_not_backed_up` can be in a checkpoint but not in the journal. After a store loss the press then refuses to serve **permanently**, which with one press ends all revocation. "In order" and "everything before the deletions" also conflict, and a journal whose blobs were deleted by order would count as a failed item.
*Fix:* send a checkpoint to the holder with every trust-reducing action, not only hourly. Add a committee-signed gap procedure listing the lost range, after which affected cards need their issuer's confirmation. Record deleted blobs as tombstones that replay successfully.

**M9. Verifier binding depends on a rule the wallet is not given.** PCF §2.2 stops forwarding. It does not stop live relay: Mallory asks Alice to sign a presentation with Bob's name and Bob's nonce. Login is protected by the domain check in `card_login.md`; other uses are not.
*Fix:* the wallet takes `verifier` from an authenticated source only (the connection's origin, or a request signed by the verifier's card), never from unsigned text, and shows it to the user. Define how a one-way message lists its recipients, since the object has only one `verifier` field.

**M10. An issuer's key rotation breaks open offers.** DSO §2.7 step 4 requires the offer to be signed by the issuer's **current** key, so a routine rotation makes every open offer fail. After a "compromised" rotation the new key must "confirm each one", but `OfferUpdateOrder` has only `rotate` and `revoke`, and a rotated offer must keep the same signed core with the old signature.
*Fix:* accept the key that was current when the offer was published, provided the offer is not frozen. Add `action: "confirm"`. Treat every recovery-key rotation as "compromised" automatically.

**M11. Card limits have no values, and some checks have no limit.** PR §8.1 points to "the defaults of the design document", which has none for blob size, content size, versions per card, DID log length or update rates. PR §13 item 13 exempts revocations from rate limits, so bogus revocation orders can force key opening and policy checks without end. The header endpoint is limited by "any DID key", which anyone can create for free.
*Fix:* add a table of default values. For revocation orders, check the issuer's signature first, then give each issuer its own allowance. Limit header fetches by card and by network address.

**M12. The hash table is not complete.** PCF §4.0 says it covers every input. Missing: the envelope (its context, seed and wrap key, which §4.3 and §13 say are "as in §4.0"), the fetch proof, the two lists, the checkpoint, receipts, and the offer package's hash and key. DSO's offer key omits the AAD hash that PCF requires for every blob. The revocation order and the freeze have no schema. The successor link has no `kind`, although §4.0 requires one, and needs an exception to the expiry rule. The record says `network_id` where everything else says `net`.
*Fix:* complete the table before any vectors are generated.

**M13. Header fetch lets anyone collect every sealed key.** Card ids are public in the registry. DSO §1.11 and PCF §4.3 serve a card's header to anyone with any DID key. A scanner can therefore download every envelope of every card. If an issuer's receiving key leaks later, the scanner opens the content keys, derives fetch proofs and downloads the cards. This undoes much of the reason for keeping envelopes out of the registry. DSO §3.1 and test 56 say only a **recipient** can fetch, which the press has no way to check.
*Fix:* with each version the updater gives the press a private list of allowed recipients, as `H(label, nonce, recipient card id)`. The requester proves its card id with its current key and the press recomputes the value. Encrypt the list at rest with the other private records.

**M14. Deletion orders may reveal who issued a card.** PCF §6.1 calls the order a public entry but gives no entry format. If the order itself is public, it shows `card`, `requester` and `reason` in clear, which links members to their issuer. The text also says a scanner can compute which orders exist from a card id, but the id includes a random `order_id`.
*Fix:* define the entry as `{kind, net, obj, order_hash, prev}` only. Serve the order against a fetch proof. Correct the sentence.

**M15. A cached head can be signed as fresh.** PR §13 serves heads from a cache outside the Durable Object, with a signed `as_of`. If `as_of` is the signing time, the press signs "current" for a card that was revoked after the cache was filled. "Fresh head" also has no default age.
*Fix:* `as_of` is the time of the last read from the Durable Object. Clear the cache in the same step as any commit. Set a default maximum age (I suggest 60 seconds) and state it as the revocation delay. Sign attestations with a separate press key, so that the edge key cannot certify entries.

**M16. Recovery after theft does not clean up.** PCF §3.5 requires an epoch bump and a notice. The thief still has the content key, so he reads later versions and the device manifest. For an issuer he also holds every member's content key, and cards he issued while in control stay valid with no way to list them. DSO rule E2 also says only the holder's **current** key may change the epoch, which conflicts with doing it in a recovery-key entry.
*Fix:* recovery after theft must also change the card's content and receiving keys. Add an issuer list of cards certified under a given key and period, using claim receipts and notices, so they can be reviewed and revoked. Let the recovery key change the epoch.

---

## 4. Low findings

- **L1. The key commitment does not cover the AAD.** PCF §4.0 says it does, and test 91 asserts it. **Demonstrated:** one ciphertext, with one key and one commitment, opened under version 3 and version 5 with different contents. The person making it must know the key, and part of the plaintext is random, so I see no practical attack given strict parsing. Put `H(aad)` into `key_commitment`. This changes bytes and one published vector, so do it before the freeze.
- **L2. Fetch proof.** It lacks `net`, `kind` and a named context (PCF §6.3). The fetch public key is not covered by the update header, and `ClaimRequest` has no field for it.
- **L3. Deleting old envelopes** "at the holder's or issuer's request" has no order format or permission rule. A holder could remove the issuer's copy before the issuer collects it. Require the issuer's agreement.
- **L4. "Now" in the approval.** PR §6.1 item 7 says it is written into the approval. PR §5.2 and §5.7 sign the entry digest only. Beta only.
- **L5. Two meanings of `OFFER_FROZEN`:** after a restore, and after a compromised rotation. Return a reason.
- **L6. The `manifest_freshness` stamp** (DSO §1.12) has no format or context.
- **L7. Wrong or stale references.** DSO §2.12 cites PCF §4.3 for the update header; it is §4.4. "Fetch token" and "fetch proof" are used for the same thing. Q2 is still marked pending in PCF, PR and the fix log.
- **L8. Hardware for recovery and committee keys.** Both must be ML-DSA-44. The specs suggest a YubiKey, and I could not confirm that any such device signs with it. If the device only unlocks a stored key, the secret is briefly on the host. Check this before promising "hardware key".
- **L9. A revoked self-issued card** has no permitted updater, because issuer and holder are the same person. Say so in risk 14.

---

## 5. Attack analysis

| Attack | Result |
|---|---|
| **Hostile single press** | Reads everything, delays, sets the time (disclosed). Can also **invent members** (H2), which was not disclosed. Rewrites are caught only once M6 is fixed |
| **Stolen press key, later** | Backdating is blocked only when M6's final checkpoint exists |
| **Compromised committee (2 of 3)** | Can replace presses, roots, committee and auditor at once (H7). One stolen key alone can do nothing |
| **Compromised limited key** | Cannot touch presses, roots or the committee. App key: limited if the chain is checked. Login key: can add a phishing site (M5) |
| **Holder with a stolen key** | With the daily keys the thief wins today if he moves first (H1), or destroys the card (H6). With the card key alone he cannot rotate |
| **Issuer compromise** | Mass revocation is inherent. Mass account takeover is new (H3). Rotation does not stop it (H5) |
| **Freeze abuse** | Issuer: indefinite lock-out (H8). Others allowed to revoke: cannot freeze at all (M2) |
| **Un-revoking a card** | Not possible at an honest press. Possible through a lost final hour (M8), or a hostile press with the holder (known). Expiry gives an unusable certificate (M1) |
| **Changing a revoked card** | Date, reason and pointer are open (M3) |
| **Deletion abuse** | The latest version is safe. By default an issuer can delete all older versions, which erases a holder's side of a dispute. Hashes, codes and the order remain |
| **Replay across networks** | Good. Entries, headers, orders and offers carry `net`. A DID log is valid on any network, but registering it needs signatures that name the network |
| **Replay across versions** | Good, by the inner version rule. Weak for freeze orders (H8) and retired keys (H5) |
| **Rollback and restore** | M8 |
| **Linking people** | Hash-only entries are sound. New leaks: deletion orders (M14) and entries made after expiry (M1). Login sites can still link a person by DID (disclosed) |
| **Overload of one Durable Object** | M11 |
| **Crypto composition** | Key commitment, labelled hashing, recipient tags and derived fetch keys are sound. One false claim (L1) |

**Owner decisions I consider unsafe without the extra rules above:** Q4 (immediate links, H3) and Q10 (no key recovery after expiry, M1). The rest are workable.

---

## 6. Checked and found sound

- `did_log` hides the key-change counter, and both parts of its input are checkable by verifiers.
- Recipient tags derived from the sealed secret do not group cards.
- Fetch proofs are tied to a press, card and time. A new press can check them.
- The signed ancestor list, with the three-step check, stops swapped keys and versions.
- `presentation` forwarding is blocked by verifier, nonce and key hash.
- The update key alone cannot replace the card key.
- The issuer can always open a frozen head, if it still has its receiving key (H4).
- The atomic claim, idempotent retries and early rejection of junk requests hold.
- Terminal states for sub-cards and offers hold. Old offer packages stay deletable.
- The latest-version deletion rule holds, including for mixed orders.

---

## 7. What was run

On a scratch copy of the spikes in `/tmp/sr2x`; nothing in the repo was changed.

1. **Recovery key (H1):** `@interop/did-method-webvh` 5.24.0 and `own.mjs`. `createDID` with `nextKeyHashes: [daily, recovery]`, then `updateDID` signed by the daily key with `nextKeyHashes: [thief]`, then an update signed by the recovery key.
2. **AAD (L1):** XChaCha20-Poly1305 with the PCF §4.0 key derivation. Two ciphertext blocks were solved so that one tag is valid under both derived keys. It took 10 tries.
3. **Vectors:** the three in PCF §4.0, with the spike's `H`.

---

## 8. Can the spec set be frozen?

**No.** It can be frozen when all of these are true:

1. **H1 to H8 are fixed in the text,** or accepted in writing by the owner.
2. **Everything that changes bytes or schemas is settled:** H1 (recovery field), H2 (issuance block), H3 (link fields), M5, M6, M7, M12, M13, M14, L1, L2. Test vectors come after this.
3. M1 to M4, M8 to M11, M15 and M16 are fixed in the text. None needs new design work beyond what is written above.
4. The owner has answered the questions in §10, including the freeze length.
5. A short check confirms the edits. It should cover H1 to H8 and the byte changes only, not a third full review.

**What can start now**

| Phase | Can start | Must wait |
|---|---|---|
| 4 (other specs) | Removing the old "public key opens the card" text; ids; addressing; sub-card documents; message routing | Key rotation and recovery, revocation, login account moves, policy schema, governance |
| 5 (press) | Storage core, transactions, journal outbox, test harness | Card format library, certificates, governance record, freeze, fixed vectors |

---

## 9. Risks that remain after these fixes

The 14 risks in PCF §14 still apply. Add these:

1. Whoever holds a recovery key controls the card. Nothing can reverse its theft.
2. A stolen issuer key can always revoke members, and those revocations are final.
3. An issuer can keep a card frozen for up to two weeks without revoking it.
4. A member with no recovery key loses the DID to a thief who moves first.
5. The independent holder becomes a point of trust and of failure. It must not be the operator, and ideally not the second committee member.
6. A hostile press can still leave out a note or a revocation if it works with the holder. Only the issuer, or a full-history check, would notice.
7. Content keys a thief copied open everything saved before the key change.
8. After governance expiry, revocations are recognisable as such.

## 10. Questions for the owner

| # | Question | Recommendation |
|---|---|---|
| 1 | **[TOUCHES DECISION, Q4]** Should an issuer's link also need the old holder's key or the issuer's offline recovery key? (H3) | Not for single links, if fixes 1 to 4 are adopted. Yes, the recovery key, above a daily limit |
| 2 | May an issuer, policy or root card be revoked by its own daily key? (H6) | No. Require the recovery key or the issuer above it |
| 3 | Freeze length (Q6): 7 days with one renewal, and let the recovery key change keys during it? (H8) | Yes to both |
| 4 | Should people other than the issuer, whom the policy allows to revoke, be able to freeze? (M2) | Yes, if the policy names them by card id. Same limits |
| 5 | Should someone who can open a frozen card be told that a revocation is pending? (H8) | Yes. Otherwise a card shows as valid for up to two weeks after the issuer acted |
| 6 | **[TOUCHES DECISION, Q9]** May the independent holder's time stamp be required before a trust-adding governance record takes effect? (H7) | Yes, with a longer unwitnessed delay as fallback |
| 7 | **[TOUCHES DECISION, Q10]** Allow recovery-key rotations after governance expiry? (M1) | Yes |
| 8 | Who are the second committee member and the independent holder, and are they different people? | Two different people, neither running the press |
