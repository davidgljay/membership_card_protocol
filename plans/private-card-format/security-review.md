# Security review: private card format (Phase 3)

**Date:** 2026-12-31. **Repo state:** branch `press-registry-spec`, commit 2ab626d.
**Scope:** `private_card_format.md` v0.3 (PCF), `press_registry.md` v0.3 (PR), "H in detail", the sub-card and open-offer design revision 2 (DSO), the Phase 0 to 2 decisions, and the three spikes.
**Method:** reading and cross-checking, plus short demonstrations on a copy of the spikes in `/tmp/sr3`. "Demonstrated" means it ran. Everything else is reasoning. Beta voting was not analysed again.

## Verdict: changes required before Phase 5

The core is sound: separate signing and content keys, a key-committing cipher, hash-only entries and one atomic press. I found no break in the cryptography and no critical finding.

The high findings are about **authority and recovery**: who can replace a key, revoke, recover, or restore. Four findings touch owner decisions and need an answer before Phase 4.

| ID | Rating | Finding | Fix type |
|---|---|---|---|
| H1 | High | **[TOUCHES DECISION]** Recovery to a new DID orphans every card an issuer or community issued | Spec |
| H2 | High | **[TOUCHES DECISION]** One committee key, with a copy, is an unrecoverable root that the design also needs online | Spec + operations |
| H3 | High | **[TOUCHES DECISION]** A "points to new card" link signed by a stolen key hands the identity to the thief | Spec |
| H4 | High | A holder can still starve a revocation by changing the content key each time | Spec |
| H5 | High | Showing a card is not bound to the verifier, so a verifier can replay it elsewhere | Spec |
| H6 | High | Key pre-rotation does not stop a wallet thief, and the thief receives the warning | Spec + implementation |
| H7 | High | The DID update key alone can replace the card's signing key | Spec |
| H8 | High | A stolen press key can backdate certificates forever, and alpha has no outside witness | Spec + implementation |
| H9 | High | Daily manifests and mailbox polling make the cold primary key a hot key | Spec |
| H10 | High | Restore can bring back deleted content and lose revocations | Spec + implementation |
| M1 | Medium | **[TOUCHES DECISION]** Changing a community's key does not exclude anyone, but does cause an outage | Spec |
| M2-M16 | Medium | See §4 | Mixed |
| L1-L8 | Low | See §5 | Mixed |

---

## 1. Threat model

| Party | Can do | What stops or limits it |
|---|---|---|
| **Press operator, n=1, hostile or compromised** | Read every card, policy and ancestor sent to it. Refuse, delay or hide updates. Certify a card that breaks policy. Un-revoke with a cooperating holder. Issue past an offer's limit. Show different heads to different people. Set any time. Log every lookup | Cannot sign as a holder or issuer, or alter signed content. The rest is trust in the operator. Detection needs published checkpoints (H8) and issuer monitoring (M2) |
| **Hosting provider or its account holder** (Cloudflare) | Same as the press: it runs the code and holds the keys | Contract and account security only. Missing from both specs |
| **Reader presses, beta** | Read the card and its ancestors. Keep the content key, unprovably. One bad reader can leak; two can break policy | Second reader, `f = 1`, key change for the card itself. Ancestor keys are not reset (M1) |
| **Holder** | Withhold the latest version, change keys, compete with a revocation (H4), delete own versions that also hold others' notes (review-2 item 35, still open) | Reader checks, "cannot open means do not rely", certified issuer envelope |
| **Issuer** | Read every version of every card it issued. Revoke. Backdate the revocation date inside the card. Use one theft to expose all its members | Role cards, no PII, policy rules, certificate time |
| **Verifier or login site** | Keep the content key: read later versions and all ancestors until keys change. Link the person across sites by DID. Replay a presentation (H5) | Key change for that card. H5 fix. No protection from linking |
| **Relay** | See sizes, timing, route ids | Sealed payloads. Hidden IP addresses help only if the relay has a different operator |
| **Wallet service** | Know which cards share one wallet account. Withhold manifests, messages or an updated keyring. See card and device links | Cannot read the keyring or forge a manifest. `expected_keyring_id`, signed `seq` |
| **DID host operator, or whoever later owns the domain** | Log lookups by DID. Serve a shortened or stale log. Go offline | Our verifiers use the registry. **Outside tools have no protection** |
| **Former viewer** | Read versions they had keys for. Watch when the card changes. Follow the device list until the key changes | Key change, fetch token, deletion |
| **Community changing its key** | Make every member unverifiable until their wallets collect it (M1) | Rare use; staged change |
| **App developer** | Remove its own app sub-cards. See the primary DID. Sign as its app for any client that its backend accepts (M14) | Purpose limits, holder notice, epoch, app card revocation |
| **Thief with an unlocked device** | Everything in the keyring: primary keys, next keys, all content keys, account key (H6, M6) | Fresh user check, 72-hour delays, notices, a separate backup factor |
| **Thief with only the primary key** | Register sub-cards, publish offers, bump the epoch, revoke, move the DID if it also has the next key | Rotation with an offline key, then epoch bump. Issuer revocation |
| **Committee key holder** | Replace the press list, roots, app list and login sites, so forge any trust chain | Nothing in alpha (H2). Published records make it visible later |
| **Network observer** | Timing and size of traffic. Scanner: entry times, states, and DID log counters (M5) | TLS, hash-only entries, blinding fix |

**In alpha one person may run the press, wallet service, relay, DID host, off-site store and committee.** The table's separations then do not exist. This must be told to communities as one fact, not as separate small ones.

---

## 2. Attack analysis

| Topic | Verdict |
|---|---|
| Single-press trust | **Acceptable for alpha if disclosed, but not detectable as claimed.** PR §1.3 says a rewrite "can be detected by anyone who has seen an earlier log head". Nothing publishes one (H8). See the table below |
| Committee compromise and expiry | **Unsafe as designed.** H2, M8 |
| Who holds content keys | **Matches decisions, with side effects.** Holder, issuer, auditors, everyone shown the card, and for ancestors everyone shown any descendant. Presses hold keys in memory only |
| Key change and exclusion | **Works for the card itself.** Does not work for community, policy or issuer cards (M1) |
| Issuer collecting keys | **Sound if** every version carries the issuer envelope, checked against the issuer's current key. Breaks if the issuer recovers to a new DID (H1) |
| Revocation without presses keeping keys | **Not guaranteed.** H4 has a fix that keeps the decision |
| "Cannot open means do not rely" | **Right rule, easy to implement wrongly.** M9 |
| Deletion orders: forged | Policy checks are specified, but the order format is not (review-2 item 34, still open). The spike accepts unsigned orders, as it admits |
| Latest version never deletable | **Enforced in the spike.** Leaves two cases where harmful content can never be removed (M3) |
| Deleting policy versions | **Acceptable with a distinct result code** (M13) |
| Backup replay | **Fails in the spike, demonstrated.** H10 |
| DID host and shortened logs | **Sound for our verifiers**, by the registry check. Not for outside tools |
| SCID and registry binding | **Sound if** the press verifies the whole log and recomputes the id. Not written as a press check |
| Update-key compromise, Ed25519 fallback | **Unsafe as written.** H7 |
| Portable move | Same power as a key change. Needs a host allow-list and comparison by SCID (L2) |
| Pre-rotation and recovery | **Weaker than claimed.** H1, H6 |
| Registry linkability | Hashes are sound. DID log counters leak (M5). Timing is disclosed |
| Fetch token | Offers are bound to press and offer. **Cards are not** (crypto review M4, still open), and new presses cannot check them (M15) |
| Stapled certificates | Sound with head attestations. `max_age` hides a revocation for that long. Fetching a staple just before each login moves the surveillance to the wallet; it does not remove it |
| Ancestor lists and key-change fan-out | Integrity is sound once inside the signed proof. Fan-out is an outage lever (M1) |
| Replay across versions, DIDs, networks | **Good in DSO, incomplete in PCF.** The PCF header has no network id, updater or expiry (M12) |
| Crypto composition | **Sound**, given the earlier review's fixes. See §6 |
| Overload at one Durable Object | **Limits missing** (M11) |
| New trust assumptions from Phase 2 | App keyring signer (H2), wallet account key (M6), vendor signing backend (M14), private offer counter (M4), off-site store (H10, M10), router page script (disclosed) |

### What a hostile single press can do, and who could notice

| Action | Possible | Detectable today |
|---|---|---|
| Read cards and ancestors, link people | Yes | No |
| Forge a holder or issuer signature | No | - |
| Refuse or delay a revocation | Yes | Yes, by the issuer |
| Certify a policy violation | Yes | Partly: only what the latest version itself shows (M2) |
| Un-revoke with the holder's help | Yes | Only by an issuer who watches the card's entries (M2) |
| Issue cards past an offer's limit | Yes | No (M4) |
| Show different histories to different people | Yes | Only if they compare signed checkpoints (H8) |
| Backdate | Yes | No (H8) |
| Fail to delete, or keep keys | Yes | No |

---

## 3. High findings

### H1. [TOUCHES DECISION] Recovery to a new DID orphans issued cards
**Decision touched:** Phase 0 Q7 (recovery issues a new DID). **Where:** PCF §3.4, §5, §7.2; DSO §1.8; PR §8.1.

For an ordinary member the decision is workable. For an **issuer, policy or root card** it is not. Members' cards name the old issuer and policy DIDs, inside signed proof parts.

**Scenario.** A community officer loses their keys and recovers to a new DID. The new card is not "the issuer" of 300 existing cards. It cannot revoke or update them, and new key envelopes are still sealed to the old DID. If the policy card is lost, every member needs a new card. If a root policy is lost, governance must change too.

**Fix (spec).** Let recovery keep the same DID when an offline recovery key was committed in advance. A did:webvh log can commit to several next keys. **Demonstrated:** a log committing to a daily next key and a recovery key accepted a rotation by the recovery key alone, in both the library and our own verifier. An uncommitted key was refused by the library.
- Require this for issuer, policy, community and root cards. Offer it to members.
- Keep the recovery key outside the keyring (YubiKey or paper). See H6.
- Recovery to a new DID remains the last resort for members. Never pass issuer authority to a new DID automatically (H3).

The recovery key's holder can take over the DID, so do not give it to the issuer of a member's card.

### H2. [TOUCHES DECISION] The committee key is one key, has no recovery, and must be online
**Decisions touched:** Phase 0 Q13 (one key plus an offline copy), Q1 (login sites signed by the committee), Phase 2 Q3 (app list signed by the committee). **Where:** PR §1.3, §8; DSO §1.13 and Part 4 Q1.

- **No recovery from theft.** A thief signs the next record, naming himself as the whole committee. The copy protects against loss, not theft: it is the same key. Only a new software release undoes this.
- **The design needs it often.** Each new app and login site needs a signature. "On demand" signing turns the offline root into a working key.
- **Delays do nothing.** The signer chooses `not_before` (review-2 item 19, still open).
- **A stolen press can hide its own removal.** Wallets learn of new records from the press. A compromised press simply does not serve the record that removes it, and stays trusted until the old record expires. With a one-year expiry, as suggested earlier, that is up to a year.

**Fix (spec and operations).**
1. Use a 2-of-3 committee from the first record, on separate hardware keys. At least one should be held by a second person. Never reuse the press key.
2. Add two **limited signing keys** to the record, for the app list and the login-site list only. They cannot change presses, roots or the committee. Their lists carry a version and an expiry.
3. Publish each record in a second place that the press does not control. Clients check both.
4. Set expiry to about 90 days, with M8's rule.
5. Verifiers reject a record whose `not_before` is earlier than the previous record's plus the required delay.

If the owner wants to stay with one key, commit to a different, offline successor key in each record and require it for committee changes.

### H3. [TOUCHES DECISION] A successor link can hand the identity to a thief
**Decision touched:** Phase 0 Q2 (a revoked card may point to a new active card). No document says who may set the link or what it proves.

**Scenario.** A thief has the primary key. If holders may revoke their own card, he revokes it and points it at a card he controls. The victim cannot reverse this, because revocation is permanent. Verifiers follow the link and treat the thief as the holder. The old design had a dual-signed statement and a 72-hour cancellation window for issuer recovery; neither has been carried over.

**Fix (spec).**
- The link is advice, never proof. The new card must verify fully by itself.
- Verifiers and login sites may move an account only if the **issuer** signed the link, and the new card has the same issuer and policy and names the old card.
- A holder-only link is shown as "claimed by the holder" and moves nothing.
- For compromise and recovery, keep a 72-hour wait with notices on the wallet's channels.
- Sub-cards, issuer rights and offers never follow a link.

### H4. A holder can still starve a revocation
**Where:** PCF §7.2, §5, test 8; Phase 0 Q3; spike `placeRevocationOrder`.

Presses must not keep content keys, so the issuer sends the key with the order. A holder can change the key in every update. The issuer collects K7, but by the time the order arrives the card is at K8. The press cannot open the latest version. PCF §7.2 step 2 assumes the press "has the content key", which the decision rules out. PCF also has the press write the revoked version, which contradicts "presses add nothing inside the card".

In the spike, a second order overwrites the first. **Demonstrated:** an order with a zero lifetime cancelled a valid one, and the holder's update went through. Orders there are also unauthenticated, as its README says.

**Fix (spec), keeping the decision:**
1. The order names a certified version the issuer **can** open. The issuer of a card never changes, so the press can check authority from that version and the current policy. The order carries the policy keys this needs.
2. A valid order **freezes** the card in the same transaction. No ordinary update or key change is accepted. The press keeps only the freeze and the order, no key.
3. The issuer fetches the frozen head's header, opens its envelope and gets the current key.
4. The **issuer's device** builds the revoked version, signs it and sends it. The press writes nothing into the card.
5. The freeze lasts 7 days, can be renewed, and cannot be replaced or shortened by another order. The holder is told.
6. Orders have an id, network id and expiry, and are bound to the card.

A person allowed to freeze is already allowed to revoke, so this adds no new power. An offline issuer must come back once, which changes §7.2 step 3. If that matters, the freeze itself could be shown to verifiers who can open the card.

### H5. Showing a card is not bound to the verifier
**Where:** PCF §2.2 and §2.3; DSO §1.9 V1-V10.

PCF says only that the holder sends "a signed statement, the DID, and the content key sealed to the recipient". No recipient, challenge or purpose is required. DSO adds the holder's id and a freshness window, but no recipient.

**Scenario.** Alice shows her card to Mallory. Mallory now has her signed statement and her content key. He seals the key to Bob and forwards the statement within the freshness window. Bob's checks all pass and he believes he is dealing with Alice. Login is protected, because `auth_response` signs the audience and nonce. Other uses are not.

**Fix (spec).** Define one signed presentation object:

`{net, holder scid, sub_obj, verifier scid or origin, verifier nonce, purpose, issued_at, hash of the sealed key, statement hash}`

Verifiers reject a wrong recipient or an unknown or reused nonce. A one-way message without a nonce signs its recipients and is never accepted as live proof of identity. Add a relay test.

### H6. Pre-rotation does not stop a wallet thief, and he gets the warning
**Where:** PCF §3.2 ("a thief with the current key then cannot take over the DID"); DSO §1.8 E4, §1.11; `wallet_backup_and_recovery.md` "Device Security Trade-offs".

The next key "must be made and backed up in advance", and the natural place is the keyring. A thief who unlocks a device gets the current **and** next keys. He rotates first and commits to his own next key. The holder is then locked out for good: cannot rotate, bump the epoch or remove devices.

The mailbox makes this quiet. Notices are sealed to the card's receiving key and collected with its **current** key. After the thief's rotation, both are his.

**Fix.**
- *Spec:* the recovery key of H1 stays outside the keyring. Correct the PCF claim to cover theft of the current key only.
- *Spec:* any change to DID keys posts a notice sealed to the **previous** receiving key, collectable with the **previous** signing key for 30 days. The wallet service also alerts its own channels when a card's DID log changes.
- *Spec:* consider a 72-hour delay on rotations made without the recovery key. That slows an honest emergency rotation, so the recovery key must bypass it.
- *Implementation:* save new keys to the keyring, and get confirmation, before submitting a rotation or a content-key change. PCF does not say this; DSO does for claims.

### H7. The DID update key alone can replace the card's signing key
**Where:** PCF §3.2, §3.4; PR §6.3 item 5, §8.4; `did-webvh/README.md` conclusion; Phase 0 Q8.

The spike README says a stolen Ed25519 key "can only forge log updates, not card signatures". A log update can **replace the ML-DSA card key**, after which the attacker signs normally. The fallback script already shows this: the card key changes from c1 to c2 on an Ed25519 signature only. No document says the press must also check the old card key.

Two texts widen the gap. PR §8.4 allows a new key signed "by the recovery process", which no longer exists. PR §6.3 does not say whether the old or new key signs an update that changes keys.

**Scenario.** The network uses the fallback. An attacker obtains the Ed25519 current and next keys, by theft or later by quantum attack, and takes over a card described as post-quantum.

**Fix (spec).**
- An entry that changes DID keys needs a signature by the **previous ML-DSA card key** or the committed ML-DSA recovery key, plus proof of possession of the new key.
- Remove the "recovery process" exception.
- Presses verify the full log, that it extends the certified one, and that its SCID hashes to the card id.
- Start alpha on ML-DSA only, since Phase 1 showed that it works. This narrows Q8's allowance without needing it. Outside tools remain exposed if the fallback is ever used.

### H8. A stolen press key can backdate, and alpha has no witness
**Where:** PR §1.3 ("They remain valid because they were valid under the record in force when issued"), §3.2, §10; DSO §1.7, §1.9.

A certificate is valid if its time falls inside its record's period. The press writes that time. Someone who steals the alpha press key, even years later, can sign certificates dated 2027 and nothing distinguishes them. DSO limits this for sub-card deregistrations only (its M8).

The same gap covers live equivocation. PR promises that a rewrite can be detected, but nothing requires publishing log heads. Review 2 item 14 raised this; it is still not in either spec.

**Fix.**
- *Spec:* publish a signed log checkpoint at least hourly, somewhere the operator cannot silently rewrite. A second person keeping copies is enough for alpha. An outside timestamp is better.
- *Spec:* certificates and head attestations carry the log position and root, so wallets can compare them.
- *Spec:* when a press key is retired, governance records its final checkpoint. After that, its certificates count **only with proof that they are in that log**.
- *Implementation:* use a Merkle log from the start. A plain hash chain cannot give short proofs.

### H9. The primary key becomes a daily-use key
**Where:** DSO §1.11 (collection signed by the primary's current key), §1.12 item 5 (manifests refused after 24 hours unless refreshed by the primary); `key_rotation.md` §1.1 ("cold except when authorizing").

A holder must unlock every card's primary key each day, or stop receiving messages. Checking the mailbox needs the same key, and reading notices needs the receiving secret. Implementers will cache the keys. Then malware or a briefly unlocked phone yields the root of the identity. This undoes the main benefit of sub-cards.

**Fix (spec).**
- Collection and cursor moves are signed by a **device sub-card** with a narrow capability. This does not help a thief: notices still cannot be deleted early.
- Seal notices to active device keys as well as the primary receiving key.
- The primary signs a manifest only when devices, keys or epoch change. Senders already check the epoch, `seq` and each device's registry state, so drop the 24-hour rule. A device sub-card may sign a freshness stamp.

### H10. Restore can bring back deleted content and lose revocations
**Where:** DSO §1.7, §2.9; spike `replayDeletions`.

**Demonstrated on the spike:**
1. Back up at version 1. Publish versions 2 and 3. A deletion order names versions 0 and 2. Restore the backup and replay. The order fails as a whole, because version 2 does not exist there. Result: `applied 0, skipped 1`, **version 0's content is served again**, and `verify` reports success.
2. Back up, revoke, restore. The revocation is gone, the holder's next update is accepted, and `verify` reports success.

DSO's "journal every entry" fixes part of this. Four gaps remain:
- **The journal lists no blobs or DID logs.** After a restore, recent cards have entries but no content. A revoked card shows as unreadable, and a lost header means the issuer cannot get the key.
- **It also omits** freezes, deletion orders, fetch-token checks, mailbox items and the adopted governance version.
- **"Last known head" is not known** after a total loss. A shortened journal looks complete.
- **Same account.** If the off-site store shares the press's Cloudflare account, one compromise takes both.

**Fix.**
- *Spec:* journal every state change **in order**, including encrypted blobs and DID logs. Replay everything before the deletions. One failed or skipped item keeps the press closed.
- *Spec:* compare the end of the journal with the published checkpoint (H8). Refuse to serve if it is short.
- *Spec:* apply deletion orders to the journal's blobs too, within the 30-day limit. Point-in-time recovery also restores deleted content.
- *Implementation:* separate account and credentials. Test a restore from a backup older than a revocation, a key change, a deletion and a full offer.

---

## 4. Medium findings

**M1. [TOUCHES DECISION] A community key change does not exclude anyone.** Touches PCF §1.1 ("until the content key changes") and Phase 0 Q4 (separate "exclusion" changes). PCF §10.2 has members include the community's new key whenever they show a card. A person cut off from the community card gets the new key from the next member they meet. Meanwhile every member is unverifiable until their wallet collects the key, so anyone holding the community's keys can cause an outage on purpose.
*Fix (spec):* say plainly that exclusion works for a member's own card, not for ancestor cards. Treat community key changes as routine or emergency only. Make them in two steps: deliver the new key to members first, then publish the version that uses it. Avoid them in alpha. Require issuers to back up their list of issued cards, since nothing else can produce it. Envelopes come only from that ancestor's current key.

**M2. Un-revocation and dropped notes are not visible to verifiers.** PR §6.4 says a verifier who reads the card "sees that it breaks policy". That is true of its fields, not of **who was allowed to change them**. Verifiers read only the latest version. A dishonest press and holder can publish a version without a negative note, or an active version after a revocation, under a new key. PR §8.4 does not list permanent revocation. The spike accepts an ordinary update after a revocation (demonstrated); it cannot see card contents, so the reader code must enforce this.
*Fix (spec):* add "revoked stays revoked" to PR §8.4. In beta, each press that saw the revocation class keeps a private final flag and refuses anything but M3's redaction. Issuer wallets watch entries of cards they revoked. Offer a full-history check over the proof parts. Correct the §6.4 text.

**M3. Some harmful content can never be removed.** The latest version cannot be deleted, so someone must publish a clean one. Two cases have nobody: (a) a **revoked** card, which PCF §7.2 says its holder cannot update; (b) a hostile holder, where the moderator may delete but not update.
*Fix (spec), keeping the decision:* add a **redaction update**. Anyone with deletion permission may publish a version that is identical except that named content is removed. Revocation state and date, policy, issuer and note codes cannot change. It is allowed on revoked cards. Whoever holds deletion permission needs a key envelope.

**M4. An offer's limit cannot be checked by anyone but the press.** One signed offer core lets a hostile press, or a thief with its key, create valid memberships without limit, even backdated after the offer ended. The issuer learns only if the press sends a notice.
*Fix (spec):* the press signs a private **claim receipt** `{net, offer_id, card_obj, claim_no}` for the holder and issuer. The issuer compares it with its notices. Two cards with one number, or a number above the limit, prove misconduct. Nothing public is added. Disclose the rest.

**M5. `did_log` shows key changes to everyone.** A did:webvh version id begins with a counter, such as `3-Qm...`. Anyone scanning the registry sees how often each unknown card changed keys, and when. That often means a compromise. PCF §8 promises only hashes and timing.
*Fix (spec):* store `H(label, version id, blob)` instead. Verifiers recompute it. It changes with every entry, so key changes look like other updates.

**M6. The wallet account key cannot be replaced.** `wallet_id` is the hash of `account_pubkey` (DSO §1.2). A thief who saw the key keeps it for good, and changing it means a new account. The recovery spec uses the **primary card key** for approvals and cancellations, and no document says what replaces it.
*Fix (spec):* make `wallet_id` a random value with a changeable account key. Replace the key on every full recovery. Restate each approval and cancellation rule for it. Keep it separate from card keys.

**M7. Rogue offers survive an issuer's key change.** A thief with the issuer's key publishes offers. The issuer rotates, but those offers stay open, and claim checks look only at whether the issuer's card is revoked. The issuer has no way to list its offers.
*Fix (spec):* a rotation marked "compromised" freezes all open offers signed by older keys until the new key confirms each one. Add an authenticated "list my offers". Do the same for pending targeted offers.

**M8. Governance expiry stops revocations.** PR §8.5: when a record expires, "voting stops". One missed renewal blocks every revocation, deregistration and deletion.
*Fix (spec):* after expiry, allow only actions that **reduce** trust. Verifiers return `GOVERNANCE_EXPIRED`, not "valid". Alert the operator at 30, 14 and 3 days.

**M9. "Cannot open" will be implemented wrongly.** Likely mistakes: showing a cached copy when the press is unreachable; treating a refused fetch token as a network error; keeping login sessions after access ends; accepting a holder-supplied old blob without a current head.
*Fix (implementation):* the verifier returns separate results for `unreadable`, `not_latest`, `unavailable`, `content_missing` and `revoked`. Only a card checked against a fresh head is `valid`. A refused token plus a changed head is `unreadable`. Cached data is labelled with its `as_of` time and never returned as current. Remember the highest version seen per card and reject lower. Sites re-check long sessions. Tests must cover each path.

**M10. The off-site journal rebuilds the links the registry hides.** The private offer record holds issuer, policy and `claim_log` with card ids. Shipped as described, one leaked file maps every open-offer member to a community.
*Fix (implementation):* encrypt the journal before it leaves the press, with a key kept elsewhere. Drop claim detail once it is no longer needed for retries. Separate operators for relay and press, or do not claim that lookups are private.

**M11. One Durable Object has no stated limits.** Missing: blob, log and version-count caps, per-card and per-issuer update limits, and limits on expensive checks before authentication. Specific traps:
- A DID log cap can block an emergency key change. Reserve room for it.
- One bad clock reading blocks all ordinary updates. The spike also blocks **revocations** (demonstrated); DSO's L8 fixes that but is not in the spike. Refuse large forward jumps.
- Waiting for the off-site store makes that store able to block revocations. Commit, return `committed_not_backed_up` and raise an alarm for trust-reducing actions.
- Serve heads from a cache outside the object.
*Fix:* limits in the spec, the rest in implementation.

**M12. Hash and signature inputs still disagree.** The design says the card id is `SHA3-256(scid)`; the crypto spike uses a labelled, length-prefixed hash. Entry digests differ the same way. The PCF header lacks network id, object kind, updater DID and key version, `did_log` and expiry. A press can hold a lost update and publish it later if the head has not moved.
*Fix (spec):* one table with every hash input, label, encoding and signature context, with test vectors. Use the labelled form. Every signed object has `net`, kind and expiry. A restarted network gets a new id. Reject input that is not already in canonical form, unknown fields and duplicate keys.

**M13. Deleting a policy version can hide a violation.** Once the rules are gone, a card that broke them can no longer be shown to have done so. In alpha that rests on the press alone.
*Fix (spec), within Phase 0 Q15:* return `issuance_policy_unavailable`, never plain "valid". Keep the rule fields and delete only text where possible. Require a signed reason.

**M14. App identity depends on a vendor's server.** DSO Part 5 notes that an app cannot hold its card key safely on every phone. In practice a server will sign for any client that asks, so only platform attestation separates the real app from a copy. This includes the wallet vendor.
*Fix (spec):* the server checks attestation bound to the same nonce, holder and key before it signs. T1 app sub-cards are shown as "app not verified". Give the app list an expiry so that a press cannot serve an old one.

**M15. Card fetch tokens do not work for a new press.** Once tokens are bound to each press, a press added later has no check value, because only readers can compute it.
*Fix (spec):* derive a signing key pair from the content key, store the public key at every press, and sign press, card, version and time. This also fixes replay. It is the crypto review's preferred option.

**M16. Key envelopes are kept forever.** Deletion removes only the content part. Every old header still holds the content key sealed to a long-lived issuer key. A later theft of that key plus a stored copy opens years of cards. Recipient tags also use only the nonce and the recipient's DID, so anyone with stored blobs and a known community DID can group its cards.
*Fix (spec):* the blob hash covers a **hash** of the envelopes, so old ones can be deleted and the entry still checks. Rotate receiving keys and destroy old ones after collection. Derive tags from the sealed secret, not the public DID.

---

## 5. Low findings

- **L1. Bulk deregistration shows a revocation.** Deregistering all sub-cards after a primary is revoked creates a public burst. Do not do it automatically.
- **L2. DID text is compared after a move.** PCF §2.3 step 6 compares the DID in the card with the one given. After a move they differ. Compare the SCID. Accept only hosts listed in governance, and reject names in the path.
- **L3. Shared receiving keys link cards.** Each card needs its own receiving, update and recovery keys. The recovery commitment must differ per card too.
- **L4. Deterministic envelopes** are safe only for random 256-bit keys, and only in certified headers. Use randomised sealing everywhere else. State both as rules.
- **L5. Press sealing key.** It is missing from the governance record (review-2 item 7). Rotate it monthly and destroy old ones, since it unlocks recorded traffic.
- **L6. Draft library.** Pin did:webvh exactly and pass `did:webvh:1.1`. Keep our own verifier as a second check in CI, reading serialised logs: it rejected valid in-memory logs in my test.
- **L7. Test hooks.** `wipe`, `rawPut` and `setClock` are RPC methods on the spike's production class. Move them to a test-only class.
- **L8. Revocation date.** An issuer can backdate it. Show both the stated date and the certificate time.

### Earlier findings not yet in the spec text
Not repeated here, but still required in Phase 4: crypto review H1, H2, M1, M2, M4, M6 and L1-L6; review 2 items 2, 4, 6, 7, 17, 22, 34 and 35.

---

## 6. Checked and found sound

- **Key commitment.** Two keys opening one blob needs a SHA3-256 collision. The commitment sits outside the ciphertext and under the blob hash.
- **Hybrid sealing.** Both secrets and the full transcript enter the key. X-Wing with the same context binding is a safe replacement.
- **Label hashing.** Length prefixes make `H` unambiguous.
- **Hash-only entries.** Card, sub-card and offer ids cannot be guessed. Encrypted hashes do not allow testing guessed content.
- **Shortened DID logs** are caught by the registry check, for our verifiers.
- **Sub-card possession and attestation binding.** The revision 2 fixes hold. I found no way to bind someone else's key.
- **Epoch rules.** Sound, provided the holder rotates before the thief (H6).
- **Atomic claims.** Garbage and concurrent claims cannot take extra places at an honest press.
- **Versions.** One winner per version in the Durable Object.
- **Latest-version rule.** Enforced atomically, including mixed orders.
- **Delivery token.** A registry scanner cannot derive it.

---

## 7. Risks the owner must accept in writing for alpha

1. The operator, and Cloudflare, can read every card and policy, and see each lookup.
2. One operator may run the press, relay, wallet service and DID host, so the privacy separations between them do not apply.
3. If the press is down, nothing can be revoked.
4. The press can break policy, exceed offer limits or drop a claim. Some of this cannot be proven afterwards.
5. Certificate time is the press's clock.
6. Presses cannot prove that they discarded keys or deleted content.
7. Anyone shown a card, including each login site, can read later versions until its key changes, and can link the person by DID.
8. Anyone shown a member's card, or holding an open-offer link, can read the policy and issuer cards. Community key changes do not reliably end that.
9. Someone with only the DID, including outside tools, cannot tell that a card was revoked. Outside tools can also be given an old DID log.
10. A holder who loses all keys and has no recovery key gets a new DID.
11. The format relies on a draft DID method that one library is known to read.
12. Deleted content survives with anyone who saved it. A deleted policy version weakens checks on its cards.
13. Card activity can be linked by timing on a quiet registry.

## 8. Questions for the owner

| # | Question | Recommendation |
|---|---|---|
| 1 | **[TOUCHES DECISION, H1]** May recovery keep the same DID when an offline recovery key was set up in advance? | Yes. Required for issuer, policy and root cards; optional for members |
| 2 | **[TOUCHES DECISION, H2]** Replace the single committee key and its copy with 2-of-3 keys, one held by a second person? | Yes, before the first real record |
| 3 | **[TOUCHES DECISION, H2]** Let separate limited keys sign the app list and login-site list? | Yes. It keeps the root offline and answers the open app-list question |
| 4 | **[TOUCHES DECISION, H3]** Who may make a "new card" link count as the same person? | The issuer only, after 72 hours. A holder's link is information only |
| 5 | **[TOUCHES DECISION, M1]** Accept that changing a community's key does not cut people off from community cards? | Yes. Say so clearly, and avoid such changes in alpha |
| 6 | May a valid revocation order freeze a card for up to 7 days while the issuer finishes? (H4) | Yes. It keeps "presses never keep content keys" |
| 7 | May someone with deletion permission publish a redacted latest version, including on a revoked card? (M3) | Yes, removals only |
| 8 | Should alpha use ML-DSA only, and keep Ed25519 as a fallback in case the draft breaks? (H7) | Yes |
| 9 | Who keeps the independent copy of the hourly log checkpoints and governance records? (H8, H2) | One community or a second trusted person |
| 10 | How long should governance records last? (M8) | 90 days, with trust-reducing actions still allowed after expiry |

## 9. Order of work

1. Owner answers questions 1 to 5.
2. H1, H3, H6 and H7 together: one key and recovery model.
3. H4, M2 and M3 together: one set of rules for revocation, freeze and redaction.
4. M5, M12, M15 and M16: these change bytes, so settle them before test vectors.
5. H2, H8, H10 and M8: governance, checkpoints and restore.
6. H5 and H9: presentation and device authority.

**Phase 3 is not signed off.** The plan requires every high and medium finding to be fixed, or accepted by the owner in this file.
