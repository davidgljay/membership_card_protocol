# Third security review: private card format (Phase 3.7)

**Date:** 2026-12-31. **Text reviewed:** commit `8101897` (press-registry-spec work).
**Scope:** `private_card_format.md` 0.5 (PCF), `press_registry.md` 0.5 (PR), the sub-card and open-offer design revision 4 (DSO), the fix log, `security-review-2.md` and the owner decisions.
**Method:** reading and cross-checking. The DID attacks and the hash vectors were run on a scratch copy (§6) and are marked "Demonstrated". Everything else is reasoning from the text. Beta voting was not re-analysed.

IDs in this review start with `R3-`. Plain `H1` to `H8` and `M1` to `M16` are the findings of review 2.

## Verdict: do not freeze yet

**No.** I found no critical issue, and the overall design holds. But there are six high findings. Three of them come from the 0.5 fixes themselves. Two let a hostile holder escape revocation, which is the property the freeze was built to protect.

All six can be fixed with short text changes. §8 lists the conditions. None needs a redesign.

| ID | Rating | Finding |
|---|---|---|
| R3-H1 | High | A holder can lock the issuer out of the card header, so the freeze never ends in a revocation |
| R3-H2 | High | The extra checkpoints show the public which entries are revocations |
| R3-H3 | High | A thief can still block recovery without touching the recovery hash (demonstrated in part) |
| R3-H4 | High | The recovery receiving key can be replaced or left out, and the issuer cannot list the cards to recover |
| R3-H5 | High | A holder can use up the 1,000 versions and become impossible to revoke |
| R3-H6 | High | **[TOUCHES DECISION]** If the single alpha press loses its key, the rules give no valid way to replace it |
| R3-M1 to M15 | Medium | See §3. **[TOUCHES DECISION]:** M7, M8, M9, M10 |
| R3-L1 to L11 | Low | See §4 |

---

## 1. Are the eight high findings of review 2 closed?

| Finding | Result | What remains |
|---|---|---|
| H1 recovery key dropped | **Partly** | The hash cannot be dropped, but recovery can still be blocked: R3-H3, R3-M4 |
| H2 no issuer approval in the latest version | **Closed for invented members** | Issuer-set fields can still be changed: R3-M5 |
| H3 stolen issuer key moves accounts | **Partly** | Old links can be redirected; two rules have no format: R3-M1, M2, M3 |
| H4 recovery does not reopen cards | **Partly** | R3-H4 |
| H5 retired keys | **Closed** | The rule contradicts the recovery-key uses: R3-M1 |
| H6 thief revokes an issuer, policy or root card | **Partly** | Direct revocation is closed. DID deactivation has the same effect: R3-H3 |
| H7 backdated governance | **Closed for backdating** | The fallback, first record and renewal have gaps: R3-M7 |
| H8 freeze | **Partly** | R3-H1, R3-M6, R3-M11 |

### H1. Partly closed
**Clause (PCF §3.2):** "Every entry must repeat the same recovery hash at position 0, unless that entry is itself signed by the recovery key." PR §6.3 item 6 and §8.4 repeat it over the whole log.

What I tried, as a thief holding the daily next key and keeping the recovery hash at position 0:

| Attempt | Result |
|---|---|
| Leave out or change the hash | Refused by the 0.5 rule |
| Several next keys, or his own next key at position 1 | Allowed, harmless. The owner still recovers |
| Leave out `nextKeyHashes` (it is then inherited) | The owner still recovers. The rule must say how a missing list is treated |
| Lower the method to 1.0 | Refused by the library, **accepted by our own verifier** |
| Set `portable: false` | **Accepted.** The owner recovers, but the DID can never move host again (the library cannot switch it back on) |
| Add a witness that the thief controls | **Recovery blocked** |
| Set `deactivated: true` | **Recovery blocked for good** |
| Date the entry in 2099 | Refused by the library, **accepted by our own verifier**, which then refuses the owner's entry |

### H2. Closed for its main purpose
**Clause (PCF §4.2):** "every version carries an unchanged issuance block". Verifiers check it (PCF §2.3 step 5).

A block taken from another card fails, because it names the DID. A block signed by a retired issuer key fails, if the verifier checks the time against registry certificates. PCF does not say that. It must not use the DID log's own `versionTime`, which the log's owner writes.

For an open-offer card, the issuer signed only the offer core and not the card. A hostile press can therefore still issue extra cards from a real offer. This is disclosed (risk 4).

### H3. Partly closed
**Clause (PCF §3.5):** "A site accepts a move only when both agree."

- **Within the limit, a stolen key can still move 20 members a day.** For a community of 20, that is everyone on day one. The owner chose this limit. Add it to the risk list.
- **Chains.** If A links to B and B links to C, nothing says whether an account bound to A may go straight to C. State one step at a time.
- **Forging `replaces`.** Setting `replaces` alone gains nothing, because the old card's signed `successor` must agree. This part is sound.
- **Redirecting an old link** works: R3-M3.

### H4. Partly closed
**Clause (PCF §3.5):** "every version of every card it issues carries an envelope sealed to the issuer's recovery receiving key". See R3-H4.

### H5. Closed
**Clause (PCF §4.0):** "must be signed by the signer's **current key** ... checked inside the transaction together with 'the signer's card is not revoked'." PR §6.1, §6.3 and §8.4 agree.

I found no race that helps an attacker, because the check and the write are one transaction. One race hurts the owner: see R3-H3 item 5.

### H6. Partly closed
**Clause (PCF §7.1):** "For those cards a revocation needs **the recovery key, or the card above it (its issuer)**".

- **Making a card look non-issuing** gains little in alpha. The press sets the flag when the first card names it. A thief who holds a new issuer's key before any card exists can revoke it, and nothing is lost but that card.
- **A stranger cannot set the flag on someone else's card** as issuer, because that needs the issuer's signature. For policy, set the flag only after the whole submission passes its checks.
- **A verifier cannot tell** that a revocation broke this rule. It relies on the press.
- **The flag is not in the journal list** (PR §10.1), so a restore can lose it (R3-L5).
- **Deactivating the DID** gets around the rule (R3-H3).

### H7. Closed for backdating
**Clause (PR §8.1):** "The **effective time** is the later of `not_before` and `seen_at` plus the delay its change requires."

| Holder is | Effect |
|---|---|
| Down | Trust-adding changes wait 21 days |
| Hostile alone | Can delay each change by 21 days. Cannot add trust |
| Colluding with two committee keys | Can backdate `seen_at`, so the delay disappears. Add this to risk 19 |
| Not named in the first record | Every later record needs the fallback (R3-M7) |

### H8. Partly closed
**Clauses (PCF §7.2):** items 1 and 6 to 10. Order expiry, renewal, cooldown for one signer, cancel and the recovery-key exception all do their job. Three problems remain:

- the holder can block step 4 (R3-H1)
- several named people can take turns (R3-M6)
- the pending flag is easy to avoid (R3-M11)

The flag goes only to people who can open the card, so it is private in itself. The checkpoints are not (R3-H2).

---

## 2. High findings

### R3-H1. A holder can lock the issuer out of the header
**New in 0.5 (from the M13 fix).** **Where:** PCF §4.3 "Header-only fetch", §4.4, §7.2 step 4; PR §6.1 item 6.

The updater supplies the private list of who may fetch the header. **No check says the list must include the issuer.** PR §6.1 lists what readers check: the envelopes, the issuer's envelope and the fetch key. The allowed-recipient list is not mentioned. The header signature only proves that the updater chose the list.

**Scenario.** A holder expects to be revoked. He changes the content key and sends a list without the issuer. The envelope for the issuer is correct, so the update is certified. The issuer freezes the card, asks for the header and is refused. She cannot get the new key any other way: a fetch proof needs that key, and the press keeps none. The freeze ends after 14 days, then a 30-day cooldown applies. The holder is never revoked.

**Fix (PCF §4.3, PR §6.1 and §8.4):** readers recompute the list and refuse the update unless it contains the issuer, every `key_recipients` entry and every auditor. Also state that the press always serves the frozen head's header to the signer of the valid freeze, whatever the list says. Add a test in which the holder omits the issuer.

### R3-H2. Extra checkpoints reveal which entries are revocations
**New in 0.5 (from the M8 fix).** **Where:** PR §3.2, §10 "with every trust-reducing action"; PR §3 table (checkpoints: "Anyone" can read); PCF §1.1, §4.1, test 13.

Ordinary updates wait for the hourly checkpoint. Revocations, freezes, deregistrations and recovery rotations get one at once. Checkpoints are public and carry a time and log size.

**Scenario.** A scanner watches the checkpoints. One appears at 14:07 instead of 15:00. The last log entry before it is a card update, so that card was just revoked, or its owner just recovered it. Anyone who knows the DID can compute the card id and name the person. A checkpoint with no new entry means that some card was just frozen. This breaks a decided property (revocation is not public) and test 13.

**Fix (PR §3.2, §10):** checkpoint timing must not depend on the kind of action. Send one after **every** commit, or at a fixed short interval such as 60 seconds whenever anything was added. Send freezes at the next regular time. Alarms and backup messages must follow the same rule. Extend test 13 to cover checkpoints.

### R3-H3. A thief can block recovery without touching the recovery hash
**Demonstrated in part.** **Where:** PCF §3.2, §3.5; PR §6.3 item 6, §8.4, §10.2; DSO §1.8 E1 to E4.

The 0.5 rule protects one value. Five other routes remain for someone with the unlocked wallet:

1. **Deactivate the DID.** The library accepts an entry with `deactivated: true` and the recovery hash in place. It then refuses the owner's recovery entry: "follows a deactivation entry". For an issuer, policy or root card this is permanent destruction with the daily key, which H6 was meant to stop. The word "deactivated" appears in none of the three specs.
2. **Add a witness.** The thief adds himself as a did:webvh witness. The library then refuses the owner's entry, even one that removes the witness, unless the thief approves it. A press that never serves a witness file would refuse the thief's entry when it uses the library. The spec should not depend on that.
3. **Use up the epoch.** `subcard_epoch` is a u32 that "never decreases", and nothing limits the size of a jump. The thief sets it to 4,294,967,295. Recovery must raise the epoch, so it can no longer be done.
4. **Fill the DID log.** The log is capped at 64 entries, with 8 "reserved for emergency key changes". Nothing says who may use the reserve. If the daily key can, the thief fills it.
5. **Win every race.** A recovery entry must build on the newest entry. The thief can keep adding entries, or use all 20 updates of the day. No capacity is reserved for the recovery key.

**Fix:**
- **Allow only known parameters.** After the first entry, a log entry may contain only `updateKeys` and `nextKeyHashes`. Refuse `deactivated`, any non-empty `witness`, a changed `method` and a changed `portable`. If deactivation is ever wanted, only the recovery key may do it.
- `updateKeys` must be present, hold exactly one key, and match a commitment in the previous entry. A missing `nextKeyHashes` counts as unchanged.
- `versionTime` must be close to the press's time, not later than it by more than 5 minutes.
- The epoch may rise by exactly 1 per version.
- The 8 reserved log entries, and a separate daily allowance, are for the recovery key only.
- A valid recovery request naming a recent certified version holds the card for 10 minutes against every other key change.
- Add each case as a test. Fix `own.mjs` (R3-L7).

### R3-H4. The recovery receiving key can be replaced or left out
**Where:** PCF §3.5, §4.2, §4.3, §5, §10.2; PR §6.1 items 5 and 6, §8.4; DSO §1.11.

Three gaps, each enough to defeat the H4 fix:

1. **A thief can replace it.** PCF says it "is rotated only by a recovery-key entry". But it is a field of the encrypted card, not of the DID log, and an ordinary update signed by the daily key can change that field. No press rule checks it, and a verifier that reads only the latest version cannot see the change. After that, every member card is sealed to the thief's key, and this continues after the owner recovers.
2. **A holder can leave the envelope out.** PCF §5 says a version is refused without a valid **issuer** envelope. Neither document says it is refused without the envelope for the issuer's recovery key.
3. **The issuer does not know which cards to open.** PCF promises recovery for an issuer who "lost the whole keyring and every backup". Fetching a header needs the card id. PCF §10.2 says the issuer's list of cards cannot be produced from anything else. The `card_issued` notices are sealed to the lost key, and are compacted after 180 days.

**Fix:**
- Bind the key to the recovery commitment. For example, put its hash in the DID log next to the commitment and apply the same carry-forward rule. Add it to PR §6.1 and §8.4.
- Readers refuse a card whose issuer has a recovery receiving key but whose header has no correct envelope for it.
- Keep a list of issued cards at the press, sealed to the issuer's recovery receiving key and added to at each issuance. Seal `card_issued` notices to it too. Do not compact entries until the issuer confirms a backup.
- Change test 130 so that the issuer starts with **no** list of cards.

### R3-H5. A holder can use up all versions and become impossible to revoke
**Where:** PR §10.2 ("Versions per card: 1,000", "Updates per card: 20 per day"); PCF §4.6.

Room is reserved for emergency key changes in the DID log. Nothing similar exists for the version cap.

**Scenario.** A hostile member sends 20 small updates a day. After 50 days the card has 1,000 versions and no more are accepted. The issuer's revocation is version 1,001. Because entries cannot be deleted, this cannot be undone. The same problem exists for a member who simply has a busy card.

**Fix:** a revocation, and a clean update after it, is never refused because of the version cap or the daily limit. Reserve the last 50 versions for the issuer and the recovery key. Warn the issuer at 80%. Cap the holder's own updates lower than the total. Reserve blob size as well, so the revoked version always fits. Add a test at the cap.

### R3-H6. A lost press key cannot be replaced in alpha
**[TOUCHES DECISION: the 7-day delay, Phase 3.5 answer 6]** **Where:** PR §1.3, §8.1, §8.2, §10.

The rules say: change one press per record; never swap; adding a press waits 7 days; and "The next record is valid only once `q` presses have confirmed adopting the current one."

**If the key is lost.** Adding press B gives two presses, and two of two must confirm. The dead press cannot. The record that removes it is therefore never valid. Removing it first leaves no press at all. Every card is stuck, including every revocation, until new software is released.

**If the key is stolen.** The operator can either leave the thief's press trusted for at least 7 days, or have no press for that time. The unwitnessed case is 21 days.

There is no procedure for a planned rotation of the press's certificate key either.

**Fix:**
- List a **standby press key** in the record from the start, created offline and never used. Its delay is then already served.
- Allow one emergency record that swaps the press for the standby, takes effect once the independent holder has seen it, and needs no confirmation from the removed press.
- The holder's last countersigned checkpoint is the removed press's final checkpoint. Do not accept one signed later by the stolen key.
- Write the procedure for a planned change, and test all three cases before the first real card.

---

## 3. Medium findings

**R3-M1. The recovery key has powers that no format describes.** It can revoke policy, root and issuing cards (PCF §7.1) and sign links above the limit (§7.3). But §4.0 says every such request must be signed by the **current** key and excepts only key changes. The update header has no field for a recovery signature. The press holds only a hash, so it also needs the public key. An implementer will either refuse these actions or invent a check.
*Fix:* add the exception to §4.0. Add `signer: "recovery"` and `recovery_public_key` to the header and link, with the exact comparison to the commitment. State the hash form: did:webvh uses its own SHA-256 form, not `H`. State whether each use needs a new commitment.

**R3-M2. "Compromised" has no format and no owner.** A rotation marked `compromised` ends freezes, freezes offers and suspends links "since a stated time". No schema has the mark or the time, and §4.7 does not list them. A thief with the daily key could mark his own rotation as compromised, end the owner's freezes and then "confirm" his own links. Sites have no stated way to learn of the suspension.
*Fix:* define `rotation_kind` and `compromised_since` in the signed proof part, where sites can read it. Only the recovery key may set them on a card that has one. Say how often sites re-check the issuer's card.

**R3-M3. A stolen issuer key can redirect old, honest links.** "The issuer may correct it later" (PCF §7.3) has no time limit. Alice moved from card A to card B last year. A thief with the issuer's key issues card T with `replaces: A`, then "corrects" A's link to T. A site may move Alice's account from B to T, although B is active. The notice goes to A, whose keys Alice may have lost.
*Fix:* a site follows a link only for an account still bound to the old card. Changing an existing `successor` needs the issuer's recovery key. Send the notice to the current successor card too. Say that links are followed one step at a time.

**R3-M4. Members without a recovery key do not fit the position 0 rule.** Position 0 is "always the recovery commitment", but the field is `null` for a member who has none. The next key would then sit at position 0 and change at each rotation, which the rule refuses. If the press makes an exception, someone who sees only the DID log cannot tell the two cases apart. That affects non-reader presses, outside tools, and a verifier checking whether a recovery key was removed.
*Fix:* use a fixed, defined "none" value at position 0. It may be replaced once by a real hash, never the reverse. Disclose that anyone with the DID can then see who has no recovery key.

**R3-M5. A hostile press can raise a member's standing.** The issuance block proves that the card was approved. It does not prove who set the current fields. A press working with a holder can certify a new version, signed by the holder, that changes "member" to "moderator". The `authors` note in the content part is written by the updater. Risk 20 mentions only leaving out a note or a revocation.
*Fix:* a field that only the issuer may change carries the issuer's signature over the card id, field, value and version, and verifiers check it. If that is too much for alpha, say this plainly in risk 20 and require it before beta.

**R3-M6. Named people can take turns freezing a card.** The 30-day cooldown applies to "the same signer". With six named people and the issuer, seven freezes of 14 days in a row last 98 days, so the first is free again. PR §5.4 also says a frozen press accepts only the "issuer-signed revoked version", so a named person could freeze but never finish. And a holder with a recovery key can send repeated recovery entries during a freeze, each one moving the head.
*Fix:* apply the cooldown per card for everyone except the issuer. Correct PR §5.4 to include the freeze's signer. Allow one recovery-key entry per freeze.

**R3-M7. [TOUCHES DECISION, answer 6] The governance fallback has three gaps.**
- **New installs.** The 21 days count "from when it first saw the record". A phone that installs the wallet today starts its own 21 days for an unwitnessed record a year old.
- **First record.** The holder must be named in the previous record. If version 1 ships before the holder is chosen, nothing can be witnessed, and naming the holder itself takes 21 days.
- **Renewal after expiry.** Only trust-reducing actions are allowed then, and renewal is not listed. If the date is missed, the network may never be able to renew.

W7 also adds `witness` receipts to the record, but the schema in PR §8.1 has no such field.
*Fix:* name the holder in version 1, and do not ship before that. Send receipts with the record. Ship recent records with the software. Allow an expired committee to sign a renewal that changes only the dates.

**R3-M8. [TOUCHES DECISION: cards are never transferred] What happens to members when an issuer's card is revoked?** The owner's rule is that a new person gets a new card and the old one is revoked. PCF §7.1 says that destroying an issuer card destroys "every member's chain with it". DSO §2.6 and test 58 say cards already issued stay valid. Both cannot be right. If the first holds, every staff change invalidates every member. If the second holds, cards made by a bad issuer stay valid. Also, a revoked issuer can sign nothing (§4.0), and "an issuer never changes", so **nobody can revoke those members** unless the policy named someone.
*Fix:* state one rule. I recommend that a card stays valid if it was certified before the issuer's revocation, unless the revocation carries a "compromised since" date. Require issuing policies to name at least one other person who may revoke.

**R3-M9. [TOUCHES DECISION, Q7 follow-up] Someone allowed to clean a revoked card can also add to it.** PCF §7.1 lets other parties "remove or replace content". Someone with that permission can write harmful text into the latest version. The holder cannot update the card, and the latest version can never be deleted. The same person can change the content key, so viewers see `unreadable` instead of `revoked`. The list of frozen fields also omits `replaces`, `recovery_receiving_key` and the ancestor list.
*What I checked:* they cannot change the issuer, policy, epoch, DID keys, successor or revoked flag, and I found no way to make a revoked card look valid elsewhere.
*Fix:* on a revoked card, anyone but the issuer may only **remove** content. They may not add text or change the content key. Freeze the three omitted fields too. This still meets the owner's purpose of cleaning up harmful text.

**R3-M10. [TOUCHES DECISION, Q2] Two people cannot hold three keys without one of them being the committee.** PR §8.1 requires "at least one held by a second person" and two signatures. With two people, one holds two keys and can act alone. One break-in at that person's home can be enough. PR §8.5 still says "a stolen single committee key names the thief as the whole committee", which is not true with two of three.
*Fix:* give the third key to a third person, or keep it sealed as a backup in the second person's care. If one person holds two in alpha, say so in PCF §14.

**R3-M11. The "revocation pending" flag is easy to avoid.** A press returns it only to someone who shows a fetch proof. PCF §2.3 also lets the holder send the encrypted card directly, and the verifier "then needs only the registry lookup". A holder who knows he is frozen (he is told) will do that, and the verifier returns `valid`. Staples have the same gap.
*Fix:* a verifier with the content key always sends a fetch proof with the head lookup, for the card and each card above it. Without a signed "pending" or "not pending" answer the result is `unavailable`, not `valid`. Put the same answer in staples.

**R3-M12. One Durable Object has no storage budget.** Entries, certificates, sub-card records, notices, cursors, freezes, nonces and order ids all live in one object for the whole press. Only some have limits. A notice sealed to 64 devices is about 80 KB. At 4,096 notices, one card's queue can reach roughly 300 MB. Nothing says what happens when a queue or the store is full. Full storage would stop every write, including revocations.
*Fix:* a storage budget per community and overall, with alarms and a reserve that only trust-reducing writes may use. Encrypt each notice once and wrap that key per device. Keep blobs and certificates outside the object. Define the result when a queue is full: it must neither silently drop a security notice nor block a revocation.

**R3-M13. The gap procedure cannot say what was lost.** PR §10.1 says that every card the lost range "may have touched" becomes `chain_unconfirmed`. The holder has only log sizes and roots, so nobody knows which cards those are. The safe reading is every card in the network. A lost revocation is worse: the issuer would have to notice it herself. The gap record has no schema.
*Fix:* the holder keeps a full copy of the public log, not only checkpoints. It holds only hashes, so it adds no private data. The gap record then lists exact card ids. Give it a schema, and tell each affected issuer.

**R3-M14. The byte formats are not settled enough for vectors.** The published vectors reproduce, but the AAD one uses 32 dummy bytes, not a real AAD. Still undefined:
- the AAD field encoding (is the version text or a number, the card id hex or bytes, and what is the prefix length)
- the exact bytes of the header core and content header
- "recipient key hash" and "canonical envelope list"
- the nonce and AAD of the envelope's inner encryption
- how the values signed in `commit` and `reader_approval` are joined
- the hash form of the recovery commitment

The offer key also disagrees: DSO §2.2 leaves out the AAD hash that PCF §4.0 requires. The version 0 terms (PCF §2.1) do not list `net`.
*Fix:* one byte layout per row of §4.0, with a real worked example. Do this before W1 to W19 are frozen.

**R3-M15. Clock rules can block normal use or be avoided.**
- "Refuse large forward jumps" has no number and no reference. If the press compares with its last certified time, a quiet weekend looks like a jump, and Monday's updates are refused.
- Freeze orders expire 10 minutes after `signed_at`, but nothing refuses a `signed_at` in the future. Such an order outlives the 30 minutes for which ids are remembered, and can be replayed.
- A phone clock that is 15 minutes wrong makes an honest issuer's freeze fail, with no stated reason.

*Fix:* compare the press clock with an outside time source, not the last entry. Refuse `signed_at` more than 2 minutes ahead. Remember each id until its own expiry plus a margin. Return the press's time with the error so that the wallet can correct itself.

---

## 4. Low findings

- **R3-L1. No version or downgrade rule.** 0.5 changes formulas but keeps the same `v1` labels, and the registry entry has no format field. Nothing real exists in 0.4, so this is cheap now. State that 0.4 objects are never valid, use a new network id, and put the lowest accepted format in the governance record. The record also needs a field for the allowed DID methods and update-key algorithms. Today nothing says who switches on the Ed25519 fallback, or how verifiers know.
- **R3-L2. Error codes can leak a freeze.** Any card holder could send an update for someone else's card. If the press checks the freeze before permission, `CARD_FROZEN` tells a stranger that a revocation is coming. Return one generic refusal until permission has been checked. Do the same for `RECOVERY_KEY_MISSING`, `FREEZE_COOLDOWN` and `SCID_IN_USE`.
- **R3-L3. The 12-envelope limit can be exceeded.** Three fixed envelopes, six named recipients and four auditors make 13, and auditors have no limit. Such a policy could not issue any card. Cap auditors at three and check this when the policy is published.
- **R3-L4. A revoked holder cannot order a deletion.** §4.0 refuses any signer whose card is revoked. A policy that lets holders delete their own content stops working after revocation. Add an exception for deleting one's own older content. Sub-card deregistration (DSO D2) also needs to be named as an exception.
- **R3-L5. The journal list is incomplete.** PR §10.1 does not mention the "issuing" flag, allowed-recipient lists, mailbox recipient lists, link counts or remembered order ids. Losing the flag reopens H6.
- **R3-L6. Leftover text.** DSO §1.9 still shows the old head attestation (`as_of` as certified time, no `tree_size` or `root`). PR §9.1 cites DSO revision 3. Contexts mix `mcp/gov/` and `mcp/governance/`.
- **R3-L7. Our own verifier is weaker than the library.** Demonstrated: `own.mjs` accepts an entry signed with only the **current** key when `updateKeys` is left out, which defeats next-key commitments. It also ignores deactivation, witnesses, method changes and future dates. It is planned as the second check in CI, so it needs these rules first.
- **R3-L8. Key procedures are missing.** Nothing says who creates the committee, list, press, attestation and journal keys, on what machine, with which witness, or where backups are kept. Losing the journal key makes every backup useless. Write one key list with owner, storage, backup, rotation and loss procedure, and rehearse it.
- **R3-L9. Sequence numbers can be used up.** A thief can sign a delivery manifest or mailbox list with a very high `seq`. The owner's later ones then look old. Compare `(epoch, seq)` together.
- **R3-L10. Header limits can be used against the issuer.** The limit is 60 per hour per card. If refused requests count, any card holder can use it up during a freeze. Count only allowed recipients per card, and others per address.
- **R3-L11. A site may be unable to read the old card's link.** If the content key changed before the revoked version, the site cannot open it. The new card's holder should send the old card's current key when claiming a move.

---

## 5. Checked and found sound

- **Issuance block** against grafting, and against a changed issuer or policy.
- **AAD coverage.** `key_commitment` now includes the AAD hash, so the double-opening attack of review 2 no longer works.
- **Signature contexts.** I found no two purposes that share a context and could be confused.
- **Deletion entry.** The public form reveals no card or issuer.
- **`did_log`** still hides key changes from the registry.
- **Freeze orders** cannot be moved to another card or network.
- **Offer changes:** routine rotation, `confirm`, and automatic freezing after recovery.
- **Attestation key** kept separate from the certificate key.
- **List rules:** minimum version, previous hash, and the 24-hour notice for login sites.
- **Test numbers** run 1 to 169 across PCF and DSO, as stated.

**Metadata, for disclosure only.** The press learns which issuer fetches which card's header. In alpha it knows this anyway. In beta, non-reader presses would learn it too. Add it to the PCF §8 table.

---

## 6. What was run

On a copy in `/tmp/sr3x`; nothing in the repo was changed.

1. **DID attacks:** `@interop/did-method-webvh` 5.24.0 and `own.mjs`, on Node 22.24, not the supported Node 24. The first entry committed `[recovery, daily]`. Each thief entry was signed by the daily key and kept the recovery hash at position 0. Results are in the H1 table and R3-L7. For the witness case, the owner's entry was refused with "Witness threshold not met", and accepted only with the thief's approval.
2. **Vectors:** all four in PCF §4.0 reproduce in a separate Python implementation.

**Not run:** the press rules, since no code exists for them. R3-H3 items 3 to 5 and all other findings are from the text.

---

## 7. Risks that remain after these fixes

The 22 risks in PCF §14 still apply. Add or extend:

1. A stolen issuer key can move up to 20 members a day until it is noticed. In a small community that is everyone.
2. The independent holder and two committee keys together can skip the governance delay (extend risk 19).
3. A hostile press working with a holder can change that member's fields, unless R3-M5 is fixed (extend risk 20).
4. Only the press checks that a policy, root or issuing card was revoked by the right key.
5. Large link batches bring the issuer's recovery key out of storage, which is when it is easiest to steal.
6. If one person holds two committee keys, that person is the committee.

---

## 8. Can the spec set be frozen for Phase 4 and 5?

**No.** It can be frozen when:

1. **R3-H1 to R3-H6 are fixed in the text,** or accepted in writing by the owner.
2. **Everything that changes bytes or schemas is settled:** R3-H3, R3-H4, R3-M1, M2, M4, M5, M7, M11, M13, M14, L1.
3. The other medium findings are fixed in the text. R3-M5 may instead be disclosed for alpha.
4. The owner has answered §9.
5. A short check covers these edits only, with one test for each attack in §2. A fourth full review is not needed.

**Before the first real card**, not before the freeze: the key procedures (L8), a rehearsed press replacement (H6), and named people for the committee and the independent holder.

| Phase | Can start now | Must wait |
|---|---|---|
| 4 (other specs) | Removing the old "public key opens the card" text, ids, addressing, message routing, sub-card documents | Recovery, revocation, governance, policy schema, account moves |
| 5 (code) | Storage core, transactions, journal, test harness, DID parameter checks in `own.mjs` | Card library, test vectors, freeze, governance, checkpoints |

---

## 9. Questions for the owner

| # | Question | Recommendation |
|---|---|---|
| 1 | **[TOUCHES DECISION, answer 6]** May a standby press key, listed in advance, replace a lost or stolen press key without the 7-day wait? (R3-H6) | Yes, once the independent holder has seen the record |
| 2 | **[TOUCHES DECISION]** When an issuer's card is revoked because a new person took over, do the cards they issued stay valid? (R3-M8) | Yes, unless the revocation says the key was compromised. Each policy should name a second person who can revoke |
| 3 | **[TOUCHES DECISION, Q7 follow-up]** On a revoked card, may people other than the issuer only remove content, not add or replace it? (R3-M9) | Yes |
| 4 | **[TOUCHES DECISION, Q2]** May one person hold two of the three committee keys in alpha? (R3-M10) | Better not. If yes, tell the communities |
| 5 | Should changing an existing link to a new card need the issuer's recovery key? (R3-M3) | Yes. A first link stays as decided |
| 6 | Should the independent holder keep a full copy of the public log, not only the checkpoints? (R3-M13) | Yes. It holds only hashes |
