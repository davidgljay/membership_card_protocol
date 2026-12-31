# Fifth security check: changed text only (Phase 3.11)

**Date:** 2026-12-31. **Text reviewed:** the difference between `8fcce24` and `2006b45`: `private_card_format.md` 0.7 (PCF), `press_registry.md` 0.7 (PR), `design-subcards-open-offers.md` revision 6 (DSO) and `card_validation.md` 0.3 (CV).
**Method:** I read the diff, then the unchanged text it touches. I recomputed the two new "none" values of PCF §4.0, and both reproduce. No press or verifier code exists, so every finding is reasoned from the text and none was demonstrated. This was not a full review of the specs.

IDs in this check start with `R5-`.

## Verdict: not yet

**No, the specs cannot be frozen as they stand.** The four high findings of review 4 are much improved. Two are closed, one is closed in PCF but not in its companion texts, and one is partly closed. The fixes add two new high findings, both about who gets a power:

| ID | Rating | Finding |
|---|---|---|
| R5-H1 | High | **[TOUCHES DECISION]** The card above can still invalidate a whole community by backdating. If that card is then revoked, nobody can repair the date |
| R5-H2 | High | **[TOUCHES DECISION]** Under "all cards under this policy can revoke", an ordinary member can permanently revoke others, and may be able to move their accounts |
| R5-M1 to M8 | Medium | §3. **[TOUCHES DECISION]:** M1, M2 |
| R5-L1 to L9 | Low | §4 |

All of these are text edits, and none needs a redesign. §6 lists the conditions.

---

## 1. Were the findings of review 4 closed?

### R4-H1, recovery cannot start: closed

**Clause (PCF §4.3):** "Whatever the list says, the press serves **a card's own header** to a header challenge (§4.0) with `signer: "recovery"` and `recovery_public_key`, signed by the card's committed recovery key."

| Attempt | Result |
|---|---|
| Thief changed the content key | Every version must carry an envelope for the card's own recovery receiving key, so the owner still opens it |
| Thief replaced the recovery receiving key or the commitment | Refused. Both are carried in the DID log, and only the recovery key can change them |
| Thief appended a DID log entry that was never certified | Ignored. Position 0 comes from the latest certified entry |
| Replay the challenge | Bound to the press, a 60-second window and a nonce. The answer is only sealed envelopes |
| Use up the header allowance | Possible for a hostile allowed recipient, because recovery shares the 60 per hour (R5-L4) |

### R4-H2, backdating: partly closed

**Clause (PCF §7.1):** "A card that has issued others [...] cannot backdate its own revocation, with its daily key or with its own recovery key." **And:** "Only the card above may backdate [...] with its current key."

| Attempt | Result |
|---|---|
| Departing issuer backdates her own revocation | Refused (`BACKDATE_NOT_ALLOWED`) |
| **Thief has an issuer's daily key and recovery key** | He can revoke her card, dated now. Her earlier members stay valid. The card above can then move the date back with its recovery key, so cards the thief issued become invalid. **Holds** |
| The same thief acts on cards **below** the issuer | For those cards he is "the card above". He can backdate them and also "correct" the dates. **Fails (R5-H1)** |
| Thief has only the daily key of the card above | He can backdate. The real owner can correct it with the recovery key, but only while her card is not revoked (R5-H1) |
| Named party who is not the card above | Cannot backdate |
| Member who has issued nothing | At most 24 hours, although the text contradicts itself (R5-L1) |
| Date in the future | Not refused (R5-L2) |

### R4-H3, members of a revoked issuer: closed in PCF, partly elsewhere

**Clause (PCF §7.1):** "Always the certificate time of **version 0** of the card below, never the latest version." The table gives one answer for each state, and PCF §10.2 now refers to it.

- An old member stays `valid`, a later card is `invalid`, and a frozen issuer's old members stay `valid`. This matches owner answer 5.
- CV Stage 4 agrees on the main case but differs in four details, and two unchanged specs still state the old rule (R5-M6).
- The rule for edits made by a revoked issuer can be bypassed (R5-M7).
- The rule for a removed root contradicts the chain check (R5-M8).

### R4-H4, sealing keys expire: closed

**Clause (PR §8.1):** "If a press has not published a new key, the last published key stays usable for trust-reducing requests [...] until it is replaced, whatever its `valid_until` says; the press must not destroy it before then."

| Can this still fail because a key expired? | Result |
|---|---|
| Revocation 120 days after the last governance record | Works. The keys do not depend on the record |
| Press forgets to rotate its keys | Works for revocation, freeze, recovery and deletion |
| Press loses its sealing secrets but keeps its certificate key | Works. It publishes a new set |
| Standby press listed long ago | Works. It publishes a fresh set before it serves |
| Wallet is given an old copy of the key list | Can fail, because the list has no version (R5-L3) |
| **Governance record has expired and the press key is lost** | Sealing keys are fine, but **the swap itself is not allowed** (R5-M3) |

### The changed mediums

| Finding | New clause | Result |
|---|---|---|
| **M2** several revokers, updatable policy | PCF §4.3: "it lists **at least two** cards that may issue under it and may revoke [...] each also listed in `key_recipients`" | **Partly.** Several revokers and policy updates are in place. Shutting out a revoked issuer does not work (R5-M1). The "all cards" rule gives away too much (R5-H2) |
| **M3** earlier checkpoint | PR §8.2: "the committee may instead name an earlier counter-signed checkpoint" | **Partly.** Choosing the checkpoint works. Re-certifying the honest entries cannot be done as written (R5-M2) |
| **M4** committee-activated standby | PR §8.2: "a swap record signed by **all three** committee keys (`route: "committee-3"`) takes effect as soon as clients have it" | **Partly.** Future-dated receipts are closed. The three-key route still needs the unreachable holder (R5-M3) |
| **M9** schemas | PCF §4.8: "every object that is signed or hashed has one schema here" | **Mostly.** The DID document and both issuance forms are sound, and open-offer cards now verify. Several fields are missing or conflict (R5-M4) |
| M1, M5, M10, M12, M13 | n/a | Closed |
| M6 | PCF §4.6 | Closed for revocation. The new limit can block a date correction (R5-M5) |
| M8 | PCF §7.1, risk 30 | Closed as decided |
| M7, M14 | PR §10.2 | Closed in text; numbers wait for load tests. The login-site allowance has no field (R5-M4) |
| M11 | PCF §7.2 item 13 | Closed, except that the "current ancestor keys" have no field (R5-M4) |

---

## 2. High findings

### R5-H1. A hostile card above can still invalidate a community, and nobody may be able to repair it
**[TOUCHES DECISION: Phase 3.9 answer 1]**
**Where:** PCF §7.1 "Who may set the date", §4.0 current-key rule; PR §8.4; risk 31.

The fix moves the power to backdate up one level and sets no lower limit there. The card above uses its ordinary daily key.

**Scenario.**
1. A community admin has issued cards to ten staff issuers, who have issued cards to all the members.
2. The admin leaves on bad terms, or her daily key is stolen. She revokes the ten staff cards, dated the day they started.
3. Every member certified after that day becomes `invalid`.
4. The card above the admin revokes the admin's card.
5. **Now nobody can repair the ten dates.** Only "the card above's recovery key" may correct them. That is the admin's key, and a revoked card signs nothing (§4.0).

The text also does not say whether those ten revocations count if the admin's own date is set earlier than the moment she signed them. If the "updater was revoked" rule applies, every member becomes `chain_unconfirmed` instead, still with nobody able to clear it.

Risk 31 mentions only the recovery key. The daily key is enough to do the damage.

**Fix:**
1. If the card above is revoked, the **next card up that is not revoked** takes over its right to set and correct dates. At the top this is the committee.
2. That higher card may also correct a date the card above set wrongly, using its recovery key.
3. If the revoker's own governing date is on or before the time she signed the revocation, the revocation still stands, but its date is read as its **certificate time** until a permitted party sets another.
4. Extend risk 31 to the daily key.

### R5-H2. "All cards under this policy can revoke" gives ordinary members too much
**[TOUCHES DECISION: Phase 3.9 answer 2, a limit on the rule rather than a reversal]**
**Where:** PCF §4.3 (`all_under_policy`), §3.5, §4.6, §7.1, §7.3; test 153.

The rule makes every member a revoker. A member needs the content key to build a revocation, and anyone who has been shown a card has it.

- **Permanent damage.** One member, or one stolen member key, can revoke every card it has been shown. A revocation cannot be undone, and "the first revocation of a card is always accepted, beyond every cap". No limit per signer applies.
- **Issuers may be exposed.** If staff cards are under the same policy, the rule covers them too. The protection for issuing cards is only a "default" in the policy.
- **Account takeover.** Once an issuer is revoked, "a party the policy names as able to revoke its members" may sign successor links and be the issuer of the new card. Nothing says that a member covered only by the rule is not such a party. Read that way, he can revoke a victim's card and sign a link to a card he controls. Login sites move the victim's account, because a link signed by a policy party counts. If staff cards are covered, he can first revoke the issuer himself to unlock this.
- **The text disagrees with itself.** Test 153 says "a party named only by a rule, or not named, may not" freeze or revoke. That makes the new rule useless. An implementer must choose between the two.

**Fix:**
1. The rule grants **one power only**: a complete revocation of an ordinary member's card. It never applies to a policy card, a root or a card that has issued others.
2. Freezing, signing links, being the issuer of the new card, and removing an envelope need a card that is **listed by id** as both issuer and revoker, and is not revoked. Define `policy_party` this way in PCF §7.3.
3. Limit rule-based revocations, for example 5 a day per signer, with a notice to the listed issuers.
4. Correct test 153. Add a test in which an ordinary member tries each power.
5. Tell communities that choose this rule that any member can permanently revoke any card they have been shown.

---

## 3. Medium findings

**R5-M1. [TOUCHES DECISION, Phase 3.9 answer 2] Shutting out a revoked issuer does not work.** PCF §4.3 says that a version without her envelope means she "stops receiving new versions". Two things prevent this:
- **She already has the key.** An update uses the same content key (PCF §5). She does not need an envelope, and the same key gives her a valid fetch proof for later versions. Risk 33 is wrong on this point.
- **She is still a required recipient.** The new policy rule lists issuers in `key_recipients` as well, and "the other required envelopes stay". Leaving her out is refused (`ALLOW_LIST_INCOMPLETE`) until the policy is changed. If only two people are listed, removing her makes the policy itself invalid.

*Fix:* the version that shuts her out must use a **new content key** (an exclusion change, PCF §6.5), sealed to the holder and the remaining recipients. A revoked card is never a required recipient, whichever list names it. The "at least two" check counts only cards that are not revoked. Correct risk 33 and test 221.

**R5-M2. [TOUCHES DECISION, Phase 3.9 answer 4] The standby cannot re-certify honest entries as written.**
- **It cannot read the cards.** PR §8.2 asks for "every reader check of §6.1", which needs each content key. No press keeps content keys, the journal holds only encrypted blobs, and requests were sealed to the old press's keys. A builder would probably check signatures only. A thief's entry signed with any real card key would then pass, even if the policy forbids it.
- **The order is circular.** The swap record must contain the finished list, but the standby makes the list while taking over. The emergency swap waits for the slowest step.
- **The certificate would be refused.** It names the new governance record but keeps the old time. PR §5.7 requires the time to lie inside that record's validity.

*Fix:* separate the two steps. The swap takes effect at once with the chosen checkpoint. Later entries show `chain_unconfirmed`. Each affected wallet sends the content key again, sealed to the standby, which runs the full checks. The committee then signs a separate list (`kind: "recertified-list"`), in batches if needed. State the exception to the time rule in §5.7. Revocations, freezes and deletions in the journal are always kept in force, so none is lost while waiting.

**R5-M3. The standby can still be blocked in two cases.**
- **Holder unreachable.** The three-key route skips the holder's receipt. But PR §8.2 still says the standby is "first restored from the off-site journal and the holder's full log copy", and that the re-certified list "is published to the independent holder". Neither is possible when the holder cannot be reached, so owner answer 3 is not fully delivered.
- **Record expired.** "A renewal is the one record accepted after expiry" (PR §8.5). If the record has lapsed and the press key is then lost, the swap is refused. The committee needs a renewal first, and the next record needs confirmation from the press that is gone.

*Fix:* on the three-key route the journal is enough, and publication to the holder follows when it is back. An emergency swap is also accepted after expiry and may set new dates. A `committee-3` record may change nothing except the swap and those dates.

**R5-M4. Fields that are missing or conflict.** Each of these would give two implementations different bytes, or cannot be built.

| Object | Problem | Fix |
|---|---|---|
| Header challenge (§4.0, W35) | No field says **who is asking**. The press needs the requester's card id to check the allowed list, and `card` is the card being fetched | Add `requester` |
| Pending answer | §7.2 item 10 shows it without `frozen_since`; §4.0 has it | Correct §7.2 |
| `issuer_signature` in the proof part | No context or signing key stated. Reusing the updater's context would let one signature serve as the other | Give it its own context, for example `mcp/card/v1/proof-issuer`, over the same body |
| Offer form of the terms | §4.8 includes `offer_id`. The layout row in §4.0 does not, and §4.0 "wins" | Add a second row for the offer form |
| Proof part, content part, terms | No `kind`, although §4.0 says every signed object has one | Add it, or state the exception |
| Current ancestor keys for an update to a revoked card | No field in any request | Add the field and its sealing |
| Re-certified certificate | `recertified` and the original leaf are described but not in the schema | Add both names |
| Policy | `revocation_permissions` is an object in `card_protocol_spec.md` and now also a text value. No field is defined for the "listed" issuers and revokers, so the count of two cannot be computed. The per-policy issuing limit has no field either | One policy schema |
| Login-site list | The allowance is "set in the login-site list", but the schema has no such field and unknown fields are refused | Add the field |
| Status fetch proof | Uses the blob-download object, whose nonce is now "not needed" | Add `purpose: "status"` or `"blob"`, so one cannot stand in for the other |

**R5-M5. A named party can block the correction of a date.** After revocation, permitted parties share "50 more versions and 5 a day". A hostile named party can use them up in ten days. The card above then cannot correct the date, and nobody can add the successor link.
*Fix:* a date correction, and the first successor link, have their own allowance outside the 50 and the 5.

**R5-M6. `card_validation.md` and PCF §7.1 do not match exactly.**

| Point | PCF §7.1 | CV Stage 4 |
|---|---|---|
| Card certified after the issuer was frozen | `revocation_pending` | Says only what happens to cards issued **before** |
| Version signed by a revoked issuer after her date | `chain_unconfirmed` | Not mentioned |
| Who may backdate | Only the card above. A member may go back 24 hours | Only the card above "when the revoked card has issued others". Silent on other cards |
| Whose recovery key corrects a date | The card above's | "signed with **that card's** recovery key", which can be read as the revoked card's. That is the reading owner answer 1 forbids |

Three unchanged texts also disagree. `card_protocol_spec.md` ("Verification rule for revocations") and `card_verifier.md` ("the earliest `effective_date` across the whole chain governs") still apply an ancestor's date to everything below it. `card_updates.md` lacks the correction exception. PCF §7.1 claims to be "the same" as two of these.
*Fix:* correct the four rows in CV. Remove the claim of sameness, and add the three texts to the Phase 4 change list in DSO §3.2.

**R5-M7. A later update hides an edit made by a compromised issuer.** A version signed by a revoked issuer after her date is `chain_unconfirmed` "until a party the policy allows re-signs a newer version". The verifier checks only the latest version's updater. A member who gained from the edit makes any small update of their own, and the card is `valid` again with the bad fields.
*Fix:* a holder's own update does not clear the condition. Clearing it needs an issuer or a listed revoker. In alpha, where the verifier cannot see this from the latest version alone, state it as an accepted risk. The wallet of whoever sets the date lists the cards the revoked issuer edited after it.

**R5-M8. The date of a removed root cannot be written, and the result contradicts the chain check.** PCF §7.1 says a root's date is "the date in the governance record that removed it". The record's `root_policies` is a plain list with no dates. Once a root is off that list, the chain no longer reaches a root, which gives `CHAIN_NOT_TRUSTED` for every member, including those the table says to accept.
*Fix:* add `retired_roots: [{scid, effective_date}]`. A chain ending at a retired root is checked by the same table.

---

## 4. Low findings

- **R5-L1.** PCF §7.1 first allows only 30 seconds of backdating "unless the signer is the card above", then allows a member 24 hours. W36 repeats the first form. State the 24 hours as a second exception.
- **R5-L2.** No rule refuses a revocation date in the future. PCF would report `revoked`, but CV would report "currently valid" until that date. Refuse a date later than the certificate time plus the clock tolerance.
- **R5-L3.** The sealing-key list has no version. Someone able to serve an old copy could make a wallet seal a revocation to a destroyed key. Add a counter, have wallets refuse a lower one, and have the press answer `SEALING_KEY_STALE` with the current set. Also state that the certificate key named in an expired record is still accepted for checking this list.
- **R5-L4.** The recovery header fetch shares the 60 per hour with other recipients. Give it its own small allowance.
- **R5-L5.** `min_format` still shows 0.6 as the example. The bytes changed in 0.7, so 0.6 objects must not be valid in a 0.7 network.
- **R5-L6.** The wallet shows how many cards a date would invalidate. It should also count the cards, and any policy card, that would become `chain_unconfirmed` because the revoked issuer updated them after the date.
- **R5-L7.** Above the daily link limit an issuer uses `issuer_recovery`. A policy party has no equivalent, so moving a large community takes many days.
- **R5-L8.** DSO checks P5 and A1 to A8 refuse an open offer if **any** ancestor is revoked. A staff change higher up therefore stops offers from every issuer below, while their existing members stay valid. This is safe. State it, so it is not a surprise.
- **R5-L9.** A freeze by a friendly named party no longer shields a card, but a friendly **revocation** dated now does end the freeze. The card above must then use its recovery key, not its daily key, to set the earlier date. Say so in the wallet flow.

---

## 5. Owner questions

1. **If the card above is itself revoked, may the next card up correct the dates it set?** I recommend yes. Otherwise one departing admin can do damage nobody can undo. (R5-H1)
2. **Should "all cards under this policy can revoke" cover only ordinary members' cards, with a daily limit, and give no other power?** I recommend yes. Moving accounts and acting as the new issuer would need a person listed by name in the policy. (R5-H2)
3. **Shutting out a former issuer needs a new content key, so everyone who was shown the card must be shown it again. Is that acceptable?** I recommend yes, and only when the community asks for it. (R5-M1)
4. **After a stolen press key, may recent cards show "cannot be confirmed" until their owners' wallets reconnect?** I recommend yes. The standby cannot safely check them without this. (R5-M2)

---

## 6. Can the specs be frozen for Phase 4 and 5?

**No.** The shortest list of conditions:

1. **R5-H1 and R5-H2** are fixed, with the answers to questions 1 and 2.
2. **R5-M1, M2 and M3** are fixed, with the answers to questions 3 and 4.
3. **R5-M4 and M8:** the missing fields are added. Test vectors depend on them.
4. **R5-M5, M6 and M7** are settled. Each is a few sentences.

**No further review round is needed after that.** One person checks each edit against this list. The low findings can be fixed during Phase 5.

**Can start now:** the storage core, transactions, journal, test harness, DID log checks, hash and encryption functions, the recovery header fetch (once `requester` is added), and the one-card state model. **Must wait:** the policy schema, revocation dates, successor links, the press swap and the full test vectors.
