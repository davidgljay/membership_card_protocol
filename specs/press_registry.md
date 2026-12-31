# Press-Hosted Registry — Exploratory Spec

**Version:** 0.3 (draft) — uses the private card format
**Date:** 2026-12-30
**Status:** Exploratory. For review. Nothing here is built, and no code should be written from it until David approves it.

**Relationship to other documents**

- The full design for option H in `plans/chain-risk-decision.md`, which builds on option G ("no chain").
- An alternative to the gossip design in `off_chain_registry_migration.md`. That design catches conflicting updates afterwards. This one prevents them, within the limits in §4.
- `private_card_format.md` is the companion document. It covers the DID, the content key, deletion and the chain of trust. This one covers the press network. Together they are option H.
- Would replace `object_specs/registry_contract.md` if adopted. That contract stays the system of record until then.

---

## 1. Summary

A small network of presses keeps the registry together, with no chain and no gas.

1. A wallet sends a signed update to a random press.
2. That press and one other, which the wallet does not choose, are given the card's content key. They read the card and check it against policy. The rest check signatures and hashes without reading it.
3. The presses vote in two passes. With six presses, four must agree in each pass.
4. The result is a **certificate** that anyone can check. Each press stores it and adds it to its own public append-only log.
5. A governance committee, separate from the presses, signs the records that say who the presses are and which rules apply.

### 1.1 What is decided and what is proposed

| Point | Status |
|---|---|
| One network-wide press list; communities do not choose presses | Decided (David, 2026-12-30) |
| Wallet sends each update to a random press on the list | Decided |
| Majority threshold: four of six | Decided "for now" |
| Governance records signed by a committee that need not be the presses; the press list lives in them | Decided |
| Two presses read each card: the submitting press and one assigned press | Decided |
| Presses host the encrypted cards; the registry holds only hashes, listed by a hash of the card's DID | Decided |
| A separate content key opens a card; the public key only checks signatures | Decided |
| Presses stay serverless | Requirement |
| One governance committee instead of three | Assumed for the test version; not confirmed |
| Two-pass voting (§5) | **Proposed. New since the discussion**, which assumed one round of signatures |
| Alpha runs on a single press (`n = 1`, `f = 0`), then grows into the network by governance records (§1.3) | Decided (David, 2026-12-30) |
| Everything else | Proposed |

### 1.2 Out of scope for the test version

Domains, batch updates, notary integration, gated reads, post-quantum vote signatures, migration of existing data.

**Domains (DNS) must be added back** before this could replace the registry contract. They are left out only to keep the test version small (David, 2026-12-30). See §9 and `plans/TODO.md`.

### 1.3 Alpha: one trusted press, then the network

Added 2026-12-30 (David): the alpha test runs a few initial communities on **a single press run by David**. Those communities trust the operator; this is the early days of the protocol. Beta moves to the network described in the rest of this spec.

**Alpha is the same protocol with `n = 1`, `f = 0`, so `q = 1`.** It is not a separate design, so nothing written for alpha is thrown away.

| | Alpha | Beta |
|---|---|---|
| Presses (`n`) | 1 | 6 or more, independent operators |
| Dishonest presses tolerated (`f`) | 0 | 1 |
| Signatures per certificate (`q`) | 1 | 4 of 6 |
| Voting | None: the press checks the update and signs | Two passes (§5) |
| Readers | The one press is both the submitting and the assigned reader | Two different presses (§6) |
| Governance record | Same format; one press in the list; committee is David | Same format; full list; committee separate from the presses |
| Card format, DIDs, content keys, certificates, logs | Unchanged | Unchanged |
| Time | The press's clock | Median of press clocks (§10) |

**What stays the same.** Wallets, verifiers and the card format. A certificate is already "a list of signatures from presses in the governance record, at least `q`", so an alpha certificate is a valid certificate with one signature. Verifiers compute `q` from the record and need no change. The press still keeps a public append-only log, so a rewrite of history after the fact can be detected by anyone who has seen an earlier log head.

**What alpha gives up, and the communities must be told:**

- The press can read every card (it holds every content key), can refuse to certify or serve a card, and can go offline, which stops all updates including revocations.
- Nothing stops the press from certifying a card that breaks policy. The check in §6.4 needs a second reader.
- A lost or damaged press store loses cards unless backed up. Alpha therefore needs a regular off-site backup of the press store, and the issuer and holder content-key backups already decided in `private_card_format.md` still apply.
- Time is whatever the press's clock says.

**Moving from alpha to beta** uses the ordinary governance process (§8.2), one step at a time, with no change to cards already issued:

1. Publish a new governance record that adds a second press. The new press copies every certificate and card before it votes (§8.2).
2. While `n` is small the record uses `f = 0`. With `f = 0`, `q = floor(n/2) + 1`: two presses need both, three need two. This tolerates a press being offline but not a dishonest one, so it protects availability, not trust.
3. Add presses one per record until there are six or more, from independent operators. Then publish a record that sets `f = 1`.
4. Turn on the second reader and the two-pass vote when `f` becomes 1. Before that, the voting code can run with `f = 0` to be exercised.
5. Hand the committee seats to the beta committee in a governance record signed by the alpha committee (§8.1).

Cards certified during alpha keep their single-signature certificates. They remain valid because they were valid under the record in force when issued. A verifier who wants beta-level assurance for an old card can ask for it to be re-certified by the network; the holder or issuer can trigger that with a no-change update. This is optional and undecided (§12).

---

## 2. Terms

| Term | Meaning |
|---|---|
| **Object** | Anything with its own version history: a card, a sub-card registration, an open offer, the network snapshot |
| **Version** | An object's position in its history. Genesis is version 0 |
| **Entry** | One line in the registry: hashed DID, version, hash of the encrypted card, latest DID log version and previous entry (`private_card_format.md §4.1`). It does not show whether a card is revoked |
| **Entry digest** | SHA3-256 of the entry's canonical RFC 8785 JSON. This is what presses vote on |
| **Content key** | The one key that opens every version of a card |
| **Submitting press** | The press the wallet contacted |
| **Second reader** | The other press that reads the card, chosen by rule (§6.2) |
| **Certificate** | Proof that enough presses committed to one entry digest for one version of one object |
| **n, f, q** | Number of presses; number assumed dishonest; signatures needed |

---

## 3. What is stored and where

| Data | Where | Who can read it |
|---|---|---|
| Encrypted cards | Each press's blob storage, not IPFS, so they can be deleted | Anyone with the content key |
| DID documents (public keys) | Each press | Anyone with the DID |
| Registry entries (hashes only) | Each press | Anyone |
| Current version of each object, votes and locks | Each press's own strongly consistent store | That press; served on request |
| Certificates | Each press's store and public log | Anyone |
| Governance records | Every press, and every press's log | Anyone |

### 3.1 The voting store must be strongly consistent

A press must never vote for two different entries in the same round, even when two requests arrive together. Presses today use Cloudflare Workers KV (`press/wrangler.toml`), which is [eventually consistent][kv] and which Cloudflare advises against for atomic operations. It **must not** hold votes or locks.

Proposed: one [Durable Object][do] per registry object, which gives transactional, strongly consistent storage and stays serverless. A press on another host needs an equivalent, such as a conditional write in DynamoDB or a Postgres row lock. A vote must be durable before it is sent.

### 3.2 Each press keeps its own log

There is no shared log and no leader. Each press appends every certificate and governance record it accepts to its own Merkle log, in the [tlog-tiles][tiles] format, and signs checkpoints of it. The logs may order entries differently. Each object's own version chain gives the order that matters.

Logs add audit, not agreement:

- Presses fetch each other's checkpoints and check that each log only grows.
- A press that accepts a certificate returns a signed receipt promising to log it within a set time (proposed: 60 seconds). A receipt with no matching log entry after that is evidence against the press.
- Presses compare logs to find certificates they missed.

**Tooling.** No off-the-shelf option fits serverless Cloudflare presses today:

| Option | Fit |
|---|---|
| [Tessera][tessera] | Maintained and described as production ready. A Go library with AWS, GCP and POSIX storage drivers. No Cloudflare driver, and the press is TypeScript |
| [serverless-log][sl] | **Not usable.** Its README says it is sunsetting, will be archived in early 2027 and must not be used for new logs |
| Write tiles from the press | tlog-tiles is a published format of static files. The hashing is small but must be written and tested |
| Presses host on AWS or GCP | Tessera would fit better, but the press would need a Go component |

The test version should start with a plain hash-chained log per press and leave the choice open (§12).

---

## 4. Thresholds

`q = floor((n + f) / 2) + 1`. Any two groups of `q` presses then share more than `f` members, so at least one honest press is in both.

With `f = 1`:

| Presses (n) | Must sign (q) | Can be offline if none is dishonest | Reads needed to be sure (§7) |
|---|---|---|---|
| 4 | 3 | 1 | 3 |
| 5 | 4 | 1 | 3 |
| **6** | **4** | **2** | **4** |
| 7 | 5 | 2 | 4 |
| 8 | 5 | 3 | 5 |

- Four of six is the smallest majority of six, and it also holds against **one** dishonest press.
- Five presses need four signatures. Three of five is not safe against a dishonest press.
- Two dishonest presses out of six can break it. If they are run by one organization, that counts as one failure in practice, so operators need to be independent.
- Six presses tolerate two offline, **or** one dishonest and one offline. Beyond that, nothing can be certified, including revocations.

---

## 5. Agreeing on an update

### 5.1 Why two passes

Suppose two valid updates to one card arrive together and the presses split three to three. With a single pass and "one signature per version", the card is stuck forever.

This can be done on purpose. A holder who expects a revocation could submit competing updates to jam their own card. Letting presses switch votes after a tie is not safe with one pass either: a press asked to switch cannot tell whether the first choice had already gathered four signatures.

Two passes fix this. Presses commit only after seeing proof that enough of them prepared the same entry, so a later round can always discover an entry that might have been committed. This is the approach of PBFT and Tendermint, applied to each object separately with no leader and no global order.

### 5.2 Messages

Every message is signed by a press and names the network ID, governance version, object, version, round and message type.

| Message | Meaning |
|---|---|
| `reader_approval` | "I read this entry and it passes the rules." Carries the entry digest and a class: `priority` (a revocation) or `normal`. The class goes only to presses. It must not appear in certificates or public logs |
| `prepare` | "I vote for this digest in this round" |
| `commit` | "I have seen `q` prepares for this digest in this round" |
| `status` | "I have moved to this round. Here is the highest prepared proof I hold, if any" |

### 5.3 Normal path

1. The submitting press and the second reader check the update (§6) and sign `reader_approval` over the same entry digest.
2. The submitting press sends both approvals to all presses. Each checks them (§6.3) and returns `prepare`.
3. With `q` prepares, the submitting press sends them to all presses. Each stores that proof, then returns `commit`.
4. `q` commits form the **certificate**. The submitting press sends it to all presses, which store and log it, and returns it to the wallet.

Any press or the wallet can take over collecting if the submitting press stops.

### 5.4 When updates collide

If no certificate forms within a timeout, anyone holding the messages may start the next round:

1. Collect `status` for the new round from `q` presses. A press that sends `status` for a round no longer votes in earlier rounds.
2. If any `status` carries a prepared proof, the new round must use the digest from the highest-round proof.
3. Otherwise choose among the approved entries: revocations first, then the lowest digest.
4. Presses check the `q` statuses themselves before voting. Then repeat §5.3 from step 2.

What happens to the losing update depends on its kind:

- **A revocation** starts from a signed order that names the card, not a version. The submitting press, which has the content key, rebuilds the revoked version on the new current one and tries again (`private_card_format.md §7.2`).
- **Any other update** was built and encrypted against a specific version, so the updater's device must rebuild it and send it again. The wallet should do this automatically unless both updates changed the same field.

### 5.5 Press rules

A press:

- votes `prepare` at most once per round for a version of an object
- never votes in a round lower than its current one
- sends `commit` only with a valid prepared proof for that round
- votes only for the version after its latest certified one
- keeps its votes and locks across governance changes

### 5.6 What has been checked

A randomized simulation (2026-12-30) of the voting rules, 60,000 runs per row, with dishonest presses voting for both sides and hiding what they prepared:

| Setup | Runs with two conflicting results |
|---|---|
| 6 presses, 4 sign, 1 dishonest, two passes | 0 |
| 5 presses, 4 sign, 1 dishonest, two passes | 0 |
| 6 presses, 4 sign, 2 dishonest, two passes | 4,070 |
| 5 presses, 3 sign, 1 dishonest, two passes | 6,060 |
| 6 presses, 4 sign, 1 dishonest, one pass with retries | 7,249 |

This is evidence, not proof. It was a simplified model and did not cover governance changes, crashes or timing. A formal model (TLA+ or similar) should come before any production use.

---

## 6. Checking an update

### 6.1 What the two readers check

The submitting press and the second reader each, independently:

1. fetch the current version and confirm its certificate
2. open the content key sealed to them and decrypt the card
3. confirm the encrypted card and DID document match the hashes in the proposed entry
4. check the signatures inside the card, and the updater's signed header
5. evaluate the community's policy, including `update_policy`, `revocation_permissions`, `deletion_permissions` and issuance predicates
6. confirm the policy chains to a recognized root, using the ancestor keys the card carries (`private_card_format.md §10`)
7. apply the permanent rules (§8.4)
8. discard the content key and the decrypted card

The updater's device builds and encrypts the card once, so every press sees the same bytes and gets the same entry digest. A retry through another press therefore joins the same vote and does not compete with the first attempt. Revocations are the exception: the press builds them, so two presses may produce two versions. Either one winning is fine. Presses add nothing inside the card: their approval is the certificate.

**Policy conditions must fail closed.** The press today passes any predicate type it does not recognize, and `field_match` is not implemented (`press/src/functions/predicates.ts`). Here a reader must reject what it cannot evaluate.

### 6.2 Choosing the second reader

Rank all presses except the submitting one by

`SHA3-256(hashed DID or object ID || current entry digest || governance version || snapshot ID || press ID)`

The lowest is the second reader. The **snapshot** is a certified object holding every press's latest log checkpoint, renewed on a schedule (proposed: hourly). Presses accept the current or the previous one.

If the second reader does not answer, the next in rank may act, but other presses accept it only after they have themselves waited a set time since first seeing the request.

**Limits**

- **New cards can be steered.** A dishonest issuer working with a holder can generate keys until the rule picks a friendly press. One fix is to register a commitment first and use the next snapshot, which adds delay. The test version accepts and records this weakness.
- A dishonest submitting press can claim the second reader is offline. The wait limits this but does not prevent it.

### 6.3 What the other presses check

They never get the content key, so they do **not** read the card. They can still check signatures, because a public key no longer opens a card.

They check:

1. the governance version is current and both readers are on the press list
2. the second reader is the one the rule picks
3. both approvals are over the same digest
4. the version follows the latest certified one
5. the updater's signature on the header, using the public key in the updater's DID log. For a revocation, the header names the card but no version
6. the encrypted card matches the hash in the entry
7. their own voting rules (§5.5)

Whether that person is **allowed** to make the update depends on the policy, so only the readers check it.

### 6.4 What this protects against

| Problem | Outcome |
|---|---|
| Submitting press approves a card that breaks policy | Stopped by the second reader |
| Both readers are dishonest | They can approve an update the policy forbids, but cannot invent one nobody signed. A verifier who can read the card sees that it breaks policy, and the approvals name both presses. The card needs repair by a later update |
| A third press is dishonest | Cannot create conflicting versions (§4) |
| A press refuses an update | The wallet tries another |

For comparison, one bad press can do this alone today: the contract does not check community policy or the holder's signature.

**Readers gain lasting access.** One content key opens every version, and each update goes to two presses. After about ten updates nearly every press has held a card's key at some point. Presses must discard it, but cannot prove they did. Changing the key resets this (`private_card_format.md §8`).

### 6.5 Wallet behavior

- Pick a random press from the current list. On failure or timeout, try another with the same signed update, with the content key sealed to the new press.
- Random choice spreads load. It is **not** a security check, because the wallet does the choosing.
- Rate limits counted by each press separately would allow up to `n` times the limit. Count from certificates across the logs. Counts will lag slightly.

---

## 7. Reading and verifying

To verify a card, a verifier:

1. receives a statement, a DID and a sealed content key from the holder
2. checks the governance chain and press list (§8)
3. gets the DID document and encrypted card from any press, or from the holder directly
4. asks several presses for the latest entry under the hash of the DID, and takes the highest version
5. checks that its certificate has `q` valid commits from listed presses, and that the hashes match
6. decrypts the latest version. If it does not open, the card cannot be relied on. Otherwise checks that it is not revoked, and checks signatures, policy and issuer chain up to a root

**How many presses to ask.** With six presses and one dishonest, asking **four** guarantees that at least one honest press involved in the latest completed update answers. Asking fewer is faster and usually right, but can miss a recent revocation. The caller should be told which was done.

If a press reports a prepared but uncertified entry, the verifier can help finish the vote. A press that holds a valid revocation order should tell anyone who proves they can open the card, using the fetch token.

Offline verification needs a stated time limit on how old the certificates and governance record may be.

---

## 8. Governance

### 8.1 The governance record

A hash-chained record that replaces the governance parts of the logic contract:

```json
{
  "network_id": "<fixed for the life of the network>",
  "version": 7,
  "prev_record": "<digest of version 6>",
  "committee": {
    "members": [{ "card": "<card DID>", "public_key": "<base64url>" }],
    "threshold": 3
  },
  "presses": [
    { "press_id": "<press card DID>", "public_key": "<base64url>",
      "url": "<https endpoint>", "operator": "<organization>" }
  ],
  "f": 1,
  "root_policies": ["<policy card DID>"],
  "protocol_version": "<text>",
  "rules": { "version": "<text>", "digest": "<sha256 of the rules build>" },
  "not_before": "<ISO 8601>",
  "expires_at": "<ISO 8601>",
  "signatures": []
}
```

- Each record is signed by the threshold of the **previous** record's committee.
- Version 1 is built into released software.
- Members should hold committee cards, but keys are listed here so that checking a record does not depend on the registry it governs.
- `q` is computed from `n` and `f`, never set by hand.

**Presses record governance changes. They do not approve them.** A press being removed must not be able to block its removal.

### 8.2 Changing the press list

- **Add or remove one press per record.** Overlap between old and new voting groups is guaranteed for a single addition or removal. It is **not** guaranteed for a swap: replacing one of six leaves an overlap of only one press, which could be the dishonest one. A replacement is an addition, then a removal.
- **Adopt one version before starting the next.** The next record is valid only once `q` presses have confirmed adopting the current one.
- **Additions wait** (proposed: 7 days), so a flood of bad presses is visible first. A new vote counts for every community.
- **Removals take effect when each press receives the record.** That is quick but not instant.
- A new press copies all current certificates and open votes before it votes.
- Every message and certificate names its governance version. After adopting version N+1, a press does not vote under N.

### 8.3 Rules

`rules.digest` names the build that presses are **supposed** to run. It does not prove that they run it. A press running something else shows up when its votes disagree with others, or when a verifier re-checks an entry. Proof would need attested hardware, as the notary uses.

The rules must be deterministic: no local clock, no unordered iteration, no floating point. Changing them waits (proposed: 7 days, matching today's logic upgrade delay).

### 8.4 Permanent rules

The storage contract enforces these today even against a faulty logic contract. Without it, presses **and verifiers** must check them in every rules version:

- a card's registry entries cannot be deleted. The **content** of a version can be, by a signed order its policy allows, and the entry stays
- a DID cannot be moved to another card, and each new key must be signed by the one before, or by the recovery process
- a sub-card's deregistration time cannot be cleared
- history cannot be shortened

### 8.5 Known weaknesses

- **Old records.** An offline verifier or new press can be shown an old but validly signed record. `expires_at` limits this, but the committee must then renew on time. If a record expires, voting stops.
- **Two records with the same version.** Provable afterwards, not prevented. Presses keep the first they accept and raise an alarm.
- **Committee capture.** The committee controls the press list and rules. Independent key holders and the delays are the main defenses.

---

## 9. What happens to each contract operation

| Contract operation | Here |
|---|---|
| `RegisterCard` | Version 0 of a card object |
| `UpdateCardHead` | Next version |
| `RegisterAddressForward` | Not needed. The DID stays the same when a card's key changes; the new key is a new entry in its DID log |
| `RegisterSubCard`, `DeregisterSubCard` | Versions of a sub-card object. Approval names the primary card's current digest, and verifiers check it. **How sub-cards get DIDs and content keys is not designed yet** |
| `BatchUpdateCardHeads` | Not needed: it exists to save gas. Send updates separately |
| `ClaimOpenOffer` | Next version of an offer object, then version 0 of the new card. See §9.1 |
| `AuthorizePress`, `RevokePress` | Governance record. No longer per policy |
| `RegisterPolicy`, `DeregisterPolicy`, `DisablePolicyDeletePermanently` | `root_policies` in the governance record |
| `RotateAuthorizerKey` | Dropped. No write check was found that uses this key; confirm before removing |
| `RotateGovernanceKeys`, `SetProtocolVersion` | Governance record |
| `ProposeLogicUpgrade`, `ConfirmLogicUpgrade`, `CancelLogicUpgrade` | A new `rules` value with a delay |
| `ProposeVerifierUpgrade`, `ConfirmVerifierUpgrade`, `CancelVerifierUpgrade` | Part of `rules` |
| `RotateOnChainKeyScheme` | Dropped. It always reverts today |
| Eight domain operations | **Add back later.** A domain is another object type; its committee and fraud suspensions need designing |
| Press sequence numbers, chain and registry binding | Replaced by object versions and `network_id` |
| Gas payment and app gas balances | Dropped |
| *(new)* | Content deletion orders (`private_card_format.md §6`) |

**Policy change.** `approved_presses` is no longer needed in policies. It appears throughout the specs and in press and verifier checks, so removal is a cleanup task of its own.

**Notaries.** A notary that issues derived cards is approved today like a press, per policy. That limits what it can issue and has nothing to do with gas, so it should remain as a separate permission in the community's policy. Notaries do not vote.

### 9.1 Open offers

An open offer is an object whose versions count claims.

1. The first claim creates version 0 of the offer object from the issuer-signed offer. It records the offer ID, `max_acceptances`, `expires_at` and the policy.
2. Each claim is the next version. It names the hash of the new card's DID and the digest of its first entry. The readers check the offer, the policy and the recipient's signature. All presses check the count, the expiry and that the DID is unused.
3. The claim's certificate then authorizes version 0 of exactly that card. Presses vote on the card with the claim certificate in place of reader approvals.

Two people cannot take the last place, because only one entry can be certified for each version of the offer.

- **Interrupted claims.** If the process stops after step 2, anyone holding the claim certificate can finish step 3. The place stays reserved for that card.
- **Busy offers.** Claims on one offer are certified one at a time, and losers retry on the next version. That suits small groups. Many people claiming at once, as at an event, could be slow and must be measured.
- **Keys.** The claimant's device encrypts the new card and seals the content key to the two readers and the issuer. The offer must therefore carry the ancestor keys the card needs. How an openly shared offer does this without exposing the community's policy to everyone who sees the link is **not designed yet**.
- **Unlimited offers** need no counter. Each claim can go straight to creating the card, with the readers checking the offer.

---

## 10. Time

There is no block time. Presses reject a vote if the stated time is more than a tolerance from their own clock (proposed: 30 seconds), and each `commit` carries the press's clock reading. The certificate's time is the median. Expiry dates and delays use that time.

This is weaker than public anchoring if several presses collude. Publishing snapshots to an outside timestamp service is optional and undecided (§12).

---

## 11. Test version

**Goal:** show that presses can agree on card updates without a chain, and see how it behaves when presses fail or misbehave.

**In scope:** six local presses with separate stores, one committee, card creation, updates, revocation, sub-cards, open offers, adding and removing a press, and a verifier that reads from four presses.

**Must pass:**

1. Two competing updates end with exactly one certified, and the other rebuilt and applied, or rejected with a reason.
2. A holder submitting conflicting updates cannot block a revocation.
3. Two presses offline: updates still complete. Three offline: they stop cleanly and resume.
4. One press voting both ways cannot produce two certificates for one version.
5. The same update retried through another press gives one certificate.
6. A bad card approved by the submitting press alone is refused.
7. Non-reading presses can check an update's signature but never receive the content key.
8. A removed press's votes stop counting, and changing the list during a vote is safe.
9. A press restarted mid-vote does not vote twice.
10. An unknown policy condition is rejected.
11. An offer with one place left, claimed by two people at once, creates exactly one card.
12. A claim interrupted before its card is created can be finished by another press.
13. Twenty people claiming one offer at once all finish; record how long it takes.

`private_card_format.md §12` adds tests for the card format.

**Suggested order:** the voting rules as a pure library with a formal or exhaustive model, then one press with durable storage, then six, then the verifier, then governance changes.

---

## 12. Open questions

1. **Is two-pass voting acceptable?** It adds one round trip between presses. The one-pass alternative is five of six signatures, which tolerates only one press offline and needs its own recovery design.
2. **One committee or three?** This assumes one. Today root policies, presses and domains each have their own.
3. **Who runs the first five or six presses,** and are they independent organizations?
4. **Log tooling:** write the tile format in TypeScript, or host the log part where Tessera runs?
5. **Steering the second reader for new cards** (§6.2): is the commitment step worth the delay?
6. **Sub-cards and open offers** need designs for their DIDs and content keys (§9).
7. **Vote signatures:** P-256 is small, but certificates are kept as long-term evidence, unlike today's chain signatures. ML-DSA-44 signatures are 2,420 bytes each.
8. **Outside timestamps:** none, a non-chain service, or OpenTimestamps, which uses Bitcoin?
9. **Governance expiry:** how long, and who makes sure it is renewed?
10. **Can a revoked card become active again?** The current specs were not found to say. This draft does not decide it.
11. **Privacy of the logs:** entries show when each hashed DID changes, much as the chain shows it for addresses today. Is that acceptable?
12. **Alpha to beta:** should old single-signature certificates be re-certified by the network at the switch, or only when a card next changes? Who holds the alpha committee key, and does a second person back it up?

---

## Sources

- Repository: `plans/chain-risk-decision.md`, `specs/off_chain_registry_migration.md`, `specs/object_specs/registry_contract.md`, `specs/protocol-objects.md`, `contracts/logic-contract/src/`, `press/src/`
- [Cloudflare: How KV works][kv]
- [Cloudflare: Durable Objects][do]
- [Tessera][tessera]
- [serverless-log][sl]
- [C2SP tlog-tiles][tiles]

[kv]: https://developers.cloudflare.com/kv/concepts/how-kv-works/
[do]: https://developers.cloudflare.com/durable-objects/
[tessera]: https://github.com/transparency-dev/tessera
[sl]: https://github.com/transparency-dev/serverless-log
[tiles]: https://c2sp.org/tlog-tiles
