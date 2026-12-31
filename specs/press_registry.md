# Press-Hosted Registry — Exploratory Spec

**Version:** 0.4 (draft) — uses the private card format 0.4
**Date:** 2026-12-31
**Status:** Exploratory. For review. Nothing here is built, and no code should be written from it until David approves it.

**Changes in 0.4 (Phase 3 security review fixes; details in `plans/private-card-format/security-fix-log.md`)**

- One certificate schema (§5.7), certificate time rule (§10), and the alpha rules for `n = 1` made explicit, including the second-reader rule (§1.3, §6.2).
- Governance record schema completed: algorithms, sealing keys, separate limited keys for the app list and the login-site list, DID host list, independent checkpoint holder, limits, 90-day expiry (§8.1). Trust-reducing actions continue after expiry (§8.5).
- Registry key is the **card id**, a labelled hash of the DID's identifier, everywhere (`private_card_format.md §4.0`).
- Revocation uses a freeze; the press keeps no content key (§5.4, `private_card_format.md §7.2`). Revoked stays revoked, deregistered is final, the latest version is never deletable (§8.4).
- Hourly signed log checkpoints, kept by an independent holder, and a Merkle log from the start (§3.2, §10). Restore replays an ordered journal and compares it to the published checkpoint (§10.1).
- New sections: §10.1 restore, §10.2 limits, §13 implementation requirements. Sub-card and open-offer rows follow the design document revision 3 (§9).
- `[pending owner: Q2]` (2-of-3 committee keys) and `[pending owner: Q6]` (freeze length) are recommendations only.

**Relationship to other documents**

- The full design for option H in `plans/chain-risk-decision.md`, which builds on option G ("no chain").
- An alternative to the gossip design in `off_chain_registry_migration.md`. That design catches conflicting updates afterwards. This one prevents them, within the limits in §4.
- `private_card_format.md` (0.4) is the companion document. It covers the DID, the content key, deletion and the chain of trust. This one covers the press network. Together they are option H. **Where the two disagree on a hash input, `private_card_format.md §4.0` wins.**
- `plans/private-card-format/design-subcards-open-offers.md` (revision 3) is authoritative for sub-cards and open offers.
- Would replace `object_specs/registry_contract.md` if adopted. That contract stays the system of record until then.

---

## 1. Summary

A small network of presses keeps the registry together, with no chain and no gas.

1. A wallet sends a signed update to a random press.
2. That press and one other, which the wallet does not choose (§6.2), are given the card's content key. They read the card and check it against policy and then discard the key. **Presses never keep a content key.** The rest check signatures and hashes without reading it.
3. The presses vote in two passes. With six presses, four must agree in each pass.
4. The result is a **certificate** (§5.7) that anyone can check. Each press stores it and adds it to its own public append-only Merkle log, and signs hourly checkpoints that an independent holder keeps (§3.2, §10).
5. A governance committee, separate from the presses, signs the records that say who the presses are and which rules apply. Two limited keys, separate from the committee, sign the app list and the login-site list (§8.1).

### 1.1 What is decided and what is proposed

| Point | Status |
|---|---|
| One network-wide press list; communities do not choose presses | Decided (David, 2026-12-30) |
| Wallet sends each update to a random press on the list | Decided |
| Majority threshold: four of six | Decided "for now" |
| Governance records signed by a committee that need not be the presses; the press list lives in them | Decided |
| Two presses read each card: the submitting press and one assigned press (alpha: the one press is both, §1.3) | Decided |
| Presses host the encrypted cards; the registry holds only hashes, listed by the card id, a labelled hash of the DID's identifier | Decided |
| A separate content key opens a card; the public key only checks signatures. **Presses never keep a content key** | Decided |
| Key envelopes live in the blob header, covered by the blob hash | Decided (David, 2026-12-30) |
| Presses stay serverless | Requirement |
| Two-pass voting (§5) | **Proposed** |
| Alpha runs on a single press (`n = 1`, `f = 0`), then grows into the network by governance records (§1.3) | Decided (David, 2026-12-30) |
| The app list and the login-site list are signed by separate limited keys: not the press key, not the committee root. They cannot change presses, roots or the committee. Lists carry a version and an expiry | Decided (Phase 3 Q3) |
| Governance records last 90 days. Trust-reducing actions remain allowed after expiry | Decided (Phase 3 Q10) |
| An independent holder keeps the hourly log checkpoints and the governance records, and acts as press auditor | Decided (Phase 3 Q9) |
| ML-DSA only for DIDs in alpha, with the Ed25519 update-key fallback if the draft breaks | Decided (Phase 3 Q8) |
| `[pending owner: Q2]` The committee is 2-of-3 on separate hardware keys | Recommended, not decided |
| `[pending owner: Q6]` A revocation order may freeze a card for 7 days, renewable | Recommended, not decided |
| One governance committee instead of three | Assumed for the test version; not confirmed |
| Everything else | Proposed |

### 1.2 Out of scope for the test version

Domains (DNS), batch updates, notary integration, gated reads, post-quantum vote signatures beyond ML-DSA-44, migration of existing data.

**Domains (DNS) must be added back** before this could replace the registry contract. They are left out only to keep the test version small (David, 2026-12-30). See §9 and `plans/TODO.md`. Alpha login uses a stop-gap list of domains, signed by the login-site key and listed in the governance record (Phase 0 Q1, §8.1).

### 1.3 Alpha: one trusted press, then the network

Added 2026-12-30 (David): the alpha test runs a few initial communities on **a single press run by David**. Those communities trust the operator; this is the early days of the protocol. Beta moves to the network described in the rest of this spec.

**Alpha is the same protocol with `n = 1`, `f = 0`, so `q = 1`.** It is not a separate design, so nothing written for alpha is thrown away.

| | Alpha | Beta |
|---|---|---|
| Presses (`n`) | 1 | 6 or more, independent operators |
| Dishonest presses tolerated (`f`) | 0 | 1 |
| Signatures per certificate (`q`) | 1 | 4 of 6 |
| Voting | The press runs round 0 internally: it emits `prepare` and `commit` and the certificate holds the signed `commit` (§5.7) | Two passes (§5) |
| Readers | The one press is both the submitting and the second reader. **The second-reader rule** (§6.2) | Two different presses (§6) |
| Governance record | Same format; one press in the list; committee as in §8.1 | Same format; full list; committee separate from the presses |
| Card format, DIDs, content keys, certificates, logs | Unchanged | Unchanged |
| Time | The press's clock, with the monotonic and jump rules of §10 | The (f+1)-th smallest clock reading (§10) |
| Checkpoints | Signed hourly and kept by an independent holder (§10) | Same, plus the other presses compare logs |

**The alpha rules, stated once.**

- **Second reader.** If fewer than two presses can read (`n = 1`, or `f = 0` with one press), the reader set is the submitting press only. `reader_approval` is signed once, and the second-reader checks in §6.3 item 2 are skipped. The same rule is referred to from `private_card_format.md §2.1`.
- **Certificate.** In alpha the press emits a round 0 `prepare` and `commit` internally. The certificate holds only the signed `commit` (and the approval), so its signed bytes equal a beta commit and verifiers do not change. Verifiers compute `q` from the record.
- **Class and round changes** are not needed in alpha. The rule that a press holding a valid revocation order approves no ordinary update still applies (`private_card_format.md §7.2`).
- **The log.** The press keeps a public append-only log. **A rewrite of history is detected only through checkpoints that someone else holds** (§10, H8). An unwitnessed log proves nothing.

**What stays the same.** Wallets, verifiers and the card format. A certificate is already "a list of signatures from presses in the governance record, at least `q`", so an alpha certificate is a valid certificate with one signature.

**What alpha gives up, and the communities must be told** (the full list is `private_card_format.md §14`):

- The press can read every card (it sees every content key during checks), can refuse to certify or serve a card, and can go offline, which stops all updates including revocations.
- Nothing stops the press from certifying a card that breaks policy. The check in §6.4 needs a second reader.
- A lost or damaged press store loses cards unless backed up. Alpha needs the journal of §10.1, and the issuer and holder content-key backups still apply.
- Time is whatever the press's clock says.
- One person may run the press, wallet service, relay, DID host, off-site store and committee. The separations of this design then do not exist.

**Moving from alpha to beta** uses the ordinary governance process (§8.2), one step at a time, with no change to cards already issued:

1. Publish a new governance record that adds a second press. The new press copies every certificate and card before it votes (§8.2).
2. While `n` is small the record uses `f = 0`. With `f = 0`, `q = floor(n/2) + 1`: two presses need both, three need two. This tolerates a press being offline but not a dishonest one. **The two-pass vote runs whenever `n >= 2`**, because a single pass can deadlock when two valid updates split the vote (§5.1), even at `f = 0`. Only the second reader and the Byzantine thresholds wait for `f = 1`. **`n = 2` is less available than `n = 1`** (`q = 2`: any outage stops every write, including revocations), so go from one press to three.
3. Add presses one per record until there are six or more, from independent operators. Then publish a record that sets `f = 1`.
4. Turn on the second reader when `f` becomes 1.
5. Hand the committee seats to the beta committee in a governance record signed by the alpha committee (§8.1).

Cards certified during alpha keep their single-signature certificates. They remain valid if they were valid under the record in force when issued **and** the press's log still shows them. A certificate made by a press key later retired counts only with proof that it is in that press's final published checkpoint (§10, H8). A verifier who wants beta-level assurance for an old card can ask for it to be re-certified by the network at the cut-over (one statement over the alpha log head) or when the card next changes (§12).

---

## 2. Terms

| Term | Meaning |
|---|---|
| **Object** | Anything with its own version history: a card, a sub-card registration, an open offer, a deletion order. (The earlier "network snapshot" object is dropped, §6.2) |
| **Version** | An object's position in its history. Genesis is version 0 |
| **Card id** (also "card key") | `H("mcp/card/v1/id", scid)`, a labelled hash of the DID's identifier. The registry key for a card. Defined once in `private_card_format.md §4.0`; every older "hash of the DID" means this |
| **Entry** | One line in the registry: `kind`, `net`, object id, version, hash of the proof blob, `did_log` value and previous entry (`private_card_format.md §4.1`). It has no time and no envelope, and does not show whether a card is revoked |
| **Entry digest** | `H("mcp/registry/v1/entry", RFC 8785 JSON of the entry)`. This is what presses vote on |
| **Content key** | The one key that opens every version of a card |
| **Submitting press** | The press the wallet contacted |
| **Second reader** | The other press that reads the card, chosen by rule (§6.2). In alpha there is none and the submitting press is the whole reader set |
| **Reader** | A press that opens a card during a check. It discards the key afterwards |
| **Certificate** | Proof that enough presses committed to one entry digest for one version of one object. Schema in §5.7 |
| **Commit, prepare, round, status, prepared proof** | Voting messages and terms of §5.2 |
| **Receipt** | A press's signed promise to log a certificate within 60 seconds, with the log position (§3.2) |
| **Checkpoint** | A press's signed log size and root, published at least hourly to the independent holder (§10) |
| **Verifier queries** | How many presses a verifier asks for the latest entry (§4, §7). Not card reads |
| **Fetch proof** | A signature that lets a verifier download an encrypted card (`private_card_format.md §6.3`) |
| **Governance record** | The committee-signed record of the press list and rules (§8.1) |
| **n, f, q** | Number of presses; number assumed dishonest; signatures needed |

---

## 3. What is stored and where

| Data | Where | Who can read it |
|---|---|---|
| Encrypted cards (proof and content blobs, with the blob header and key envelopes) | Each press's blob storage, not IPFS, so they can be deleted | Anyone with a valid fetch proof, and then only the key holders can open them |
| DID logs (public keys) | Each press | Anyone with the DID |
| Registry entries (hashes only) | Each press | Anyone |
| Fetch public keys (one per card) | Each press | That press; they let it check fetch proofs |
| Current version of each object, votes, locks and freezes | Each press's own strongly consistent store | That press; served on request. A freeze is private to the presses |
| Certificates | Each press's store and public log | Anyone |
| Governance records | Every press, every press's log, **and the independent holder's copy** | Anyone |
| Log checkpoints | Every press, and the independent holder | Anyone |
| Notice mailboxes and the private offer records | The press (alpha) | The primary holder; the press |
| The off-site journal | A store in a separate account (§10.1) | Encrypted before it leaves the press |

**A press stores no content key, ever.** It holds one only in memory during a check. Revocation (`private_card_format.md §7.2`) is built so that no press needs to keep a key.

### 3.1 The voting store must be strongly consistent

A press must never vote for two different entries in the same round, even when two requests arrive together. Presses today use Cloudflare Workers KV (`press/wrangler.toml`), which is [eventually consistent][kv] and which Cloudflare advises against for atomic operations. It **must not** hold votes or locks.

Proposed: one [Durable Object][do] per press (alpha: one for the whole press, so a claim is one transaction; design document §3.1), which gives transactional, strongly consistent storage and stays serverless. A press on another host needs an equivalent, such as a conditional write in DynamoDB or a Postgres row lock. A vote must be durable before it is sent. **No outbound call is awaited inside a transaction.**

### 3.2 Each press keeps its own log

There is no shared log and no leader. Each press appends every certificate and governance record it accepts to its own **Merkle log**, in the [tlog-tiles][tiles] format, and signs checkpoints of it. A plain hash chain is **not** used, because it cannot give short inclusion proofs (H8). The logs may order entries differently. Each object's own version chain gives the order that matters.

Logs add audit, not agreement:

- Presses fetch each other's checkpoints and check that each log only grows.
- A press that accepts a certificate returns a signed receipt, with the log position, promising to log it within a set time (proposed: 60 seconds). A receipt with no matching log entry after that is evidence against the press.
- Presses compare logs to find certificates they missed.
- **Every press signs a checkpoint at least hourly and sends it to the independent holder** (§10). In alpha that is the only defence against a rewritten log.

**Tooling.** No off-the-shelf option fits serverless Cloudflare presses today:

| Option | Fit |
|---|---|
| [Tessera][tessera] | Maintained and described as production ready. A Go library with AWS, GCP and POSIX storage drivers. No Cloudflare driver, and the press is TypeScript |
| [serverless-log][sl] | **Not usable.** Its README says it is sunsetting, will be archived in early 2027 and must not be used for new logs |
| Write tiles from the press | tlog-tiles is a published format of static files. The hashing is small but must be written and tested |
| Presses host on AWS or GCP | Tessera would fit better, but the press would need a Go component |

The test version writes a Merkle log in tlog-tiles format from the start. The choice of tooling for beta stays open (§12).

---

## 4. Thresholds

`q = floor((n + f) / 2) + 1`. Any two groups of `q` presses then share more than `f` members, so at least one honest press is in both.

With `f = 1`:

| Presses (n) | Must sign (q) | Can be offline if none is dishonest | Verifier queries needed to be sure (§7) |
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
- **Verifier queries** `= n - q + f + 1`. This reproduces the table (4/3, 5/3, 6/4, 7/4, 8/5). In alpha (`n = 1`, `q = 1`, `f = 0`) it gives 1. A verifier computes it from the governance record, including during the transition.
- With `n = 2`, `q = 2`: any outage stops every write, including revocations. Skip `n = 2` (§1.3).

---

## 5. Agreeing on an update

### 5.1 Why two passes

Suppose two valid updates to one card arrive together and the presses split three to three. With a single pass and "one signature per version", the card is stuck forever.

This can be done on purpose. A holder who expects a revocation could submit competing updates to jam their own card. Letting presses switch votes after a tie is not safe with one pass either: a press asked to switch cannot tell whether the first choice had already gathered four signatures.

Two passes fix this. Presses commit only after seeing proof that enough of them prepared the same entry, so a later round can always discover an entry that might have been committed. This is the approach of PBFT and Tendermint, applied to each object separately with no leader and no global order.

### 5.2 Messages

Every message is signed by a press and names the network ID, governance version, object, version, round and message type. Signatures use the press's key from the governance record (§8.1) under a context string `mcp/vote/v1/<message type>`.

| Message | Meaning |
|---|---|
| `reader_approval` | "I read this entry and it passes the rules." Signs the entry digest only. A class field, `priority` (the revoked version that ends a freeze) or `normal`, is carried **outside the signed bytes**, goes only to presses, and is dropped before the certificate is built. It must not appear in certificates or public logs. **Alpha omits it** |
| `prepare` | "I vote for this digest in this round" |
| `commit` | "I have seen `q` prepares for this digest in this round." Signs `(entry digest, round, clock reading)`. In alpha the press emits it itself (§1.3) |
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

- **A revocation** is not built by a press. A valid revocation order **freezes** the card at every press it reaches (`private_card_format.md §7.2`), and a frozen press approves nothing but the issuer-signed revoked version. The order goes to **every** press, because it holds no content key for the non-readers (the key for the version it names is sealed to the readers only). A press that holds the order forwards it to a changed second reader. Test 101 asserts that this holds when the holder uses every press. The issuer's device builds the revoked version on the frozen head and submits it as an ordinary update; it has no competitor while the freeze stands.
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

### 5.7 The certificate

A certificate is the proof that `q` presses committed to one entry digest. This is the only schema; `private_card_format.md §4.5` refers here.

```json
{
  "v": 1,
  "net": "<network id>",
  "gov_version": 12,
  "kind": "card",
  "obj": "<object id; for a card, the card id>",
  "version": 3,
  "entry": { "<the registry entry, private_card_format.md §4.1>" },
  "entry_digest": "<hex32>",
  "round": 0,
  "commits":   [ { "press": "<press id>", "alg": "ML-DSA-44", "clock": "<ISO 8601>", "sig": "<base64url>" } ],
  "approvals": [ { "press": "<press id>", "alg": "ML-DSA-44", "sig": "<base64url>" } ],
  "time": "<ISO 8601, the certificate time>",
  "log": [ { "press": "<press id>", "tree_size": 1042, "leaf_index": 1041, "root": "<hex32>", "sig": "<base64url receipt signature>" } ]
}
```

- **Commits.** At least `q` commits, all for the same entry digest and the same round. Each signs `(context, net, gov_version, obj, version, entry digest, round, clock)`. The `alg` field names the signature algorithm, so a later algorithm needs no format change.
- **Approvals.** The reader approvals, signed over `(context, net, gov_version, entry digest)`. **The class is not signed and is not in the certificate.** In alpha there is one approval and one commit, both by the one press. Prepares never travel with a certificate.
- **Time.** `time` is the **(f+1)-th smallest** `clock` among the commits (§10). In alpha it is the single press's clock reading.
- **Log.** Each press that logged the certificate adds its signed receipt with the log position and root, so wallets can compare logs (H8). Receipts are advisory in the vote, and required to prove inclusion after a press key is retired (§10).
- **A verifier needs no other data** than the certificate and the governance chain: it checks that `gov_version` is a valid record, that each commit is from a press listed in it, that the `q` computed from the record is met, and that the time lies inside the record's validity (§8.5).

---

## 6. Checking an update

### 6.1 What the readers check

The submitting press and the second reader (alpha: the one press) each, independently:

1. fetch the current version and confirm its certificate and the DID log it names
2. open the content key sealed to them and decrypt the proof part
3. confirm the blob and the DID log match the hashes in the proposed entry: `blob`, and `did_log` recomputed from the log's latest versionId and the blob (`private_card_format.md §4.0`)
4. **apply the inner version rule:** the inner DID identifier, version and `prev` must equal the entry's, and on the latest version a missing content part is a failure. This applies to every ancestor opened (crypto review H1, H2)
5. check the signatures inside the card, and the updater's signed header. Each signature covers the version and `prev`
6. check that every key envelope opens to the key the blob's commitment names, and that the **issuer's envelope** is present and sealed to the issuer's current receiving key from its certified DID log
7. evaluate the community's policy, including `update_policy`, `revocation_permissions`, `deletion_permissions` and issuance predicates. "Now" is the certificate time the update will get: the prior certificate's time and the proposer's time within the tolerance (§10), written into the approval so both readers use the same value
8. confirm the policy chains to a recognized root, using the ancestor list inside the signed proof body (`private_card_format.md §10`)
9. check that the registered fetch public key derives from the content key (`private_card_format.md §6.3`)
10. apply the permanent rules (§8.4)
11. **discard the content key and the decrypted card.** No press keeps a content key, including for a pending revocation

The updater's device builds and encrypts the card once, so every press sees the same bytes and gets the same entry digest. A retry through another press therefore joins the same vote and does not compete with the first attempt. **Presses add nothing inside the card**, including for a revocation: the issuer's device builds the revoked version (`private_card_format.md §7.2`). Their approval is the certificate.

**Policy conditions must fail closed.** The press today passes any predicate type it does not recognize, and `field_match` is not implemented (`press/src/functions/predicates.ts`). Here a reader must reject what it cannot evaluate.

### 6.2 Choosing the second reader

**If fewer than two presses can read** (`n = 1`, as in alpha), the reader set is the submitting press only. `reader_approval` is signed once and the second-reader checks in §6.3 item 2 are skipped. This is the whole rule for alpha; §1.3 and `private_card_format.md §2.1` refer here.

Otherwise rank all presses except the submitting one by

`H("mcp/press/v1/rank", card id or object id, current entry digest, governance version, press id)`

The lowest is the second reader. **For version 0 there is no current entry digest, and the input is the entry digest of the proposed first entry.** The earlier "snapshot" object (a certified object holding every press's checkpoint) is **dropped**: it had no schema, author, readers or definition of "current", and nothing needs it. The independent holder and the presses' own checkpoint exchange (§3.2, §10) replace it.

If the second reader does not answer, the next in rank may act, but other presses accept it only after they have themselves waited a set time since first seeing the request.

**Limits**

- **The wallet chooses one reader and the rule fixes the other, given that choice.** A colluding wallet can choose the lowest-ranked press so that the second reader becomes the next, and can grind the rank input on an existing card with no-change updates. This weakens "the wallet does not choose".
- **New cards can be steered.** A dishonest issuer working with a holder can generate keys until the rule picks a friendly press. One fix is to register a commitment first and use the next checkpoint, which adds delay. The test version accepts and records this weakness.
- A dishonest submitting press can claim the second reader is offline. The wait limits this but does not prevent it.

### 6.3 What the other presses check

They never get the content key, so they do **not** read the card. They can still check signatures, because a public key no longer opens a card.

They check:

1. the governance version is current and both readers are on the press list
2. the second reader is the one the rule picks (skipped when the reader set is one press, §6.2)
3. both approvals are over the same digest
4. the version follows the latest certified one
5. the updater's signature on the header, using the public key in the updater's DID log. **For an update that changes DID keys, the key signing is the previous ML-DSA card key or the committed recovery key** (`private_card_format.md §3.2`), plus proof that the new key is held. There is no "recovery process" exception. For a revocation, the order names the card and a certified version and is checked by the readers (`private_card_format.md §7.2`)
6. **the whole DID log verifies, extends the certified one, and its identifier hashes to the card id** (a press never trusts a log only because the holder supplied it)
7. the DID host is in the governance record's list, and the DID path holds no name
8. the blob matches the hash in the entry, and `did_log` recomputes
9. their own voting rules (§5.5)

Whether that person is **allowed** to make the update depends on the policy, so only the readers check it.

### 6.4 What this protects against

| Problem | Outcome |
|---|---|
| Submitting press approves a card that breaks policy | Stopped by the second reader (beta). Alpha has none |
| Both readers are dishonest | They can approve an update the policy forbids, but cannot invent one nobody signed. The approvals name both presses. **A verifier reading only the latest version sees the card's fields, not who was allowed to change them**, so it may not notice an un-revocation or a dropped note: the permanent rules (§8.4) and the issuer's own watching of its entries (`private_card_format.md §7.2`) cover this, and a verifier may run a full-history check over the proof parts. The card needs repair by a later update |
| A third press is dishonest | Cannot create conflicting versions (§4) |
| A press refuses an update | The wallet tries another |

For comparison, one bad press can do this alone today: the contract does not check community policy or the holder's signature.

**Readers gain lasting access.** One content key opens every version, and each update goes to the readers. After about ten updates nearly every press has held a card's key at some point, and a reader also receives the keys of every ancestor it needs. Presses must discard them, but cannot prove they did. Changing a card's key resets this for that card (`private_card_format.md §6.5`, §8).

### 6.5 Wallet behavior

- Pick a random press from the current list. On failure or timeout, try another with the same signed update, with the content key sealed to the new press.
- Random choice spreads load. It is **not** a security check, because the wallet does the choosing.
- Rate limits counted by each press separately would allow up to `n` times the limit. Count from certificates across the logs. Counts will lag slightly.
- The wallet saves new keys to the keyring and gets confirmation before it submits (`private_card_format.md §13`).

---

## 7. Reading and verifying

To verify a card, a verifier:

1. receives a presentation (`private_card_format.md §2.2`), a statement, a DID identifier and a sealed content key from the holder, and checks that the presentation names it
2. checks the governance chain and press list (§8), including that the record has not expired (§8.5)
3. gets the DID log and encrypted card from any press, or from the holder directly. A press serves the card only against a fetch proof (`private_card_format.md §6.3`)
4. asks several presses for the latest entry under the card id, and takes the highest version. **Each press returns the entry, its certificate and a signed head attestation** (below), for every object kind
5. checks that the certificate has `q` valid commits from listed presses, that the hashes match, and that the DID log's latest versionId and the blob recompute `did_log`
6. decrypts the latest version and applies the inner version rule. If it does not open, the card cannot be relied on. Otherwise checks that it is not revoked, and checks signatures, policy and issuer chain up to a root. **For each ancestor card it also looks up the ancestor's latest entry** and checks that the version relied on is still current for the "today" question (`private_card_format.md §10.2`), asking as many presses as step 4 requires
7. returns one of the results of `private_card_format.md §7.1`. Only a card checked against a fresh head is `valid`

**Head attestation.** A certificate is made once, so it cannot show that an entry is still the latest. A press returns with every head lookup a signed attestation:

```json
{ "net": "...", "kind": "card", "obj": "<object id>", "version": 3, "entry_digest": "<hex32>",
  "as_of": "<ISO 8601, press certified time>", "gov_version": 12, "press": "<press id>",
  "signature": "<ML-DSA-44, context mcp/registry/v1/head>" }
```

A **staple** is the certificate plus attestations from as many presses as the read rule needs (alpha: one), with a `max_age` on `as_of`. A bare certificate proves "registered at time t" and, for a deregistered sub-card entry, that it is dead; it is never proof of current state. A staple can hide a revocation for up to `max_age`; say so to integrators. Fetching a staple just before each login moves the surveillance to the wallet; it does not remove it.

**How many presses to ask.** The number is `n - q + f + 1` (§4). With six presses and one dishonest, asking **four** guarantees that at least one honest press involved in the latest completed update answers. In alpha it is one. Asking fewer is faster and usually right, but can miss a recent revocation. The caller should be told which was done.

If a press reports a prepared but uncertified entry, the verifier can help finish the vote. A press that holds a valid revocation order should tell anyone who proves they can open the card, using the fetch proof.

**Offline verification** needs a stated time limit on how old the certificates and governance record may be. Default: a certificate is accepted offline if its time lies inside its governance record's validity (§8.5) and the record chain is valid, and its head attestation (if any) is no older than the caller's `max_age`.

---

## 8. Governance

### 8.1 The governance record

A hash-chained record that replaces the governance parts of the logic contract:

```json
{
  "v": 1,
  "network_id": "<fixed for the life of the network; a restart gets a new id>",
  "version": 7,
  "prev_record": "<H('mcp/gov/v1/record', canonical record of version 6)>",
  "alg": "ML-DSA-44",
  "committee": {
    "members": [{ "key_id": "<text>", "alg": "ML-DSA-44", "public_key": "<base64url>" }],
    "threshold": 2
  },
  "presses": [
    { "press_id": "<press id>", "alg": "ML-DSA-44", "public_key": "<base64url>",
      "enc": { "alg": "X-Wing", "key": "<base64url>", "valid_from": "<ISO 8601>", "valid_until": "<ISO 8601, at most 31 days after valid_from>" },
      "url": "<https endpoint>", "operator": "<organization>" }
  ],
  "f": 1,
  "root_policies": ["<policy scid>"],
  "app_list":   { "key": { "alg": "ML-DSA-44", "public_key": "<base64url>" }, "latest_version": 41, "latest_hash": "<hex32>", "max_age_days": 30 },
  "login_sites": { "key": { "alg": "ML-DSA-44", "public_key": "<base64url>" }, "latest_version": 12, "latest_hash": "<hex32>", "max_age_days": 30 },
  "did_hosts": ["did.membershipcard.io"],
  "auditors": [{ "id": "<text>", "alg": "ML-DSA-44", "public_key": "<base64url>", "url": "<https endpoint>" }],
  "limits": { "<§10.2 limits, with the defaults of the design document>" },
  "protocol_version": "<text>",
  "rules": { "version": "<text>", "digest": "<H('mcp/gov/v1/rules', rules build)>" },
  "not_before": "<ISO 8601>",
  "expires_at": "<ISO 8601, at most 90 days after not_before>",
  "signatures": [{ "key_id": "<text>", "alg": "ML-DSA-44", "sig": "<base64url>" }]
}
```

- Each record is signed by the threshold of the **previous** record's committee, under context `mcp/gov/v1/record`.
- Version 1 is built into released software.
- **Committee members are keys, not cards.** Checking a record must not depend on the registry it governs. Press, committee and root-policy identifiers are therefore public by design (review-2 item 8); content keys are never listed, except for the app branch below.
- **Algorithms.** Every key and signature names its `alg`. Hashes are the labelled SHA3-256 of `private_card_format.md §4.0` throughout; the older "sha256" for `rules.digest` is dropped.
- **Press sealing keys.** Each press lists the key content keys are sealed to, and its validity. **Press sealing keys rotate monthly and old ones are destroyed**, since they unlock recorded traffic (L5).
- `q` is computed from `n` and `f`, never set by hand.
- **`[pending owner: Q2]` Committee.** Recommended: a **2-of-3 committee from the first real record**, on separate hardware keys, at least one held by a second person; never the press key. The record above shows `threshold: 2`. If the owner keeps one key, each record must instead commit to a **different offline successor key** that is required for committee changes, and the alpha key and its copy are the same key, so theft undoes the network. This is the reviewer's recommendation only; Phase 3 Q2 is not answered.
- **Limited keys (Phase 3 Q3).** The **app list** and the **login-site list** are signed by their own keys named in the record. They are not the press key and not the committee root, and they **cannot change presses, roots, the committee or any other field of the record**. Each list carries a `list_version`, an expiry, and the record's `latest_hash` pins the current one. Verifiers refuse an expired list. The app list is the app-certification keyring of the design document §1.13; the login-site list is the stop-gap domain whitelist (Phase 0 Q1). A new app does not need a new governance version.
- **Independent holder.** `auditors` names the independent holder of checkpoints and governance records (Phase 3 Q9). Clients check **both** the press's copy and the holder's copy of a record, and a record the holder has not seen is treated as suspect.
- **DID hosts.** `did_hosts` is the allow-list verifiers apply to DID moves and to resolution (`private_card_format.md §3.3`).
- **Delay rule.** A verifier rejects a record whose `not_before` is earlier than the previous record's plus the delay its change requires (§8.2, §8.3). The signer chooses `not_before`, so the delay protects nothing unless verifiers enforce this.

**Presses record governance changes. They do not approve them.** A press being removed must not be able to block its removal. A stolen press must not be able to hide its own removal: a verifier that finds the independent holder's copy newer than what the press serves does not trust that press.

### 8.2 Changing the press list

- **Add or remove one press per record.** Overlap between old and new voting groups is guaranteed for a single addition or removal. It is **not** guaranteed for a swap: replacing one of six leaves an overlap of only one press, which could be the dishonest one. A replacement is an addition, then a removal.
- **Adopt one version before starting the next.** The next record is valid only once `q` presses have confirmed adopting the current one.
- **Additions wait** (proposed: 7 days), so a flood of bad presses is visible first. A new vote counts for every community. The wait is enforced as in §8.1: the new record's `not_before` is at least the previous one's plus 7 days, and presses and verifiers reject a record that breaks this.
- **Removals take effect when each press receives the record.** That is quick but not instant.
- A new press copies all current certificates and open votes before it votes.
- Every message and certificate names its governance version. After adopting version N+1, a press does not vote under N.

### 8.3 Rules

`rules.digest` names the build that presses are **supposed** to run. It does not prove that they run it. A press running something else shows up when its votes disagree with others, or when a verifier re-checks an entry. Proof would need attested hardware, as the notary uses.

The rules must be deterministic: no local clock, no unordered iteration, no floating point. Changing them waits (proposed: 7 days, matching today's logic upgrade delay), enforced by the same `not_before` rule.

### 8.4 Permanent rules

The storage contract enforces these today even against a faulty logic contract. Without it, presses **and verifiers** must check them in every rules version:

- a card's registry entries cannot be deleted. The **content** of a version can be, by a signed order its policy allows, and the entry stays. **The latest version's content can never be deleted**
- a DID cannot be moved to another card, and **a key change needs a signature by the previous ML-DSA card key or the committed recovery key, plus proof that the new key is held** (`private_card_format.md §3.2`). There is no "recovery process" exception
- **revoked stays revoked:** once a card's latest version is revoked, no later entry for that card clears it. After revocation the card may still be updated, only by parties its policy allows (never the holder), and every such version must stay revoked; deletion orders for versions that are not the latest also stay allowed. A verifier reports `REVOKED_FINAL` for a version that clears the flag. A revoked card may carry an issuer-signed pointer to a new card (`private_card_format.md §7.3`)
- **an entry with `state: deregistered` is final;** a later entry for the same `obj` is a protocol violation and the verifier reports `PRESS_RULE_VIOLATION`
- a sub-card's deregistration time cannot be cleared
- history cannot be shortened
- a DID log is verified as a whole, and extends the certified one (§6.3)

### 8.5 Expiry and known weaknesses

**Expiry (Phase 3 Q10, M8).** A governance record lasts at most **90 days** (`expires_at` is at most 90 days after `not_before`). When a record expires, **only actions that reduce trust are allowed**: revoking a card, deregistering a sub-card, deleting content, freezing a card, removing a press, revoking an offer. Everything that grants trust (issuing, updating to new keys, adding presses or committee members, registering, new offers) stops. Verifiers return `GOVERNANCE_EXPIRED`, never "valid", for anything that depends on an expired record. The operator is alerted 30, 14 and 3 days before expiry, and the record is renewed on a calendar owned by a named person. Limited-key lists expire on their own schedule (`max_age_days`).

**Known weaknesses**

- **Old records.** An offline verifier or new press can be shown an old but validly signed record. `expires_at` limits this, and the independent holder's copy exposes it (§8.1).
- **Two records with the same version.** Provable afterwards, not prevented. Presses keep the first they accept and raise an alarm.
- **Committee capture.** The committee controls the press list and rules. Independent key holders (`[pending owner: Q2]` 2-of-3), the delays, the independent holder's copy and the limits on the app and login-site keys are the main defences. **A stolen single committee key names the thief as the whole committee,** and only a new software release undoes it.
- **A stolen or compromised press can hide its own removal** by not serving the record that removes it. The independent holder's copy is the check.
- **Backdating.** See §10.

---

## 9. What happens to each contract operation

| Contract operation | Here |
|---|---|
| `RegisterCard` | Version 0 of a card object |
| `UpdateCardHead` | Next version |
| `RegisterAddressForward` | Not needed. The DID stays the same when a card's key changes; the new key is a new entry in its DID log |
| `RegisterSubCard`, `DeregisterSubCard` | Version 0 and version 1 of a hash-only `kind: "subcard"` entry (design document §1.3). A sub-card has no DID, no blob and no content key; the entry names no primary. Non-reader presses check the entry shape, the version chain and permanence (design document §1.6 N1 to N5). Deregistered is final (§8.4). This is an intended change to §6.3 item 5: non-readers check no sub-card signature |
| `BatchUpdateCardHeads` | Not needed: it exists to save gas. Send updates separately |
| `ClaimOpenOffer` | **No offer entry is written by a claim.** The press keeps a private counter and writes only version 0 of the new card. See §9.1 |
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
| *(new)* | Content deletion orders: their own certified object kind (`private_card_format.md §6.1`) |
| *(new)* | Revocation orders and freezes (`private_card_format.md §7.2`): private to the presses, no entry |
| *(new)* | Head attestations for every object kind (§7), and signed log checkpoints (§3.2, §10) |

**Policy change.** `approved_presses` is no longer needed in policies. It appears throughout the specs and in press and verifier checks, so removal is a cleanup task of its own.

**Notaries.** A notary that issues derived cards is approved today like a press, per policy. That limits what it can issue and has nothing to do with gas, so it should remain as a separate permission in the community's policy. Notaries do not vote.

### 9.1 Open offers

The design is `plans/private-card-format/design-subcards-open-offers.md` Part 2 (revision 3). In outline:

- An open offer is one public registry object (`kind: "offer"`) showing only existence, state, epoch and blob hash, plus an encrypted package opened by a link key. Its counters (`max`, `claims`, `expires`) are **private to the single alpha press**.
- **A claim writes only the new card's entry.** There is no public claim entry and no public counter. The press increments its private counter and writes the card in one Durable Object transaction, with a re-read of everything it relied on. The card entry's certificate is the evidence of the claim.
- **Claim receipt (M4).** The press signs a private receipt `{net, offer_id, card_obj, claim_no}` for the holder and the issuer. The issuer compares it with its `card_issued` notices. Two cards with one number, or a number above the limit, prove misconduct. Nothing public is added. The rest is disclosed: a hostile single press can issue past a limit.
- **Interrupted claims** are covered by idempotent retries with the same request digest, not by a half-written offer entry.
- **Beta.** A shared count across presses and claim voting are Phase 4 decisions (design document §2.14). Until then, offers run on the single alpha press.
- **Backup.** The private counters are in the journal (§10.1). After a restore, counted offers stay frozen until the journal replay brings each counter back (`OFFER_FROZEN`).
- **Compromised issuer key (M7).** A rotation marked "compromised" freezes all open offers signed by older keys until the new key confirms each one. An authenticated "list my offers" lets the issuer see what exists.

---

## 10. Time, checkpoints and restore

### Time

There is no block time.

- **What a vote checks.** Each `commit` signs `(entry digest, round, clock reading)`. A press refuses to commit if the proposer's time is more than the tolerance (proposed: 30 seconds) from its own clock. The proposer's time is carried in the first `prepare`; the updater's header has no time. A retry through another press, a takeover or a round change reuses the same proposer time rather than failing the tolerance.
- **Certificate time** is the **(f+1)-th smallest** clock reading among the commits. With `f = 1` and four commits this is the second smallest, which a single dishonest press cannot move outside the honest readings. In alpha it is the one press's reading. (The earlier "median" was undefined for an even number of readings.)
- **Expiry dates and delays use certificate time.** Governance records, which are signed by the committee and not voted on, are checked against the delay rule of §8.1 (`not_before` of the next record is at least the previous one's plus the delay), never against a certificate time.
- **Old certificates.** A verifier accepts a certificate if its governance version's record chain is valid and the certificate time lies inside that record's `[not_before, expires_at]`.
- **Chain time uses with no replacement.** `deadline_block` and notarization block timestamps have no row here and are out of scope. Bracketing (from `chain-risk-decision.md`) is not adopted.
- **Clock faults.** One bad clock reading must not block revocations. For revocations, freezes and deregistrations the press clamps to the last certified time and raises an alarm instead of refusing. Ordinary writes refuse large forward jumps (§10.2).

### Checkpoints and backdating (H8)

A certificate is valid if its time lies inside its record's period, and the press writes that time. **Someone who steals the alpha press key, even years later, could sign certificates dated in the past, and nothing distinguishes them** unless the log is witnessed.

- **Publish a signed checkpoint** (log size and root) **at least hourly**, to somewhere the operator cannot silently rewrite. The independent holder (`auditors` in the governance record, Phase 3 Q9) keeps copies. An outside timestamp is better and is optional (§12).
- **Certificates and head attestations carry the log position and root** (§5.7) so wallets can compare them.
- **When a press key is retired,** governance records its **final checkpoint**. After that, certificates made by that key count **only with proof that they are in that log**.
- The press uses a Merkle log from the start (§3.2).
- Two people compare heads: anyone shown two different heads for one log size has a signed proof of equivocation.

### 10.1 Restore and the journal (H10)

A restored press must not bring back deleted content or lose a revocation.

- **Journal every state change in order, including encrypted blobs and DID logs,** and also freezes, deletion orders, fetch public keys, mailbox items, private counters, claim logs and the adopted governance version. The journal is shipped off-site as an outbox: rows are written in the same transaction, and the press returns success to the client only after the off-site store confirms (nothing is awaited inside the transaction).
- **Replay everything before the deletions.** A restore replays the journal in order. **One failed or skipped item keeps the press closed** (read-only, counted offers frozen).
- **Compare the end of the journal with the latest published checkpoint** (above). If the journal is shorter than the checkpoint, the press refuses to serve. A shortened journal must not look complete.
- **Apply deletion orders to the journal's blobs too,** within the 30-day backup limit. Point-in-time recovery also restores deleted content, so it is repeated after any restore.
- **Separate account and credentials.** The off-site store must not share the press's Cloudflare account, or one compromise takes both.
- **Encrypt the journal before it leaves the press,** with a key kept elsewhere (M10). The private offer record joins issuer, policy and card ids; one leaked file would map every open-offer member to a community. Drop claim detail once it is no longer needed for retries.
- **Backup failure.** If the off-site store cannot be reached, the press commits, returns `committed_not_backed_up` and raises an alarm for trust-reducing actions, so the store cannot block a revocation (M11).

### 10.2 Limits (M11)

Missing limits make one Durable Object an attack surface. Set and enforce, with fixed governance defaults (`limits` in §8.1):

- blob size, content size, version count and DID log length per card; a **reserved allowance** in the DID log cap for an emergency key change
- update and registration rates per card, per primary and per issuer
- limits on expensive checks **before** authentication: unauthenticated requests are dropped before any counter is touched
- refuse **large forward clock jumps** for ordinary writes; trust-reducing writes clamp and alarm instead (§10)
- serve **heads from a cache outside the Durable Object**

---

## 11. Test version

**Goal:** show that presses can agree on card updates without a chain, and see how it behaves when presses fail or misbehave.

**In scope:** six local presses with separate stores, one committee, card creation, updates, revocation, sub-cards, open offers (on the single alpha press, §9.1), adding and removing a press, and a verifier that reads from four presses.

**Must pass:**

1. Two competing updates end with exactly one certified, and the other rebuilt and applied, or rejected with a reason.
2. A holder submitting conflicting updates, or changing the content key in every update, cannot block a revocation (the freeze flow, `private_card_format.md §7.2`; test 101).
3. Two presses offline: updates still complete. Three offline: they stop cleanly and resume.
4. One press voting both ways cannot produce two certificates for one version.
5. The same update retried through another press gives one certificate.
6. A bad card approved by the submitting press alone is refused.
7. Non-reading presses can check an update's signature but never receive the content key.
8. A removed press's votes stop counting, and changing the list during a vote is safe.
9. A press restarted mid-vote does not vote twice.
10. An unknown policy condition is rejected.
11. *(replaced)* An offer with one place left, claimed by two people at once, creates exactly one card and writes **no offer entry** (design document tests 47 to 49).
12. *(replaced)* A claim whose response was lost, retried with the same request digest, returns the same certificate and uses one place (design document test 69).
13. *(replaced)* Twenty people claiming one offer at once all finish within the rate limit; record how long it takes (design document test 57).
14. With `n = 1` the reader set is the one press, and one approval and one commit make a certificate that verifies with the beta verifier (test 115, 116).
15. With `n = 3` and `f = 0` the two-pass vote runs; the `n = 2` setup is refused or documented as less available (test 115).
16. A certificate carries commits, approvals, time and log receipts, and no reader class (test 116).
17. Hourly checkpoints reach the independent holder; a rewritten log or a retired key's late certificate is caught (test 117).
18. Restore from an old backup: ordered replay, closed on any failure, compared against the checkpoint (test 118).
19. Governance: limited keys cannot change presses, roots or the committee; the delay rule, 90-day expiry and expired-record behaviour hold (tests 119, 120).

The tests of `private_card_format.md §12` (numbers 1 to 129) cover the card format and the rules this document enforces.

**Suggested order:** the voting rules as a pure library with a formal or exhaustive model, then one press with durable storage, then six, then the verifier, then governance changes.

---

## 12. Open questions

1. **Is two-pass voting acceptable?** It adds one round trip between presses. The one-pass alternative is five of six signatures, which tolerates only one press offline and needs its own recovery design.
2. **`[pending owner: Q2]` Committee keys.** 2-of-3 on separate hardware keys from the first real record, one held by a second person (recommended), or one key with an offline successor key committed in each record. The earlier question "one committee or three" stays at one committee with limited keys for the lists.
3. **Who runs the first five or six presses,** and are they independent organizations?
4. **Log tooling:** write the tile format in TypeScript, or host the log part where Tessera runs? (§3.2)
5. **Steering the second reader for new cards** (§6.2): is the commitment step worth the delay?
6. **Beta shared offer count and claim voting** (design document §2.14).
7. **Vote signatures:** ML-DSA-44 signatures are 2,420 bytes each and certificates are long-term evidence. P-256 is smaller but not post-quantum.
8. **Outside timestamps:** none, a non-chain service, or OpenTimestamps, which uses Bitcoin? (§10)
9. **Alpha to beta:** should old single-signature certificates be re-certified by the network at the switch, or only when a card next changes?
10. **Who is the independent holder** of checkpoints and governance records (Phase 3 Q9 requires one; unnamed)?
11. **`[pending owner: Q6]` Freeze length:** 7 days, renewable, is proposed.

Closed: governance expiry is 90 days (§8.5); a revoked card never becomes active again (§8.4); the privacy of the logs is accepted for alpha (`private_card_format.md §14`, risk 13); sub-cards and open offers are designed (§9, §9.1).

---

## 13. Implementation requirements

Findings that are rules for the code, binding for Phase 5. The card side is in `private_card_format.md §13`.

1. **Separate accounts for the off-site store.** Its own Cloudflare account and credentials, with a restore test from a backup older than a revocation, a key change, a deletion and a full offer (H10).
2. **Encrypted journal** with the key held elsewhere; claim detail dropped when not needed (M10).
3. **Durable Object.** No `await` on outbound calls inside a transaction. Heavy verification runs in the Worker; the transaction re-reads and compares (design document §2.7). The Durable Object serves no heads: they come from a cache outside it (M11).
4. **Backup wait.** Commit first, then confirm the off-site store before replying; on failure reply `committed_not_backed_up` and alarm for trust-reducing actions (M11).
5. **Test hooks** (`wipe`, `rawPut`, `setClock`) in a test-only class, never the production class (L7).
6. **Operator alerts** at 30, 14 and 3 days before a governance record or list expires (M8).
7. **Press sealing key rotation** monthly; destroy old keys; list the current one in the record (L5).
8. **Merkle log from the start,** tlog-tiles format, hourly signed checkpoints sent to the independent holder (H8).
9. **Hosting provider.** The contract and account security of the hosting provider (Cloudflare) are part of the threat model. Use hardware-key logins and restricted tokens (hosting provider finding).
10. **Fail closed** on unknown predicates, unknown fields, and anything a reader cannot evaluate (§6.1).
11. **Two verifiers in CI:** the library and our own, reading serialised logs (L6).
12. **Ordered journal replay** with a gate that keeps the press read-only until complete (H10).
13. **Rate limits** are counted before any expensive check and never block a revocation (M11).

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
