# Review 2: internal consistency of press_registry.md and private_card_format.md

Scope: `specs/press_registry.md` (file header says v0.3; the task and `private_card_format.md §9` call it v0.2), `specs/private_card_format.md` (v0.3), and `plans/chain-risk-decision.md` ("H in detail" and "Trusted time without per-write chain anchoring"). Read-only review. Nothing else was edited.

Abbreviations: PR = press_registry.md, PCF = private_card_format.md, CRD = chain-risk-decision.md. Severity: High (blocks a correct implementation or breaks a stated guarantee), Medium (ambiguity or inconsistency an implementer will hit), Low (wording, cross-reference, cleanup).

I checked the arithmetic in PR §4 (q, "can be offline", "reads needed") for all five rows and it is correct. Cross-references are listed in Part G.

---

## A. Hash inputs and formats that differ between the documents

**1. What the registry key hashes: the DID or the DID's identifier.** High
- Where: PCF §3.2 ("registry lists cards by a hash of this identifier only"), PCF §4.1 and §2.3 step 3 (hash of the identifier) against PCF §1 table, §1.1, §4.3 ("DID hash"), PCF §8, and PR §1, §1.1, §2 (Entry), §6.2 ("hashed DID"), §6.3 item 5, §7 step 4 ("the hash of the DID").
- Problem: Seven places say "hash of the DID". The full DID is `did:webvh:<scid>:<host>:<path>`, and PCF §3.2 relies on the registry key surviving a host move. An implementer who follows PR hashes the full string and breaks portability. The identifier's byte form is also unspecified (the SCID string as it appears in the DID? decoded multihash bytes? UTF-8?).
- Fix: Add one definition to both documents, for example `card_key = SHA3-256("mcard/card-key/v1" || UTF-8(scid_string))`. Replace every "hash of the DID" and "DID hash" with a named term such as "card key". Use the same term in the update header (§4.3) and the second-reader rank (PR §6.2).

**2. Which bytes `blob` covers: whole encrypted card, or only the proof part.** High
- Where: PCF §4.1 (`blob`: "SHA3-256 of the encrypted card"), PCF §2.1 step 2 and §2.3 step 4 ("hash the encrypted card"), PR §6.1 step 3 and §6.3 item 6 against PCF §4.2 ("The registry hash covers the proof part, which names the hash of the encrypted content part").
- Problem: These are different designs. If `blob` covers both parts, deleting the content part (PCF §6.1) makes every later "hash the encrypted card and compare to the entry" check (§2.3 step 4) fail, and PCF test 6 ("current version still checks") cannot pass. If it covers only the proof part, §2.1, §2.3 and PR §6.1 are wrong. A third hash also appears: the proof part holds a "salted hash of the content part" (the signed value), while §4.2 says the proof part "names the hash of the encrypted content part". Those are two different values (hash of plaintext+salt versus hash of ciphertext) and both are described as "the" content hash.
- Fix: Define three values: `proof_ct_hash` (the registry `blob`), `content_ct_hash` (ciphertext of the content part, stored inside the proof part so a press can check a content blob it holds), and `content_commit` (salted hash of plaintext, which signatures cover). Say which one each check uses. Rename `blob` to `proof` or `card_hash`, and stop calling the encrypted card "the blob" in some places and "the card" in others.

**3. Registry entry fields do not fit objects that are not cards.** High
- Where: PR §2 (Object includes sub-card registration, open offer, network snapshot), PR §6.2 ("hashed DID or object ID"), PR §9.1 ("offer ID"), PCF §4.1 (entry fields are `card`, `version`, `blob`, `did_log`, `prev`).
- Problem: Offers, sub-cards and snapshots have no DID and no DID log, so `did_log` and `card` have no meaning for them. No object-type field exists, so a verifier cannot tell which kind of object an entry belongs to or which check set applies. Nothing says what `prev` is for version 0 (null? zero hash?). Entries do not carry `network_id` or `governance_version`, though every vote message does, and the entry digest is what gets signed.
- Fix: Define one entry schema with `type`, `object_key` (card key or object ID), `version`, `content_hash`, `aux` (`did_log` for cards, otherwise null) and `prev` (null at version 0). Say whether `network_id` and `governance_version` are in the entry or only in the vote message. Specify canonical encoding of nulls.

**4. Update header contents differ from what presses are told to check.** High
- Where: PCF §4.3 (header: DID hash, new version, previous entry digest, blob hash, time), PR §6.3 item 5 ("updater's signature on the header, using the public key in the updater's DID log"; for revocation "names the card but no version"), PR §5.3.
- Problem: (a) The header names the card but not the updater, yet a press must find "the updater's DID log". When the issuer is the updater, that is a different DID, so the header must name it. (b) The header does not cover `did_log`, so a submitting press could alter that entry field without breaking the header signature. (c) The header has no network or governance binding, so it can be replayed on another network. (d) The header's `time` is not in the entry, so it is not covered by the vote or the certificate. (e) For a revocation the header has no version or blob hash, so the signature binds nothing about the entry that is voted on (see 22).
- Fix: Define the header as a signature over `(network_id, entry_digest, updater_card_key, updater_did_log_version, update_kind, time)`. This is the entry digest plus who signed and under which key version. Say which key version verifies a header that itself rotates keys (old key, or new key).

**5. Hash algorithms are not consistent.** Low
- Where: PR §2 and §8.1 (`prev_record`: unspecified; `rules.digest`: "sha256"), PCF §4 and PR (SHA3-256 everywhere else), `did:webvh` (SHA-256 multihash for SCID and log entries), PCF §6.3 (fetch token hash: unspecified), PR §6.2 (`||` concatenation).
- Problem: A reader cannot tell whether `rules.digest` and `prev_record` are SHA-256 or SHA3-256. The rank hash is concatenation with no delimiters, types or length prefixes. Signed messages have no domain separation.
- Fix: Add a short "Hash and signature inputs" table to PR (entry digest, rank hash, governance record digest, rules digest, fetch token, vote message encoding). Use length-prefixed fields and one domain tag per use.

**6. Certificate contents are never specified.** High
- Where: PR §2 (definition), §5.3 step 4, §6.4 ("approvals name both presses"), §7 step 5, §10 (each commit carries a clock reading), §3.2 (receipts), §1.3 ("a list of signatures from presses in the governance record, at least q").
- Problem: There is no schema. Open points: Are the `q` commits all required to be in the same round? Do they include `prepare` messages or approvals? PR §6.4 says an after-the-fact check relies on "the approvals name both presses", which means approvals must travel with the certificate. But PR §5.2 says the approval's `class` (priority or normal) "must not appear in certificates or public logs". These two cannot both hold unless the class is signed separately and stripped. Is the median time (PR §10) a field in the certificate, and over which readings?
- Fix: Add a certificate schema: `{network_id, governance_version, object key, version, entry, round, commits[{press_id, alg, clock, sig}], approvals[{press_id, sig}]}`. Make `reader_approval` sign the digest only, with the class as a separate field outside the signed bytes that is dropped from the certificate. State that verifiers need no other data.

**7. Governance record omits things the rest of the spec needs.** Medium
- Where: PR §8.1 schema, PR §3.1 and PCF §2.1 (content key "sealed to that press"), PR §5.2 (message signatures), PR Q7 (vote signature scheme).
- Problem: The press entry has one `public_key` and no algorithm field and no encryption (KEM) key, yet content keys are sealed to presses. The sealing key would have to come from the press card's DID document, which means resolving the registry, while §8.1 deliberately avoids depending on the registry. The sealing algorithm is not named anywhere in either document ("sealed" is used about 30 times). The committee signature scheme and threshold rule are given, but no `alg` field.
- Fix: Add `alg` and `enc_key` (with algorithm) to each press entry and to committee members. Name the sealing construction (for example HPKE with a named KEM) in PCF §2.

**8. Public DIDs appear in the governance record.** Low
- Where: PR §8.1 (`committee.members[].card`, `presses[].press_id`, `root_policies`), PCF §10.3.
- Problem: Policy cards are meant to be private (PCF §1.1, §10.4), but `root_policies` lists "policy card DID" in a public record. Committee and press card DIDs are linkable to registry entries for the same reason.
- Fix: Decide whether root policies are public by design (then say so in PCF §10) or identify them by a key or hash that does not give the card key.

---

## B. Alpha mode (`n = 1`, `f = 0`) where the text does not work as written

**9. "Second reader" is undefined with one press.** High
- Where: PR §1 step 2, §6.2 ("rank all presses except the submitting one"), §6.3 item 2, §1.3 table row "Readers", PCF §2.1 step 3, PCF §8.
- Problem: With `n = 1` the ranked set is empty, so the rule yields no reader. §1.3 states the intent ("one press is both") but no rule in §5 or §6 implements it. "Random reader" (PCF §8: "one of them chosen at random") is not a thing in alpha, and in beta it is not random either (see 11).
- Fix: Add to §6.2: "If fewer than two presses can read (`n = 1`, or `f = 0`), the reader set is the submitting press only; `reader_approval` is signed once; the second-reader checks in §6.3 item 2 are skipped." State it once in §6.2 and refer to it from §1.3 and PCF §2.1.

**10. Between alpha and beta (`n = 2..5`, `f = 0`) the design breaks.** High
- Where: PR §1.3 steps 2 to 4, against §5.1.
- Problem: §1.3 turns on the second reader and two-pass voting only when `f` becomes 1, and says that before then voting code "can run with `f = 0`". But §5.1 argues that a single pass deadlocks when two valid updates split the vote, and that a press cannot safely switch votes. That argument applies to any `n >= 2` regardless of `f` (with `n = 2`, `q = 2`, one vote each, the card is stuck permanently). Also §1.3 step 2 says `q = floor(n/2)+1` "tolerates a press being offline". For `n = 2`, `q = 2`, so any outage stops all writes, including revocations, which makes two presses less available than one.
- Fix: Run the two-pass protocol whenever `n >= 2`, and say that only the second reader and the Byzantine thresholds wait for `f = 1`. Either skip `n = 2` (go 1 to 3) or state that `n = 2` lowers availability.

**11. What an alpha certificate contains.** Medium
- Where: PR §1.3 ("Voting: None: the press checks the update and signs"; "an alpha certificate is a valid certificate with one signature"), §5.2 and §5.3 (commit means "I have seen q prepares").
- Problem: The signed bytes of an alpha certificate must equal a beta `commit` message, or verifiers will need changing, which §1.3 says they do not. "None" voting conflicts with a `commit` that asserts prepares were seen. It is also unclear whether certificates carry prepared proofs or only commits.
- Fix: State that in alpha the press emits round 0 `prepare` and `commit` internally and the certificate holds only the signed `commit`. Make certificates contain commits and approvals only (see 6) so prepares are never needed by a verifier.

**12. Revocation priority in alpha.** Low
- Where: PR §5.2 (`class`), §5.4 step 3 ("revocations first"), PCF §7.2 step 4.
- Problem: With one press and a strongly consistent store, collisions are serialized, so the class field and the "revocations first" rule do nothing, but the rule "a reader holding a valid order must not approve ordinary updates" still matters and still works (the press is the only reader). Neither document says that alpha can omit `class`.
- Fix: One sentence in §1.3: in alpha the class and round-change rules are not needed; the order-holding rule in PCF §7.2 step 4 still applies.

**13. Governance in alpha: committee, expiry, key loss.** Medium
- Where: PR §1.3 table ("committee is David"), §8.1 (`threshold` 3 in the example), §8.5 (expiry), §12 Q9 and Q12.
- Problem: A committee of one with a threshold of 1 means one key controls the press list and rules. Every later record must be signed by the previous record's committee, and version 1 is built into software. If the alpha committee key is lost, the network cannot move to beta without shipping new software or restarting. If a record expires and David misses a renewal, "voting stops", which in alpha is a self-inflicted outage for all communities. Q12 mentions the key but treats it as a late question.
- Fix: Make the alpha committee key custody and backup (Q12) a pre-launch requirement. Set the alpha `expires_at` long (for example one year) and add a renewal reminder. Say the expiry grace behavior for alpha explicitly.

**14. Rollback and backup restore in alpha.** Medium
- Where: PR §1.3 ("A lost or damaged press store loses cards unless backed up"; log head comparison).
- Problem: The text requires backups but not what a restore does. Restoring an old backup silently rolls back versions, including revocations, that holders and verifiers already hold certificates for. The press can then re-certify different entries for the same versions. The only defence mentioned is "anyone who has seen an earlier log head", but nothing publishes or stores heads (the other presses that would do it do not exist in alpha), and the Durable Object itself has no external witness.
- Fix: Require alpha to publish each log checkpoint to somewhere outside the press (even a git repository or a static file David does not control alone), and add a restore procedure: after restore, the press must refuse writes until it has replayed every receipt and certificate it ever issued. Add a test.

**15. Verifier read rule in alpha.** Low
- Where: PR §4 (table only for `f = 1`), §7 ("asking four").
- Problem: The reads-needed numbers are only given for `f = 1`. A verifier must compute the number from `n`, `q` and `f` for alpha and for the transition.
- Fix: State the formula `reads = n - q + f + 1` (it reproduces the table: 4/3, 5/3, 6/4, 7/4, 8/5) and note that alpha gives 1.

**16. Snapshot object is meaningless in alpha and undefined in beta.** Medium
- Where: PR §2 (object kinds), §6.2 ("snapshot ... a certified object holding every press's latest log checkpoint, renewed hourly", "accept the current or the previous one").
- Problem: The snapshot is an object type with no entry format, no author (who proposes it?), no readers (nothing to read), no definition of "current" (by certified time? latest version?), and it is not in the §3 storage table or the §9 table. It is a hidden dependency of the reader rank for every update. With `n = 1` there is nothing to rank, and with `n >= 2, f = 0` there are no second readers (see 10).
- Fix: Either define it fully (schema, proposer, vote path with no readers, definition of "current") or drop it and rank without a snapshot. State that alpha does not run snapshots.

---

## C. Time and deadlines

**17. Nobody states the time that a vote checks.** High
- Where: PR §10 ("presses reject a vote if the stated time is more than a tolerance from their own clock"), CRD "Quorum timestamps" ("refuses to sign if the proposed time is more than a tolerance"), PCF §4.3 (header `time`), PCF §4.1 (entry has no time).
- Problem: The entry digest has no time, the vote messages are described without a time, and the only time field is the updater's header time. If that is the "stated time", then a wallet retry through another press (PR §6.5, "same signed update"), a takeover (§5.3), or a round change (§5.4) all run later than the 30 second tolerance, and the update is refused. If it is not, nothing is voted on that matches CRD's "proposed time". Also the median of an even number of commit readings (q = 4) is not defined; with f = 1 an exact rule such as "the (f+1)-th smallest" is needed to keep the bound CRD claims.
- Fix: Define: each `commit` signs `(digest, round, clock)`. A press refuses to commit if the proposer's time is more than the tolerance from its clock, where the proposer's time is carried in the first prepare, not the user's header. Certificate time = (f+1)-th smallest reading. Drop `time` from the header or give it a different, looser role.

**18. Which clock policy evaluation uses.** Medium
- Where: PR §6.1 step 5 (evaluate policy), §8.3 ("The rules must be deterministic: no local clock"), PCF §4.2 (dates and "revoked from when" inside the card), PR §9.1 (offer `expires_at`).
- Problem: Policy predicates and offers have dates, and the rules are not allowed a local clock. The two readers must therefore get "now" from somewhere, and nothing says where. Non-reader presses are told to check the offer count and expiry (§9.1 step 2) but cannot read the offer.
- Fix: State that readers evaluate against the prior certificate's time plus the proposer's time (bounded by the tolerance), and put "now" into the approval so both readers use the same value.

**19. Governance timers have no certified clock.** Medium
- Where: PR §8.2 ("Additions wait 7 days"), §8.3 (rule changes wait 7 days), §8.1 (`not_before`, `expires_at`), CRD "Timelocks" ("certified time plus the delay").
- Problem: Governance records are signed by the committee, not voted on by presses, so no certificate time exists for them. CRD's timelock description assumes one. In the PR the only timer is `not_before`, which the committee chooses, so the delay protects nothing unless verifiers enforce `not_before(N+1) >= not_before(N) + delay`.
- Fix: Make that inequality an explicit rule checked by presses and verifiers.

**20. Old certificates against expired governance records.** Medium
- Where: PR §1.3 ("valid under the record in force when issued"), §7 (offline limit), §8.5, Q9.
- Problem: It is not said whether a verifier accepts a certificate that was issued while record v1 was in force, when v1's `expires_at` has passed. "Which record was in force" depends on certificate time versus `not_before`/`expires_at`, which depends on the clock problems above. The offline age limit in §7 is also unstated.
- Fix: Add a verifier rule: accept a certificate if its governance version's record chain is valid and the certificate time lies in `[not_before, expires_at]` of that record. Set a default offline age limit.

**21. Other chain time uses have no replacement.** Medium
- Where: CRD time table (four uses), PR §9 and §10.
- Problem: `deadline_block` (key rotation payloads) and notarization `block_timestamp` have no row in PR §9, and "Bracketing" (CRD) is not adopted or rejected. PR §10 only covers expiry dates and delays.
- Fix: Add rows to PR §9 or state "not in scope".

---

## D. Revocation, priority and its privacy

**22. Press-built revocation: who signs it, and what non-readers can check.** High
- Where: PCF §7.2 steps 1 to 3, PCF §1.1 and §2.1 ("cards are encrypted on the updater's device"), PR §5.4 ("rebuilds the revoked version"), PR §6.1 ("Presses add nothing inside the card"), PR §6.3 item 5.
- Problem: (a) The revoked version is built and encrypted by the press, which contradicts "encrypted on the updater's device" and "presses add nothing". (b) The revoked version's proof part needs "all signatures", but the press holds no one's private key. The issuer signs an order without a version, so the signature cannot cover the new version, blob hash, or `prev`. (c) The "revoked from when" date is chosen by whom? (d) Non-reader presses check "the updater's signature on the header", but the header names no version or blob, so they cannot tell whether the entry matches the order. They also cannot read the order (sealed to readers). So any submitting press holding any issuer-signed header could try to force a version it builds.
- Fix: Specify the order: `{card_key, issuer DID, effective_date, nonce, sig}` where the signature covers the order only. Specify that the revoked proof part embeds the order and that the order, not the press, authorizes the status change. Specify what a non-reader checks (for example: the entry's header points to the order digest; readers attest that the order is valid and matches).

**23. The priority rule is not enforceable as written (test 8).** High
- Where: PCF §7.2 step 4 ("once a reader press holds a valid order, it must not approve ordinary updates"), PR §5.4 step 3 ("revocations first, then the lowest digest"), PR §5.3 step 2, PCF test 8.
- Problem: Only the presses the order was sealed to are bound by step 4. A holder can submit through any other press, and the second reader is a function of the current entry digest, so the order-holding presses are sometimes not readers. Each ordinary update that certifies changes the entry digest and the reader pair, so the order-holders may never be a reader again. The collision rule only works when both updates are in flight in the same round. In a continuous stream, a revocation retry (§7.2 step 3) can be starved. In the round-change step, presses cannot verify the proposer's "revocations first" choice because `status` carries only the highest prepared proof, not the set of approved entries.
- Fix: Seal the order to every press (it contains no content key) and make each press refuse any ordinary entry for that card until the revocation is certified or the order expires. Forward the order to a changed second reader. Test 8 should assert that this holds when the holder uses every press.

**24. Which presses learn that an update is a revocation.** Medium
- Where: PR §5.2 and §5.3 (`reader_approval.class` is sent with both approvals to all presses), PCF §7.2 ("Presses taking part in the vote can infer that it is a revocation"), PCF §8 table (row "Presses that did not read it": "the DID, the public key, who signed updates, and lookups"), PCF §1.1 and §7 intro.
- Problem: All presses (including the four non-readers) learn which DID is being revoked, but PCF §8 does not list this, and the class is not needed by non-readers except to break ties. The claim "revocation is inside the encrypted card" is true for scanners and verifiers, but not for presses.
- Fix: Add the row to PCF §8. Consider replacing `class` with a tie-break that hides revocation, such as "an update signed by someone other than the holder wins over one signed by the holder" (visible in the header already, and does not say revocation versus annotation). If the class stays, say so plainly in PCF §7 and §8.

**25. Revoked cards: reactivation is both decided and open.** Low
- Where: PCF §7.1 ("Once a card is revoked, every later version stays marked revoked"), PCF §7.2 ("Whether a revoked card can become active again is not decided"), PCF §11 Q5, PR §12 Q10, PR §8.4 (permanent rules do not mention it).
- Problem: §7.1 already decides no reactivation (any later version is revoked), so the open question contradicts it. Also unspecified: whether a revoked card may still receive deletion orders, key changes and sealed key hand-offs (needed to protect people on a revoked card).
- Fix: Close Q5 as "no", add it to PR §8.4, and list the update kinds still allowed after revocation (deletion orders, key change).

**26. Revocation reaches the issuer's key after a holder key change.** Medium
- Where: PCF §5 ("a reader press seals the new key to the issuer ... for collection"), PCF §7.2 (order sealed to reader presses), PCF test 14, PR §6.1 step 2.
- Problem: After a holder key change, the new readers for a revocation need the new key. They get it only from the issuer, who must have collected it. If the issuer has not collected yet, revocation is blocked until the issuer polls. A reader also needs the old key to open the previous version when a policy check needs history, but is given only the new key. Which issuer encryption key the reader seals to (card's own issuer, only) is not stated for multi-level chains.
- Fix: Require the sealed copy to be delivered to the issuer as part of certification (not best effort), and say the issuer's order carries the key it is using so that readers can detect a stale one. Add a test for "issuer has not yet polled".

---

## E. Privacy claims undermined elsewhere

**27. Sub-cards and open offers publicly link objects.** High
- Where: PR §9 (`RegisterSubCard`: approval "names the primary card's current digest, and verifiers check it"), PR §9.1 (claim "names the hash of the new card's DID and the digest of its first entry"; offer records "offer ID, `max_acceptances`, `expires_at` and the policy"), PCF §1.1 ("registry holds hashes only, with no link to the card"), PCF test 1, PCF §8 (scanner).
- Problem: A sub-card entry's approval names its primary card's digest, so a scanner can link them. Offer objects carry a policy reference, an offer ID and a claim count, and each claim names the new card's key hash. Together these link cards to communities and show how many members a community has. They also contradict test 1 ("no link"). Non-reader presses are told to check the offer count and expiry but the offer is not in plaintext in the entry.
- Fix: Either keep these links inside the encrypted proof part and have readers attest to them, or accept and state the exposure. Put the counters that all presses must check (remaining places, expiry) into an explicit plaintext field of the offer entry and say what that reveals.

**28. Readers learn the community and ancestors, not just the card.** Medium
- Where: PR §6.1 step 6 (readers open the policy chain), PCF §10.1 (ancestor list holds content keys), PCF §8 (row "Presses that read it": "the card"), PR §6.4 ("Readers gain lasting access").
- Problem: A reader press that opens a member's update also receives the content keys and plaintext of the policy and every card above it. Over many updates almost every press holds the community's content key too. The lasting-access paragraph and PCF §8 describe only the card's own key. This weakens PCF §10.3 ("Community cards are private from the public").
- Fix: Extend both paragraphs to cover ancestor cards. Note that a community key change (PCF §10.2) is the only reset and is costly.

**29. Linking of update times and deletion orders.** Medium
- Where: PCF §8 ("Update frequency"), PCF §1.1 (listed as "Decided") against PCF §11 Q4 and PR §12 Q11 (open); PCF §6.1 and §6.2 (deletion order "goes in the log"; "the order, who signed it, the version numbers ... stay").
- Problem: The same point is decided in one table and asked as an open question elsewhere. A deletion order is a different object type from an update and names versions and a signer, so a scanner of the public log can tell which hashed cards had deletions, which an ordinary update does not reveal. Rate limiting by "certificates across the logs" (PR §6.5) would need a requester identity that the certificate does not carry.
- Fix: Mark Q4 and Q11 as closed, with the default (accepted). State whether deletion orders are public log entries, and what they show.

**30. Sealed-key mailboxes and fetch tokens are not in the registry spec.** Medium
- Where: PCF §5 and §10.2 (sealed keys "left with the presses"; wallets "collect" them), PCF §6.3 (fetch token; press stores its hash), PR §3 storage table (neither listed).
- Problem: Presses store and index sealed keys for collection, which means a wallet polling for them tells the press which cards it holds (the same linkability the registry design avoids). The fetch-token hash has no stated origin: it is not in the header (§4.3), not in the entry (§4.1), and not certified, so a submitting press could store a wrong value. The token is used as a gate in PR §7 without being defined there. No sealed-key store, size limit or abuse control is specified.
- Fix: Add both to PR §3. Define the token (KDF of the content key with a domain tag), where its hash is submitted (in the proof part and the header), and how collection is keyed (a per-wallet mailbox key, not the card key).

**31. The "wallet does not choose the second reader" claim is overstated.** Low
- Where: PR §1 step 2, PR §6.2, §6.5, CRD H step 3 ("assigned by a rule the wallet does not control"), PR §6.2 limits (only new cards listed).
- Problem: The wallet chooses the submitting press, and the rank excludes it, so the wallet picks the pair: choose the lowest-ranked press and the second reader becomes the next one. A colluding wallet can also grind the rank input on existing cards with no-change updates. Version 0 has no "current entry digest", so the rank input is undefined for new cards.
- Fix: Say "the wallet chooses one reader and the rule fixes the other given that choice". Define the version 0 rank input. Extend the limits paragraph to existing cards.

**32. Fetch token and blob addressing against test 1.** Low
- Where: PR §3 (blobs in "each press's blob storage"), PCF §6.3, PCF Q1, PCF test 1.
- Problem: The registry entry carries the blob hash. If presses can serve a blob by hash, a scanner can download every blob and test 1 ("no link to a stored card") fails. This is avoided only if retrieval is by card key with a token, which is Q1, still open.
- Fix: State that blobs are served by card key only, and require the token (see 52).

---

## F. Encryption and deletion

**33. The key commitment suggested in PCF §4.2 does not prevent the attack it names.** High
- Where: PCF §4.2 ("putting a commitment to the content key in the proof part and checking it"), PCF test 5.
- Problem: A commitment placed inside the ciphertext is decrypted under whichever key the attacker used. An attacker crafts one blob that opens as card A under key A (with commitment to A inside) and as card B under key B (with commitment to B inside). Each check passes. The commitment has to be outside the plaintext and bound by the registry hash.
- Fix: Use a committing AEAD or add a tag computed from the key (for example `HKDF(key, "commit")`) stored in clear next to the ciphertext and covered by the blob hash. Test 5 should construct the two-key blob and assert rejection.

**34. Deletion orders have no format, certification or authorization path.** High
- Where: PCF §6.1 (steps 2 and 3), PCF §6.2, PR §9 last row ("(new) Content deletion orders"), PR §5 (voting), PCF test 17.
- Problem: It is not said whether an order is a card version, its own object, or a message. "Checked like an update" by two readers suggests a vote, but no entry type exists. Non-reader presses are told (PCF §6.1) to "stop serving as soon as it sees the order", and they cannot verify the policy, so anyone could submit a bogus order and make presses stop serving real content. Deadlines (7 and 30 days) and signed receipts have no format.
- Fix: Define the order as an object type with an entry, certified like other updates. Presses stop serving only once it is certified. Define the receipt and the clock for the deadline.

**35. Deletion default: holders can delete content that others wrote.** Medium
- Where: PCF §6.2 ("the holder can delete versions they wrote themselves"), PCF §6.1 step 1 (each version carries the full current state), PCF test 18.
- Problem: A holder-authored version carries forward everything the issuer added earlier. The holder could delete that version and remove the issuer's negative note, which §6.2 says the default is meant to prevent. Also the unit of deletion is a version's whole content part, not a single note, so the "negative note" in test 18 cannot be deleted alone. "Update code" (what lets verifiers see that a note once existed) is never defined.
- Fix: Define the unit of deletion and authorship of embedded content (per-field authorship), or say that deleting a version removes everything in it. Define "update code".

**36. Key and recovery items that PR depends on are not defined.** Medium
- Where: PR §8.4 (new key "signed by the one before, or by the recovery process"), PCF §3.2 (pre-rotation next-key commitments), PCF §3.4 ("recovery process in key_rotation.md, adapted").
- Problem: With `did:webvh` pre-rotation, the new key is authorized by the earlier commitment, not signed by the previous key, so the §8.4 wording does not fit. The recovery process is not designed for this format.
- Fix: Reword §8.4 to match the DID method, and mark recovery as a pre-launch design gap.

**37. Key rotation needs a registry version.** Low
- Where: PCF §4.1 (`did_log` in the entry), PCF §3.2, PR §9 (`RegisterAddressForward` dropped).
- Problem: Because the entry names the latest DID log version, a key rotation must produce a new entry. Not stated, nor who authorizes it (the new key or the old?) and what a card update that does not change keys must put in `did_log`.
- Fix: One sentence in PCF §3.2.

---

## G. Cross-references and stale text

**38. Version numbers.** Low
- PR header says v0.3; PCF §9 says "`press_registry.md` already reflects this format (version 0.2)". Fix PCF §9 (and the task's description if it quotes 0.2).

**39. Section references that are correct.** (No action.)
- PR cites PCF §4.1, §6, §7.2, §8, §10, and PCF cites PR §5, §7 and §6 correctly. PR §1.3 cites §6.4, §8.1, §8.2, §10 and §12 correctly. CRD H cites PR §1.3 correctly. PCF §1.1 and §11 internal cites (§3.4, §5, §6.3, §6.4, §7.1, §7.2, §8, §9, §10) are correct.

**40. Cross-references that point at text that does not say it.** Low
- PR §6.4 last paragraph cites PCF §8 for "changing the key resets this"; PCF §8 says it, but the mechanism is in PCF §6.5 and §5. Cite PCF §6.5.
- PR §7 uses "fetch token" with no cite; add "PCF §6.3".
- PR §7 step 6 and PCF §2.3 do not mention looking up each ancestor's latest entry, though PCF §10.2 requires the latest version of each ancestor. Add this to PR §7 (and say how many presses are asked for each).
- PR §9.1 ("Keys") and §9 say sub-cards and offers are not designed, while CRD H and PR §1.2 and §11 include them in the first version and the test version (tests 11 to 13). Either add "pending design" to §11 or move them out.
- PR §2 says "Second reader"; §1, §1.1 and §1.3 say "assigned" press or reader; PCF says "reader presses". PR §4 column "Reads needed" is about verifier queries, not card reads. Use one term each ("second reader", "verifier queries").

**41. Terms used but not defined (collected).** Low
- "update code" (PCF §4.2, §6.2); "object ID" (PR §6.2); "network snapshot / snapshot ID" (PR §2, §6.2); "fetch token" (PR §7, defined only in PCF); "prepared proof" and "round" (PR §5); "status"; "receipt" (PR §3.2; and its relation to a wallet's certificate); "recovery process"; "role card"; "sealed" (algorithm); "committee card" and "press card"; "priority"/"class"; "log checkpoint"; "issuance predicates". Add a short terms entry for each in PR §2 or PCF.

**42. Owner decisions recorded in the coordinator background that are not in the specs yet.** Low
- Per the background supplied with this task (not from the repository): existing data can be discarded; if ML-DSA does not work, add an extra key to the card; the Cloudflare Durable Object is the first deployment; sub-cards and open offers are still wanted. PCF Q2 and the fallback in §3.4 are partly answered by the "extra key" statement. PR §1.2 ("migration of existing data" out of scope) and §3.1 match. An item "Batched" is recorded as answer 5 without its question. If it concerns batch updates, PR §1.2 and §9 (`BatchUpdateCardHeads`: "Not needed") need updating.

---

## H. The 18 tests in PCF §12 against the described behaviour

| # | Test | Problem |
|---|---|---|
| 1 | Scan reveals no DID and no link to stored card | Fails with sub-card and offer links (27), blob served by hash (32), and governance DIDs (8). |
| 2 | DID only: check signature, cannot read | Fine. Depends on Q1 only for whether the download works. |
| 3 | Relay leaks no content key | Fine. Add: collection of sealed keys does not reveal card keys (30). |
| 4 | Old version after update or revocation detected | Depends on the verifier's registry read; add the offline case (limit unspecified, 20). |
| 5 | Two-key blob rejected | The suggested fix fails (33); the test needs the exact attack. |
| 6 | Deletion: no press serves content; current version checks | Conflicts with `blob` covering both parts (2). Also covers backups/deadline only partly. Needs the certification rule (34). |
| 7 | Key change: past viewer told not to rely | Matches §7.1. Add a case where the blob is simply corrupt or withheld, which also does not open. |
| 8 | Revocation succeeds under continuous holder updates | Not guaranteed by the mechanism (23). |
| 9 | Non-reader can check signature, not decrypt | Matches PR §6.3 and registry test 7. |
| 10 | One content key checks all the way to the root | Holds only if no ancestor has changed its key since (see 11). |
| 11 | Community key change; wallet collected or not | Fine, but mailbox privacy (30) is not tested. |
| 12 | Altered ancestor key or version rejected | Fine. |
| 13 | Revocation indistinguishable from an update in registry and public logs | Scope too narrow: add certificates, receipts and round numbers, and `class` leaking to non-reader presses (24). |
| 14 | Issuer still gets the key after holder key change and can revoke | Add the "issuer has not collected yet" case (26). |
| 15 | did:webvh 1.1 ML-DSA-44 only | Matches §3.4. Add the fallback variant (extra key). |
| 16 | Shortened DID log detected | Matches §3.2. |
| 17 | Deletion by someone not allowed is refused | Needs the order format first (34). |
| 18 | Holder deletes negative note; verifiers still see one existed | Conflicts with the deletion unit and the copy-forward loophole (35). |

Behaviours described but with no test: revoked cards cannot be updated (PCF §7.2); fetch token enforcement (§6.3); issuer sealed key delivered by a reader without the holder (§5); registry lookup after a DID host move (hash input, 1); unknown predicate rejected (PR test 10 covers it); alpha mode (single press) for any of the above; backup restore rollback (14); governance record expiry (13, 20).

---

## I. Open questions: blocking versus safe alpha defaults

PCF §11:
| Q | Verdict | Safe alpha default |
|---|---|---|
| 1 Require fetch token | Not blocking, but definition (30) is needed for test 1 | Require it; press stores the hash; derive from the content key. |
| 2 Depend on a draft `did:webvh` | **Blocks the DID layer until test 15 passes.** Not blocking the rest | Prototype first. The fallback (1.0 plus an extra key) is allowed (42). |
| 3 DID host | Not blocking for alpha; it is baked into every DID | A domain David controls; DIDs are portable so it can move. |
| 4 DID-knowers see change times | Not blocking; already "decided" in §1.1 | Accept. Keep the index derivation versioned. |
| 5 Revoked card active again | Not blocking; PCF §7.1 already says no | Close as "no". |
| 6 Sub-cards and open offers | **Blocking for any alpha community that uses them** (not for plain cards) | Ship cards first; design these next. |

PR §12:
| Q | Verdict | Safe alpha default |
|---|---|---|
| 1 Two-pass voting acceptable | Blocks `n >= 2` (10), not `n = 1` | Two-pass whenever `n >= 2`. |
| 2 One committee or three | Not blocking | One. |
| 3 Who runs presses | Beta only | David. |
| 4 Log tooling | Not blocking | Plain hash-chained log per press (as §3.2 says); add external checkpoint publishing (14). |
| 5 Steering new cards | Beta only | Accept and record. |
| 6 Sub-cards and offers | Same as PCF Q6 | Same. |
| 7 Vote signature scheme | **Blocks the certificate and governance schema** (7), because `alg` must exist even if one value is used | Algorithm-tagged signatures; start with one scheme. |
| 8 Outside timestamps | Not blocking | None, but publish log checkpoints (14). |
| 9 Governance expiry | Not blocking, but needs a value (13) | One year, with reminder. |
| 10 Reactivation | Not blocking | No (see 25). |
| 11 Log privacy | Not blocking | Accept (29). |
| 12 Alpha to beta | Key custody part **blocks alpha launch** (13). Re-certification does not | Re-certify only on the next change. |

Items not currently listed as questions that block implementation: certificate schema (6), entry schema and hash inputs (1 to 5), time model (17), revocation order format and enforcement (22, 23), deletion order format (34), key commitment (33), sealing algorithm (7).

---

## Suggested order of fixes

1. Items 1 to 7 and 17 (formats and time), because everything else depends on them.
2. Items 9, 10, 11, 16 (alpha rules), which are small text changes.
3. Items 22, 23, 33, 34 (revocation, key commitment, deletion), which need design decisions.
4. Items 24, 27, 28, 29, 30 (privacy statements), which need either design changes or honest wording.
5. Remaining low-severity and cross-reference items.
