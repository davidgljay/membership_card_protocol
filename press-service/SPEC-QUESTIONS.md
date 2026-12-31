# Spec questions found while building press-service (step 5.2)

Specs are frozen at 0.9 and were not edited. Each item names the unclear point, the reading the code uses (the most conservative one) and where it lives, so a change is a small edit. Questions of press-core are in `../press-core/SPEC-QUESTIONS.md`.

**Q-prev-key. How a reader opens the previous version.** PR 6.1 item 1 says the readers "fetch the current version", but a press keeps no content key and the new version may use a new key (PCF 7.2). The update request therefore carries `prev_sealed_key` (the head's key sealed to the press) when it differs from the new key. Without it a key-changing update gets `PREV_KEY_REQUIRED`. `src/press.ts` (`submitUpdate`).

**Q-sealed-key. Form of the key sealed to the readers.** Not defined: `sealed_keys` and `ancestor_keys` appear in PCF 7.2 only as `{press, sealed}`. Reading: an X-Wing envelope in the random form, context `H("mcp/blob/v1/env", net, card id, version, rkh)` with the nonce of the proof blob header of the version it opens (the same function as the blob envelopes). The press opens it with its sealing key. `src/press.ts` (`openSealed`).

**Q-policy-source. Where a reader gets the policy.** The policy lives in a policy card's encrypted content; a reader opens it with the ancestor keys of the proof part, and no schema for the policy content (only `parties`, 4.8) or for `deletion_permissions` exists. The service takes a `PolicyProvider` (`PolicyView`: parties, auditors, deletion rule). The production default fails closed (`POLICY_UNKNOWN`); tests inject policies. A real provider needs the policy content schema and the ancestor reader. `src/types.ts`, `adapters/*.ts`.

**Q-authorised. What "allowed to act" means before the generic `REFUSED` ends (PCF 7.2 item 12).** Reading: a requester is authorised once its signature is valid under its current key and it is the card's holder, the card's issuer, a named updater, or (for a revocation) a party the policy lets revoke. For a freeze it is the issuer or a party in both `key_recipients` and `parties.revokers`. For a deletion it is the holder, the issuer or a named party. Everything before that point, including a wrong clock-independent reason, returns `REFUSED`; `CLOCK_SKEW` is the one exception because it reveals nothing about the card. Fetch proofs return `FETCH_SIGNATURE_INVALID` for an unknown card and for a bad signature alike. `Ctx.fail` in `src/core.ts`.

**Q-contexts. Signature contexts and hash labels not in the 4.0 tables.** Used: `mcp/vote/v1/commit` and `mcp/vote/v1/reader_approval` (named in PR 5.7), `mcp/deletion/v1/order` (named in PCF 6.1), `mcp/deletion/v1/envelope` (named in 4.3), and ours: `mcp/deletion/v1/receipt` (deletion receipt), `mcp/deletion/v1/agreement` (the issuer's agreement over an envelope-deletion order id: 4.3 says "a signature over the order id" and names no context), `mcp/revocation/v1/order-hash` (private hash of a freeze order), `mcp/log/v1/node` and `mcp/log/v1/empty` (interior node and empty tree; PR 3.2 names only the leaf label). `src/verify.ts`, `src/orders.ts`, `src/merkle.ts`.

**Q-deletion-entry. Fields of the public deletion entry.** `{kind, net, obj, order_hash, prev}` has no version, blob or DID log value, so it is not a 4.1 registry entry. `prev` is 32 zero bytes (a deletion object has one entry); the certificate's `version` is 0. The `reason` code list is "a fixed list" with no list: any `[a-z0-9_]{1,64}` is accepted. `expires_at` of a deletion order has no stated limit: it must be in the future, no cap. A deletion order carries `sealed_key` (the head's key, to read the policy) and `version_keys` (each named version's key, to check authorship for a holder's order); the issuer's and a named party's orders do not need `version_keys`.

**Q-envelope-deletion-issuer. Who is "the issuer" of an envelope deletion order.** Reading: the issuer named in version 0 of the card (an issuer never changes, 7.2 item 2); the press stores the issuer's card id when it certifies the card. A holder's order without the agreement gets `ISSUER_AGREEMENT_REQUIRED`.

**Q-cooldown. What starts the 30-day freeze cooldown.** PCF 7.2 item 7 says "after any freeze ends without a revoked version". Reading: expiry and a cancel both start it, counted from the end; for the issuer it is per signer, for anyone else per card. `src/core.ts` (`endFreeze`).

**Q-freeze-renewal. Renewal by the same signer.** A second order by the same signer while frozen renews once: the end becomes `frozen_since` plus 14 days (never earlier than before). A second order by another signer gets `CARD_FROZEN` (it cannot replace the freeze). The open-freeze count of a signer is the number of cards it holds frozen.

**Q-clock-clamp. Certificate time under a bad clock.** PR 10: trust-reducing writes "clamp to the last certified time and raise an alarm". Reading: the certificate time is the last certified time (never later), alarm `clock_skew_clamped`. Ordinary writes get `CLOCK_SKEW` with the press time. Freezes, cancels and deletion orders are trust-reducing; `signed_at` more than 2 minutes ahead is `CLOCK_SKEW` for them too.

**Q-key-ref. What `key_ref` names.** A did:webvh `versionId` whose document holds the key; the press accepts it only if that key equals the **current** `#sig` key of the card's latest certified log (a retired key signs nothing, PCF 13 item 16). Recovery-signed requests (`signer: "recovery"`) are refused with `RECOVERY_UPDATE_NOT_SUPPORTED` in this step.

**Q-one-entry. DID log growth per update.** At most one new DID log entry per update (a key change is one version); a first version carries exactly one entry. The spec speaks of entries and limits per card, not per update.

**Q-journal. Shape of the journal.** Each state-changing transaction writes one row `{seq, time, ops}` with the full write set (blobs included), in order, in the same transaction. A deleted content blob is replaced by a tombstone op in every earlier row that wrote it (an index `jb/<key>` finds them) and a tombstone replays as a no-op (PR 10.1). Encryption and shipping off-site, the committed_not_backed_up result and the comparison with the published checkpoint are step 5.3.

**Q-status-public. What a head lookup shows without a fetch proof.** Entry, certificate and head attestation are public (PR 7); the pending answer is `"unavailable"` without a valid proof. An unknown card returns `head: null`, so existence of a card id is visible to anyone who holds the id, as in the registry itself.

**Q-notices. Notices.** The `card_frozen` notice is stored in a per-card queue and read with `getNotices`, unauthenticated: a stub. The mailbox (design document 1.11: encryption once under a notice key, wraps per device, queue limits) is step 5.4.

## Step 5.3 questions (governance, recovery, limits, backup, takeover)

**Q-record-hash. What a record hash covers.** Reading: the hash of the record without its signatures (so committee members sign the same bytes and `prev_record` does not depend on who signed). The same for lists.

**Q-list-age. When an app or login-site list is too old.** Reading: a list's `expires_at` may not be later than the holder's `seen_at` plus `max_age_days`; a list older than that is not used.

**Q-effective-merge. Which record counts while a trust-adding change waits.** Reading: the latest record whose trust-adding part has served its delay counts for trust-adding items; trust-reducing parts of later records apply at once.

**Q-hold-id. Size of a hold's `order_id`.** The schema says 32 bytes (hex32); the prose examples use 16. Reading: 32.

**Q-recovery-capacity. DID log room.** Reading: ordinary entries may fill `cap - reserve` plus 16 per recovery entry; recovery entries may fill `cap` plus 16 per recovery entry, at most 5 a day. A recovery entry needs `rotation_kind` other than routine and an epoch step of one.

**Q-allowances. Amounts left open.** The date-correction allowance is 10 per card; the first successor link has its own single allowance outside the version cap. A compromised or recovery rotation ends older freezes without starting a cooldown. The effective `new_cards_per_issuer` is the larger of the limit and the policy's `new_cards_per_day`.

**Q-recovery-key-ref. What a recovery-signed header names.** Reading: `key_ref` names the latest certified DID `versionId`; the recovery public key must hash to position 0 of the commitment in that entry. DID keys are fixed after a revocation (a recovery entry is refused).

**Q-recovery-envelope. Envelopes to the recovery receiving key.** Reading: every version carries an envelope for the card's own recovery receiving key (if it has one) and for the issuer's. The press now refuses a version without them.

**Q-issued-index. Issued-card index item.** `{v, kind, net, seq, sealed}`, where `sealed` is `tag || sealed` of an X-Wing envelope of the new card id to the issuer's recovery receiving key, with a nonce derived from the issuer card and `seq`. It is collected with a challenge signed by the issuer's current key; only an `issued-ack` signed by the recovery key removes items.

**Q-date-correction. Who corrects a revoked date.** Reading: the issuer of a revoked card signs the header with `signer: recovery` (the card above's recovery key), up to the allowance; the holder's recovery key does not.

**Q-pending-update. Updates while an entry waits.** Reading: after a takeover, an update on a card with an entry in `RECERTIFICATION_PENDING` is refused except a revocation.

**Q-recertify. How much the standby re-checks.** The standby opens the stored version with the resent key and runs the proof checks (blob hash, signatures, DID keys, issuance). The rest of PR 6.1 (policy and content checks) needs the policy source (Q-policy-source) and is not re-run. Permission is holding a key that opens the stored version; until then only the generic `REFUSED`.

**Q-storage-key-takeover. The storage key.** The standby decrypts the old press's allowed-recipient lists, so it needs the same storage key. Reading: the storage key is shared with the standby under the operator's custody; the backup key is separate and kept with the off-site credentials. Proposal: say so in PR 8.6.

**Q-backup-shape. Manifest and segments.** Segments of 200 journal rows, encrypted with the backup key (AAD: net, press, from, to, generation), listed in a manifest signed by the press certificate key; a segment holding a scrubbed row is shipped again under the same name. Restore checks the signature, hashes, contiguity from row 1 and decryption, then compares the tree size and root with the latest checkpoint.

**Q-gap-lost-leaves. Rebuilding the log after a gap.** The gap record carries card ids only; the press needs the lost leaf hashes to continue the log from the checkpointed root. Reading: the operator takes them from the holder's full copy, and the press checks that they rebuild the checkpoint root exactly.

**Q-closed. What a closed press answers.** `PRESS_CLOSED` with the press time, to every request except the gap procedure; reads are closed too.

**Q-trust-reducing. What `committed_not_backed_up` covers.** Reading: a revocation, a freeze, a deletion, or a key-change notice, when the shipper's last attempt failed. Other writes carry no flag.
