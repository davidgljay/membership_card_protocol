# Security review of the built code: private card format, alpha, single press

**Date:** 2026-12-31. **Reviewed:** branch `claude/integration-6-3` at `cfc63ce`, against `specs/private_card_format.md` (PCF) and `specs/press_registry.md` (PR) 0.10. No code was changed. Attack tests and mutations ran in a scratch copy outside the repository.

**How to read the evidence labels**

- **Shown:** an attack test ran against the real code and succeeded.
- **Read:** found by reading the code. No test was run.

---

## 1. Verdict

**Changes required. Not safe for the alpha yet, not even for a few communities.** The cryptographic core, storage transactions, offers and deletion held up. The problems are in the checks around them, and most fixes are small.

There are 9 high findings and no critical one. C1 is the closest to critical: it needs only control of the DID log a verifier receives, and no key at all.

**Shortest list of conditions before real cards are issued**

1. The verifier uses only the certified part of the DID log (C1) and only a committed recovery key (C2).
2. The press refuses every request signed by a revoked card, and the next card up can correct dates (C3).
3. Notices need a proof, and network addresses stay out of the journal and backup (C4, C5).
4. The verifier runs only safe patterns from policies (C6).
5. A deployment refuses the public test keys, and refuses to start without governance, the timer, backup and an outside clock (C7, C8).
6. A restore can never lose a freeze silently (C9).
7. Each fix lands with the failing test sketched below, plus tests for the untested checks in section 5.

---

## 2. High findings

### C1. The verifier trusts DID log entries that were never certified. Shown

- **Where:** `card-verifier/src/trust.ts`, `checkDidLog`, `currentKey`, `keyAt`.
- **What is wrong:** `verifyDidLog` correctly ignores entries after the certified one, but `checkDidLog` then returns the whole served log. `currentKey` reads the last entry of that log.
- **Attack:** whoever serves the log appends one unsigned entry holding their own key. A statement signed with the attacker's key returned `ok: true` with card result `valid`. `CardKeyResolver.signingKey` also returned the attacker's key. The wallet SDK's offer review and the wallet service's card migration check both depend on that resolver.
- **Spec:** PCF §3.1, §3.2, test 16; §4.8 ("latest certified log entry").
- **Fix:** return `served.slice(0, index of the certified entry + 1)`.
- **Failing test:** wrap `getBlob` and `getDidLog` to append a copy of the last entry with another `#sig-` key. Expect `SIGNATURE_INVALID`, and the certified key from the resolver.

### C2. The verifier accepts any "recovery key" a proof names. Shown

- **Where:** `card-verifier/src/card.ts`, `loadVersion`, the `keys` callback.
- **What is wrong:** when `updater_ref.signer` is `recovery`, the verifier uses `recovery_public_key` from the same proof without comparing it with the commitment in the DID log. The press does make this comparison.
- **Attack:** a stolen or dishonest press sees each content key when a card is updated. With an invented recovery key it certified a version of a member's card that the member never signed. The verifier returned `valid` with the forged fields. The control, the same forgery without the recovery flag, was refused. An honest press refuses it too (`KEY_NOT_CURRENT`).
- **Spec:** PCF §3.2, §4.0. The owner asked for preparation against a stolen press.
- **Fix:** call `recoveryKeyMatches` against the log entry `key_ref` names; otherwise return null.
- **Failing test:** certify such a version with the press key and expect `invalid`.

### C3. A revoked issuer keeps her powers. Shown

- **Where:** `press-service/src/press.ts`, `updateBody`.
- **What is wrong:** the press never checks that the updater's or issuer's own card is unrevoked. `signerGoverningDate` is never passed to `checkRevocationDate`. `checkDateCorrection` and `dateSettingParty` exist in press-core but nothing calls them.
- **Attack:** the root revoked sub-issuer S. An hour later, S's daily key still:
  - edited a member's card;
  - revoked a member with a date 3 hours back, so the verifier reported `was_valid_at: false` for an earlier statement;
  - revoked another member with a date in 1999, before that card existed;
  - registered a new card (the verifier rejects that one as `ISSUED_AFTER_ISSUER_REVOKED`).
- **The remedy is also reversed:** the root's date correction with its recovery key was refused (`NOT_PERMITTED`), while revoked S's correction with hers was accepted. A freeze by S was refused, which is right.
- **Spec:** PCF §4.0 (current-key rule), §7.1 (R5-H1, owner answer 1). Review 5 marked this fixed in text.
- **Fix:** inside the transaction, refuse any signer whose card is revoked, except the holder's own deletion order (§6.2). Refuse version 0 from a revoked issuer. Allow a correction by any unrevoked card higher in the chain, through `checkDateCorrection`. Decide a lower bound for dates (a date before version 0 has no meaning).
- **Failing test:** the sequence above, expecting refusals for S and acceptance for the root.

### C4. Anyone can read a card's notices, which reveals freezes. Shown

- **Where:** `press-service/src/routes.ts`, `GET /v1/card/:card/notices`; `getNotices`.
- **Attack:** card ids are in the public `/v1/log`. With no proof, the route returned `card_frozen` with both freeze dates. By reading, it also returns `subcard_registered`, `successor_link` and `offer_published` with object ids. That links holders to sub-cards, old cards to new ones, and issuers to offers.
- **Spec:** PCF §7.2 items 10 and 12 (a freeze is private), §8. `SPEC-QUESTIONS.md` calls this a stub; step 6.3 made it public.
- **Fix:** remove the route now. No client in the repository calls it. Later, serve it only against a signed challenge, with sealed notices.
- **Failing test:** freeze a card and expect 404 from the route.

### C5. Network addresses are kept forever and shipped off-site. Shown

- **Where:** `press.ts`, the `lim/addr/<address>/...` counters; `commit()`, which journals every write.
- **Attack:** three anonymous status calls left three journal rows containing the caller's address and the hour. The journal is never pruned and is the content of the off-site backup.
- **Also:** 500 anonymous status calls added 500 journal rows, and each export or public log call loads the full list into memory. A stranger can grow storage without limit and eventually exhaust the Durable Object.
- **Spec:** the anonymous-call guarantee; PR §10.2 needs the count, not a record.
- **Fix:** keep address counters and nonces outside the journal and backup, keyed by an HMAC whose key changes daily. Delete them when the hour ends. Read lists by range.
- **Failing test:** call status with a known address and expect it nowhere in the store or journal.

### C6. A policy can hang the verifier. Shown

- **Where:** `card-verifier/src/policy.ts`, `new RegExp(d.regex)`.
- **Attack:** a policy field pattern `^(a+)+$` and a 28-character name took about 0.7 seconds, and the time doubles with each extra character. It also ran when the chain did not reach a trusted root, so an untrusted community can stop a site.
- **Fix:** use the existing `isLinearTimeRegex` before compiling, cap the value length, and skip field checks once the chain is untrusted. Refuse such a policy at the press too. An invalid pattern currently throws and gives `unavailable`; make it a policy failure.
- **Failing test:** the pattern above with 40 characters must finish within 50 ms.

### C7. The deployable configuration contains public signing keys. Read

- **Where:** `press-service/wrangler.jsonc`, which names the production class `PressDO`.
- **What is wrong:** the certificate, attestation, sealing and storage seeds are `0a0a...` to `0d0d...`, in the repository. `config.ts` says they are test values, but nothing refuses them. One deploy command gives a press whose keys everyone knows.
- **Fix:** move them to the test configuration, take real ones from secrets, and refuse repeated-byte seeds outside tests.
- **Failing test:** constructing `NodePress` or `PressDO` with these seeds must throw.

### C8. The production press runs without its safety controls. Read

- **Where:** `config.ts`, `adapters/do.ts`, `adapters/node.ts`.
- **What is wrong:**
  - No `genesis` is ever set outside tests. The press then runs ungoverned: no expiry, no committee, no app list, no takeover.
  - `outside: () => []`, so the clock-skew rule can never fire.
  - `startCadence()` has no caller and the Node press has no timer. There are no checkpoints and no sealing-key rotation.
  - `backup` is unset, and with no backup configured the press never reports `committed_not_backed_up`.
- **Spec:** PR §3.2, §8.5, §10.1, §13. The README says the bucket is not wired; the other gaps are not stated as blockers.
- **Fix:** require all four in the production constructors and refuse to serve without them. Start the timer in the constructor.
- **Failing test:** a production press without genesis, or without backup, answers `PRESS_NOT_CONFIGURED` to a write.

### C9. A restore can silently lose a freeze. Shown

- **Where:** `press-service/src/backup.ts`, `restoreFromOffsite`.
- **Attack:** a card was frozen after the last backup but before the next checkpoint. Restoring against the latest checkpoint opened normally, and the signed answer said `pending: false`. A freeze is deliberately absent from the public log, so tree size cannot reveal the loss. By reading, holds and nonces are lost the same way. (Offer counters have their own protection.)
- **Also shown:** with no checkpoint supplied, an old copy opened normally and brought a revoked card back to its unrevoked version 0.
- **Spec:** PR §10.1 ("nothing is guessed"), test 201.
- **Fix:** ship at once after a trust-reducing action. Record the journal head with the independent holder, and open closed unless it matches. Require a checkpoint argument.
- **Failing test:** both cases above, expecting `closed: true`.

---

## 3. Medium findings

| # | Finding | Evidence | Fix |
|---|---|---|---|
| M1 **[TOUCHES DECISION]** | `GET /v1/card/:card/did` returns the DID for any card id, and ids are in the public log. PCF §8 says a scanner sees no DIDs. The offers list also links each issuer card to its offers | Shown | Question 1 |
| M2 **[TOUCHES DECISION]** | `valid_until` is stored and signed but never checked. A card 400 days past its date was `valid` | Shown | Question 2 |
| M3 | A card used as an issuer cannot be revoked by its own recovery key (`SELF_REVOCATION_NOT_ALLOWED`). PCF §7.1 allows it. A root therefore has only the committee | Shown | Pass `self_recovery` to `checkRevoker`, with no backdating |
| M4 | The first copy of a governance record wins, even without the holder's witness. A stranger who posts it first makes the witnessed copy fail with `GOV_VERSION_KNOWN`. Certificates name the new record at once, even 20 days before its `not_before` | Shown | Verify the witness, let a later valid one be added, and switch only at the active time |
| M5 | The link between an offer and each new member stays in `claim/...` rows; they were still there 400 days later | Shown | Delete after the retry window, in the journal too (PR §10.1) |
| M6 | Failed signed claims use no tokens. 300 bad claims were each processed and none was limited | Shown | Save the bucket before the checks |
| M7 | Without `appListVerifier` the app list's signature is not checked, and `configFromGovernance` does not set it | Read | Fail closed |
| M8 | Behind an OHTTP gateway all callers share one limit of 600 an hour, so one caller can make every status check fail | Limit shown; gateway effect read | Give the gateway its own allowance |
| M9 | Sealing key 1 comes from a permanent seed. Destroying the stored copy does not destroy the key, and a restored press creates it again | Read | Generate every sealing key at random (PR §13) |
| M10 | Registry entries used for dates are not checked against their certificates, and a head is not compared with the requested card. The swaps tried were refused by later checks, so this is defence in depth | Swaps shown to fail | Check certificate, card id and version on every read |
| M11 | When a restored log is longer than the checkpoint, the earlier part is not compared with it | Read | Compare the root at the checkpoint size |

## 4. Low findings

- **L1.** `POST /v1/offer/update` with `{}` answers 500 `INTERNAL` instead of a refusal (shown). Other malformed bodies tried gave clean codes.
- **L2.** The rule for a freeze ended by a named party (R5-L9) can never apply: the condition includes `!isIssuer`, the only case where it matters.
- **L3.** The 600 an hour header limit for strangers is counted but not enforced (read).
- **L4.** `KeyIndex`, the check that no two cards share a key, has no caller (read).
- **L5.** A verifier without `verifierId` accepts presentations with an empty verifier, and `purpose` is never compared (read).
- **L6.** The wallet service does not check that a sub-card's holder matches the wallet id in the path when registering UUIDs (read). This is older than this branch.
- **L7.** Nothing checks that `PRESS_URL` points at a gateway or Tor address. A plain address would expose the wallet service (read).

---

## 5. Tests that do not test: 20 mutations

I broke one check at a time and ran the suites. **12 were caught, 7 survived, and 1 changed nothing** (the duplicate-signer skip, which a set already covers).

| Survived: the suites still pass without this check | What to add |
|---|---|
| Registry head compared with the served blob (`HEAD_BLOB_MISMATCH`) | Serve an older genuine version under a newer head |
| Certificate check in `CardKeyResolver` | A head with a bad certificate must give null |
| Checkpoint root compared after a restore | Same size, different root |
| Token bucket for offer claims | More than 200 claims, expect `OFFER_RATE_LIMIT` |
| Who may revoke | A listed updater who is not a revoker must be refused |
| Freeze ended by a named party | See L2 |
| DID keys fixed after revocation | Probably covered by another check; test the code directly |

Caught: press binding of fetch proofs, key commitment, frozen fields, new recovery hash, latest-version deletion, nonce replay, recovery hold, offer capacity, backup segment hash, version regression, sub-card epoch, app list signature.

---

## 6. What was checked and found sound

**Shown by an attack or mutation**

- A blob opens only under its own key and card; a wrong key and another card's id both fail the commitment.
- Fetch proofs: replay, another card and an expired time are refused.
- Deletion never removes the latest version, alone or in a list.
- Eight claims at once on an offer of three gave exactly three cards.
- A revoked card cannot be un-revoked by the holder or the issuer.
- A future revocation date is refused, and an issuing card cannot revoke itself with its daily key.
- Destroyed sealing secrets do not remain in the journal.

**By the existing suites, which I ran and spot-checked:** public revocation indistinguishability, freeze and hold rules, governance expiry, committee signatures, standby takeover, backup encryption.

**By reading:** strict parsing and canonical form, no operator routes, generic refusals before authorisation, no console logging in the press or verifier, no added headers in the HTTP client.

**Baseline:** press-core 249, press-service 256 (Node and Durable Object), card-verifier 73, all passing. The private-card integration suite also passes.

**Not covered**

- The attack tests ran on the Node adapter only.
- I did not run the wallet-service, wallet-sdk or app-sdk suites; I read the main changed files, not every one.
- Timing was not measured, and nothing deployed was tested.
- Compromised-rotation link suspension is still deferred by the verifier's README.

---

## 7. Owner questions

1. **[TOUCHES DECISION] May anyone who scans the public log get each card's DID?** Today they can. I recommend no: require a fetch proof, or the DID itself, for the DID log. The alternative is to accept it and correct the table in PCF §8. (M1)
2. **[TOUCHES DECISION] What should a verifier say about a card past its `valid_until` date?** I recommend a result that is not `valid`, while statements signed before that date stay good. The spec does not say today. (M2)
