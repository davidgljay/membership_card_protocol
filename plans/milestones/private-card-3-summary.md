# Private card format, Phase 3 summary (five review rounds)

**Date:** 2026-12-31. **State:** `specs/private_card_format.md` 0.8, `specs/press_registry.md` 0.8, `plans/private-card-format/design-subcards-open-offers.md` revision 7, `specs/process_specs/card_validation.md` 0.4 (Stage 4 only). Nothing is committed and no code exists.

## The five rounds

| Round | Reviewed | Found | Result |
|---|---|---|---|
| 1 (`security-review.md`) | Full specs | 10 high, 16 medium, 8 low | Fixed in 0.4; owner answers Q1 to Q10 |
| 2 (`security-review-2.md`) | The 0.4 changes | 8 high, 16 medium, 9 low | Fixed in 0.5 |
| 3 (`security-review-3.md`) | The 0.5 changes | 6 high, 15 medium, 11 low | Fixed in 0.6 |
| 4 (`security-review-4.md`) | The 0.6 changes | 4 high, 14 medium, 10 low | Fixed in 0.7 |
| 5 (`security-review-5.md`) | The 0.7 changes only | 2 high, 8 medium, 9 low | Fixed in 0.8 |

Each round was text-only: nothing was demonstrated against code. Each fix log table is in `plans/private-card-format/security-fix-log.md`. Two consistency scans (`consistency-scan.md`, `consistency-scan-2.md`) found no item that breaks a test or an implementer after fixing.

## What the last round found, and how it ended

- **A hostile card above** could backdate and then be revoked, leaving no one able to repair the dates. Now the next card up that is not revoked corrects them with its recovery key (PCF §7.1).
- **"All cards under this policy can revoke"** was too broad. The owner chose no protocol limit; authors are warned; revoking gives no power to issue or sign links (PCF §4.3).
- **Shutting out a revoked issuer** is optional and needs a new content key. **A stolen press key** leaves recent cards "cannot be confirmed" until wallets reconnect (`RECERTIFICATION_PENDING`).
- Missing fields, the old chain-date rule in `card_validation.md`, retired roots and nine lows were fixed.

## Final state

All 19 findings of round 5 are applied (28 of 28 from round 4). Wire changes are W1 to W58, tests 1 to 257, risks 1 to 36. One reading to confirm: `POLICY_REVOKERS_MISSING` stays, but the rule "all cards under this policy may revoke" satisfies it alone.

## Accepted risks

The full list is PCF §14 (36 risks). Every alpha community must be told it in one plain statement.

## Pending items

- **Q8 only:** the names of the second committee member and the independent holder. The owner is discussing candidates and will say when someone agrees. Alpha does not wait for them; the holder must be named in governance record version 1.

## What implementation tests must cover that review cannot

- Byte vectors for every object of PCF §4.8 and every new field, reproduced by a second implementation.
- The state model and property test of one card (tests 238 and 257): freeze, hold, recovery, revocation, date setting and correction.
- Load tests that set the numeric limits (status lookups, new cards a day, storage per community).
- Rehearsal of the three press-swap cases, including `RECERTIFICATION_PENDING` and wallets reconnecting.
- Timing, clock and race behaviour of the Durable Object, and the independent holder's availability.
- The ML-DSA device question (hardware keys), the `did:webvh` draft and the X-Wing library.
- Our own verifier against the library on serialised logs, and the spike fix of `aead.ts`.

## Freeze statement

The specs are frozen for Phase 4 and 5 once one person has checked each round-5 edit against the review's list (review 5 section 6). No further review round is planned. Later changes go through the fix log and bump the version. The only open owner item is Q8.
