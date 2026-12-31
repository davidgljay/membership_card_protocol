# Private card format: alpha readiness note

**Date:** 2026-12-31. **Branch:** `claude/fixes-6-5` (stack of 5.1 to 6.5, no PR, nothing deployed). **Specs:** `private_card_format.md` and `press_registry.md` 0.14.

## What exists
- `press-core/` (library), `press-service/` (Durable Object and Node adapters, HTTP routes, governance, backup and restore, sub-cards, open offers), `card-verifier/`, SDK and wallet-service adapters, `integration_tests/private-card/` (19 end-to-end tests on Node and in workerd, plus the beta-path test).
- Last runs: press-core 271, card-verifier 90, press-service 334 (node and workerd), integration 19, tsc clean in six packages, app-sdk 269 (earlier run).

## Reviews
Five text reviews of the specs, then three code reviews (Opus, with attack tests). Each code review found new things: round 1 found 9 high, round 2 found a regression and four partial fixes, round 3 found a regex-compile hang and a per-card work cap. All are fixed with a failing test first. Round 4 (`security-review-code-4.md`) re-checked the round-3 fixes: regex compile bound, policy-field budget, restore closed and startup check were closed; it found S1 and S2 (high), S3, S4, S5 and R3. All are fixed with a failing test first (specs 0.14, W89-W94). **Those last fixes have not had an independent re-check.** Each round has found new things, so expect another targeted check before real communities rely on it.

## Round 5 (`security-review-code-5.md`): paused for David
Closed: S2, S3, S5. Fixed since: overlapping backup shipments losing journal rows, and a holder's revocation erasing the card's expiry. **Still open, need owner answers and probably a simpler design:** (a) one false time source can block revocations and allow backdating (S1); (b) an empty store wipes the backup manifest and opens; (c) a restart with the backup down blocks freezes or writes (S4). Trend: format and signature findings are converging; clock, backup and restore handling is not (3 high in round 5). Reviewer proposal: one stored press state (closed, degraded, open), one time rule, append-only backup, restore only by signed operator ceremony. Owner answers needed: no backdating while the clock is in doubt; pause ordinary writes during long backup outages; an empty store opens only by signed operator command.

## Unconfirmed changes that narrow or add to David's decisions (David to decide)
- `all_under_policy` ("all cards under this policy can revoke") is refused in alpha (POLICY_ALL_UNDER_POLICY_UNSUPPORTED_ALPHA). Not confirmed by David; the coordinator had not heard of it before this note.
- With a silent outside clock, revocation dates are checked against the press clock (S1); a restart with the backup down holds only ordinary writes if the startup check passed once before (S4). Both provisional.

## Not alpha-ready until
1. An independent check of the round-4 fixes (S1-S5, R3) passes.
2. The wallet-service full suite and Docker integration run in an environment with a database (not run here).
3. Owner decisions below are made (all unanswered; David was away).
4. Deployment: storage-key custody, backup bucket, holder endpoint, outside clock, governance record v1 with named committee and independent holder (Q8), `PRESS_URL` through OHTTP or Tor.
5. The wallet's alpha risk statement (rows 258, 259) and the human rehearsals (181, 207, 245).

## Open owner questions (unanswered, kept open)
1. Storage-key custody for the standby press.
2. Does the press keep a private sub-card record (more than hash-only)?
3. How does `PRESS_URL` reach the press through OHTTP or Tor?
4. How to land the stacked branches (one PR into `press-registry-spec` or a PR per step).
5. `all_under_policy` is **temporarily refused in alpha** (code POLICY_ALL_UNDER_POLICY_UNSUPPORTED_ALPHA), narrowing David's decision that any range of cards may be revokers. Restore it with the `updater_ref` (updater DID) format change?
6. Peers learn the `scid` (not the DID) at migration: acceptable?

## Provisional decisions to confirm
DID reads from the public log need proof; an expired `valid_until` is not `valid`; holders cannot extend `valid_until`; cards certified before their issuer's expiry stay valid; 2-minute clock clamp; freeze cooldown and renewal rules; a silent clock refuses ordinary writes (`CLOCK_UNVERIFIED`) but never blocks freezes or revocations.

## Not built
Multi-press voting (beta, rows 260 to 266), Stage 6 annotations, T2 attestation, many SDK `keccak256(pubkey)` call sites listed in the Phase 6.2 changelog note, row 45, and the rows listed in `private-card-5-summary.md`.
