# Private card format: alpha readiness note

**Date:** 2026-12-31. **Branch:** `claude/fixes-6-5` (PR #100; nothing deployed). **Specs:** `private_card_format.md` and `press_registry.md` 0.19.

## Verdict
Per `plans/private-card-format/security-review-code-8.md`: **safe for an alpha with a few communities, on conditions.** No high finding is left.
1. Rehearse a restore on the real platform with a journal of at least 2,000 card rows (K1: the restore holds the whole journal in memory; the Durable Object limit is 128 MB).
2. Fix K2 and K3, or accept them in writing with a runbook step: when the press clock is wrong, freeze first, repair the clock, then revoke and check the date.
3. The holder service, the backup store and a production restore command must exist and be tested (unchanged since earlier rounds; none is built).

## What exists
`press-core/`, `press-service/` (Durable Object and Node adapters, HTTP routes, governance, backup and restore, sub-cards, open offers), `card-verifier/`, SDK and wallet-service adapters, `integration_tests/private-card/`. Test counts were last recorded in earlier rounds and not repeated here; re-run before relying on them.

## Reviews
Five text reviews, then eight code reviews. Highs per round: 9, 3, 1, 2, 3, 2, 1, 0 (rounds 1 to 8). Round 8 (`security-review-code-8.md`) re-checked the round 7 fixes (J1 to J8, epoch reset); J1, J3, J7 closed, J2 closed for cards only. Open findings are medium or lower: K1 (restore memory), K2 (sub-card statement after a future-dated revocation), K3 (press clock behind blocks revoking a recent card), K4 to K7 (below). Trend: format and signature findings converged; clock, backup and restore handling took longest.

## Transport (new, W117)
OHTTP through the relay is the only alpha transport on every platform. Press reads and Matrix fetches still go direct in code and must be added; Direct only in tests. Native Tor on iOS, Android and desktop lands in beta; the browser stays on OHTTP. Until beta, OHTTP does not hide IP addresses from one operator who runs both relay and gateway. See `press_registry.md §1.4`.

## Unconfirmed owner decisions (David has not confirmed these)
- `all_under_policy` is refused in alpha (`POLICY_ALL_UNDER_POLICY_UNSUPPORTED_ALPHA`); this narrows an earlier decision.
- J4: a gap record with no named freeze needs a committee-signed `none_lost: true` attestation (K7: the same record can be accepted again after a second loss with the same range).
- J5: the journal row of a sub-card event holds the holder card and the sub-card id side by side (K6: the link can also be found by time). Recommended: accept for alpha and say so.
- `NO_EXPIRY` sentinel (`9999-12-31T23:59:59Z`) for a revocation with a new content key and no earlier date; K4: must every version after a revocation repeat the expiry, or may the verifier read it from the earlier revoked version (recommended).
- No recovery key, and a new DID can only be cut by the issuer revoking.
- Earlier provisional rules still unconfirmed: revocation dates against the press clock with a silent outside clock, restart acts as `DEGRADED`, holders cannot extend `valid_until`, 2-minute clock clamp, freeze cooldown and renewal.

## Not built
Holder service, backup store and production restore command (conditions above); multi-press voting (beta); Tor transport and the `Transport` seam in code (spec only); Stage 6 annotations; T2 attestation; many SDK `keccak256(pubkey)` call sites listed in the Phase 6.2 changelog note; the rows in `private-card-5-summary.md`. Beta ideas are in `plans/private-card-format/beta-spikes.md`.

## Before the alpha: the wallet account must not link to a card (David, 2026-12-31)
Today `setupWallet` uses one key as the wallet's main card, the account key and the parent of the first device sub-card, and derives the account id as `keccak256` of its public key. The wallet service stores that public key, so it can still link the account to a card. **Must be in before the alpha starts:** a random `wallet_id` (32 random bytes, never derived from any key), a separate account key that is never a card key, no primary card at setup, and a service check that refuses a `wallet_id` equal to the hash of its account key. Until then the service can tie the account to a card. Waits on the SDK's move to the new card format (DID card ids, device sub-card per device and card on first use), which has no owner yet. Matrix stays off in the alpha (`wallet.md` section 4.1).

## Legacy integration suites
Per `plans/private-card-format/legacy-integration-migration.md`: fixtures and four suites (`card_offering_and_acceptance`, `log_auditing`, `oblivious_transport`, `policy_creation`) plus both harnesses build offers with `bundle` and a signed `ancestry_pubkeys` field; CI now runs `press-service` (Node and workerd), `card-verifier` and `integration_tests/private-card`. Not done: moving suite assertions onto press-service (a rewrite; the legacy suites assert on-chain rows, IPFS and `POST /api/issue`). Not run: no Docker daemon here, so no suite in `suites/` was run; CI decides. Several rows are marked "Needs David" (legacy stack leaving CI, a `mintPrivateCard` fixture over `PRESS_URL`). Login, auditors and oblivious transport against press-service have no new-format test.

## Open questions for David
1. **Storage-key custody** for the standby press.
2. **Second governance committee member and independent holder:** roles only for now; domains are paused. Who fills each role is to be confirmed (names stay out of the repo).
3. Confirm or change the decisions listed above (K4, K6, K7 are marked as touching decisions in review 8).
4. How to land the stacked branches.
5. Transport: native Tor as a hard beta requirement or "ideally"; exit-based Tor to the press or an onion gateway (`tor-outbound-analysis.md`).
