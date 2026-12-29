# My Cards (Wallet v1): Phase 1 Summary (Protocol fixes)

Date: 2026-12-14 · Main at 88c27dd · Plan: [wallet-site-implementation-plan.md](../wallet-site-implementation-plan.md) · Strategic plan: [wallet-site-strategic-plan.md](../wallet-site-strategic-plan.md) · Gaps: [protocol-fixes.md](../wallet-site/protocol-fixes.md) · Status: [capability-status.md](../../branding/capability-status.md)

All Phase 1 code is merged on main. The verifier trust fixes, the contract write-integrity work, card login's v1 needs, multi-device wallets and holder details are built and tested on the local stack and in CI. None of it is deployed or published. Three things block that: the npm publish is failing, the Sepolia redeploy is blocked, and two real-device checks haven't been run.

**David's approval of the contract build for Phase 4 is still needed.** This summary does not recommend approving it yet; see check 4.

## How this was checked

- Every status below was checked against the code and tests on main on 2026-12-14, by grep and by reading tests. Merged PR descriptions were used for test counts.
- CI on 88c27dd: `integration_tests/run.sh` passed in the Deploy Pipeline's `test / integration` job (run 49243880931). That run covers the contracts' `protocol-types` tests, the TS verifier, press, wallet-service, relay, Matrix module, app-sdk, both provider packages, wallet-sdk, the login router in three engines, the live-stack suites and the login harness. Wallet SDK CI, Wallet Service CI and Notary CI also passed.
- The Python verifier is **not** in `run.sh`, because `verifier-py` has no `package.json`. I ran it by hand on 88c27dd: 305 passed.
- I did not run the devnode suites or `dev-tests` myself, and nothing ran on Sepolia or on real phones.

## What each step delivered

| Step | Delivered | PRs | Status |
|---|---|---|---|
| 1.1 Spec change summary | No single `spec-changes.md` was written. Each change got its own approved proposal instead: `spec-change-T1.md`, `-account-locator`, `-offer-hosting`, `-paper-backup`, `-primary-rename`, `-card-signatures`, `-scope-attenuation`, `-1.8-router`, `-1.10-security` and 1.10 reviews 2 to 5. | Across 36 to 49 | Done in pieces |
| 1.1a Rename `master` to `primary` (D22) | Rename across code, payloads, contract fields and a column-rename migration | 36 | Done |
| 1.2 Chain walk and log model | Card signatures on every hop (D24), root revocation, ancestry comparison, scope attenuation as capabilities (D25), live chain test, shared vectors PMC-07, PMC-08, PMC-11 | 36, 39 | Done, both ports |
| 1.3 Phase 2 policy fields | Capabilities, `valid_until`, attestation level, Stage 7 (G3); Python `expires_at` (G10); Stage 2 certification-chain signatures (G15); PMC-09, PMC-10 | 36 | Done, both ports |
| 1.4 Inbound message trust | Every signature must verify; trust problems reported per signer (D33, G4) | 40 | Done |
| 1.5 Setup order and SDK reads | Order test (G6), `readCard`, `openOfferSlots`, press offer hosting and `fetchOpenOffer` (D18), claim path fix. The v0.5 keyring moved to 1.10. | 41 | Done |
| 1.6 React Native providers | RN 0.88.2, CSPRNG hard failure, PRF on native (G9), in-process instance lock | 42 | Code done; real devices wait on 0.1 |
| 1.7 Contract write integrity | Adversarial binding tests, H1 zero-signature quorum fix, §6.0 chain and registry binding in every payload | 43 | Code done; Sepolia redeploy blocked |
| 1.7 audit | Security audit; parser and forward hardening; audit decisions D1 to D4 (authorised `initialize` via `PROTOCOL_INITIALIZER`, optional `valid_until`, kept press sequence, forward rules) | 44, 45, 47 | Merged |
| 1.8 Card login | Policy addressing from the policy card's key (F13/G7); router default wallet (D8) with "Use my phone" via `fallback_uri`, `/offer`, `choose=1`, native hand-off page; login in Chromium, Firefox and WebKit | 46 | Code done; real-iPhone check and Sepolia login open |
| 1.9 Publish and confirm | `capability-status.md` and `protocol-fixes.md` refreshed (this PR) | This PR | Paperwork done; publish blocked |
| 1.10 Multi-device wallets (D23) | Per-device keyring, transfer window and mailbox, 72-hour delayed security actions, device removal, cancel credentials, crash-resumable setup and recovery, approved security fixes | 49 | Done locally; live and real-device checks open |
| 1.11 Holder details (D23) | Signed `HolderDetailsAttachment`, storage and sync, encrypted backup and restore, receive-side checks in app-sdk and both verifiers | 48 | Done |

## Decisions taken during Phase 1

| Decision | What | Where |
|---|---|---|
| D16 | Redeploy mainnet fresh; abandon the August deployment | Strategic plan |
| D17 | Wallet sub-cards are T1; wallet-facing verifiers accept `["T1","T2"]` | Strategic plan; `spec-change-T1.md` |
| D18 | The press hosts open offers | `spec-change-offer-hosting.md` |
| D19 | Account locator in the recovery passkey's user handle | `spec-change-account-locator.md` |
| D20 | Paper backup is in v1 | `spec-change-paper-backup.md` |
| D21 | Router registration with no return address ends on the wallet's page | Strategic plan |
| D22 | Rename `master` to `primary` before mainnet | `spec-change-primary-rename.md` |
| D23 | Holder details and multi-device wallets fully in v1 | Strategic plan |
| D24 | "Verified" covers every card document's signatures | `spec-change-card-signatures.md` |
| D25 | Scope attenuation means capabilities | `spec-change-scope-attenuation.md` |
| D26 to D32 | Apple enrollment under RLab; interim governance 2-of-3 keys held by David; router at `login.membershipcard.io`; invites expire after 30 days; independent security reviewer; $500 gas cap; store timing after the review | Strategic plan |
| D33 | Inbound messages: every signer must verify; trust is flagged, not hidden | Strategic plan; `app_sdk.md` §9.2 |
| H2 (12-12) | Bind chain ID and registry address into every payload (§6.0) | `1.7-contract-review.md` |
| Audit D1 to D4 | Authorised `initialize`; `valid_until`; keep `next_sequence`; forward rules. These are numbered separately from the strategic plan's D1 to D4. | `1.7-security-audit.md` |
| 12-12 | RN default lock is `InProcessMultiInstanceLock` | `app_sdk.md` §5 |
| 12-13 | Router spec change (default wallet, hand-off page) approved | `spec-change-1.8-router.md` |
| 12-13 | WebKit test harness resends dropped cookies, in WebKit only; real-iPhone check added to 1.8 | Plan 1.8 |
| 12-13 | 1.10 security fixes approved; OQ-DEVICE-2 to 5 resolved | `spec-change-1.10-security.md` |
| 12-14 | 1.10 review 7: cancel credentials unique per account | Migration `1772402300000` |

## The milestone checks

### 1. Is every gap closed with a test?

**No.** Most are. The table in `protocol-fixes.md` §Status at step 1.9 lists each gap with its proving test.

Closed with a test: G-SIG, G1, G3, G4, G6, G7, G10, G15, and the code side of G5 and G9.

Still open or not fully proven:

| Gap | What's missing |
|---|---|
| G2 follow-up | No public history reader for C3 History |
| G5 | `rotate_on_chain_key_scheme` is unbound and has no guard test. Audit D1 and D3 have no devnode test. Nothing is deployed. |
| G7 | No live `include_children: true` login test (the policy-edit test exists) |
| G8 | Device sub-cards don't set `kem_pubkey`, which the plan wanted in v1 to avoid re-registering devices in v1.1 |
| G9 | No real-device proof |
| G12 | Notary adapters still skip card-signature and scope checks |
| G13 | DNS press setup still uses an all-zero ML-DSA hash |
| G14 | Not checked |
| M7, M9 | `recoverWallet` returns no card list; no `listBackups` or `listPendingRecoveries` |

### 2. Do the spec and code agree in both ports?

**Mostly, for what Phase 1 touched.** Each spec change was applied with its code, and the TS and Python verifiers share vectors PMC-01 to PMC-11 plus the holder-details vectors. The Python suite passes (305), but CI doesn't run it, so the two ports could drift without anyone noticing.

Known disagreements:
- `wallet.md` §6.5.1 allows sub-card-signed migration announcements; the wallet service refuses them (`federation/binding.ts:90-104`).
- The press's sub-card deregistration accepts only the primary card's signature, not the spec's three signers.
- The notary path skips checks the spec requires (G12).
- No component follows `forward_to` yet. The spec allows forwards; the audit records what a forward-following verifier must check first.

I did not do a full spec-by-spec diff. These are the disagreements that turned up while checking the gaps.

### 3. Did any SDK signature change affect `WalletCore`?

**Not yet, but some will.** On 2026-12-14, no branch of `mcard_wallet` depends on any `@membership-card-protocol` package. `WalletCore` is still an interface, implemented only by `MockCore` (branch `wallet-core`). So no Phase 1 change broke anything there.

When SdkCore is built against the SDKs:
- `WalletCore`'s recovery state promises that the `cards` are back after recovery, but `recoverWallet` returns no card list (M7).
- `WalletCore` has no device add, remove or transfer methods and no holder-details methods. 1.10 and 1.11 built these in the SDKs. Adding them is part of 2.4, which D23 widened and which waits on designs.
- SdkCore can't take the new SDKs from npm until publishing works, so it would need workspace links or a local registry.

### 4. Is the contract mainnet-ready?

**No.** The source is in much better shape. Binding, H1 and §6.0 are done, and audit D1 to D4 are in. But these items are open before a mainnet deploy:

- **Never deployed.** The new contracts haven't run on any public chain. The Sepolia redeploy is blocked by Arbitrum's pause on Stylus activation (since 2026-10-02), and David is holding it while he explores a no-chain option.
- **No devnode tests for audit D1 and D3.** D1 is the authorised `initialize` and D3 is the kept press sequence. Their on-chain behaviour is judged from code only.
- **`valid_until` isn't set everywhere.** The notary (enclave and host) and the governance scripts don't set it yet, so the contract can't require it on press and governance payloads.
- **Governance rotation.** Governance starts 1-of-1 on the deployer key. The audit says "no central admin" is true only after rotating to 3 or more keys. D27's interim set is 2-of-3, all held by David. The rotation has to be in the Phase 4 runbook and done before real use.
- **Open review items.** `rotate_on_chain_key_scheme` is a stub (F12/L3; it's unreachable while the phase is 0). G13's zero DNS-press hash is unfixed. Lower-severity items (M1, M2, L1, L2, L4) are still open in `1.7-contract-review.md`.

### 5. Do the native providers pass on real devices?

**Not tested.** Step 1.6's 64 device-independent tests pass in CI. Real iOS and Android setup and recovery wait on step 0.1, which needs EAS builds and David's developer accounts (0.5). The native crypto module also waits on 0.1's ML-DSA-44 timings. 1.10's phone-to-desktop transfer on real devices is also untested.

## Still open

| Item | Owner | Blocking |
|---|---|---|
| npm publish: the pipeline fails with `E404` at "publish verifier". The likely fix is the npm Trusted Publisher settings (GitHub Actions, this repo, `deploy-pipeline.yml`, environment `dev`). npm still has the 2026-08-10 builds. | David | 1.9; any use of the SDKs from npm |
| Sepolia redeploy, then 1.8's login on Sepolia and `dev-tests`. Blocked by Arbitrum's Stylus activation pause (since 2026-10-02) and on hold while a no-chain option is explored. | David | 1.7 and 1.8 done criteria; Phase 4 |
| Real-iPhone Safari login: confirm the `SameSite=None` state cookie survives the cross-site `form_post`, and the session cookie sticks | David with Claude | 1.8 |
| Mainnet governance rotation to 3 or more keys before real use (the audit's assurance 9) | David | Phase 4 |
| Notary and governance scripts set `valid_until` | Claude | Making `valid_until` required |
| Devnode tests for audit D1 and D3 | Claude | Contract confidence |
| Migration `1772402300000`: on duplicate cancel credentials it fails closed and flags the newer registration `needs_reregistration`. Awaiting David's confirmation that this is the right call. | David | 1.10 sign-off |
| Outside security review of 1.10's keyring, transfer and cancel paths; the reviewer isn't chosen yet (D30) | David | 1.10 sign-off |
| 1.10 live `integration_tests` and `dev-tests` wallet flows (their fake passkey fails v0.5) and real-device transfer | Claude | 1.10 done criteria |
| Native providers on real devices (0.1) | David (accounts), then Claude | 1.6 done criteria |
| Gaps G2 follow-up, G8, G12, G13, G14, M7, M9 | Claude | See check 1 |
| Python verifier tests not in CI | Claude | Port drift |

## Ready for Phase 2 and 3?

- **Phase 2 can continue.** It runs alongside Phase 1 and so far depends only on `WalletCore` and `MockCore`. 2.4 has to add the device and holder-details parts of the interface (check 3), and that waits on designs.
- **Phase 3 is not ready to wire SdkCore to real services.** It needs the SDKs published (or linked), a dev environment with the fixed contracts, and the native passkey proof from 0.1. Its screen work is also blocked on final designs.
- **The protocol side of v1 is largely built.** The remaining protocol work is small and listed above. The blockers are outside the code: npm settings, the chain, devices and reviews.
