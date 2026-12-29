# My Cards (Wallet v1) — Implementation Plan

Strategic plan: [wallet-site-strategic-plan.md](wallet-site-strategic-plan.md) (v3, 2026-12-05). Read it first; decisions D1–D11 are referenced by number below.

**2026-12-11 change (D23):** holder details and multi-device wallets are fully in v1. New steps 1.10, 1.11, 3.6 and 3.7; steps 1.5, 2.4 and 3.3 are widened. Phases 3 to 5 move about three weeks later; see Rough calendar.

**v3 change:** one shared codebase now builds the site, the iOS app and the Android app from the first commit (D11). Each step also names the model to use.

## Where outputs live

| Output | Location |
|---|---|
| Plans, working notes, runbooks | `card_protocol/plans/wallet-site/` |
| Phase summaries | `card_protocol/plans/milestones/wallet-site-phase-N-summary.md` |
| Protocol fixes | their own packages in `card_protocol` |
| The wallet | new monorepo `mcard_wallet`: `packages/core`, `packages/adapters`, `packages/ui`, `apps/my-cards` (strategic plan §Platform approach) |
| Early Adopter policy and invite tool | `card_protocol/policies/early-adopter/`, `card_protocol/scripts/early-adopter/` |
| Visual tokens (source) | `card_protocol/design_briefs/visual_guide/tokens/` |

## Model delegation

Opus runs each phase. Sonnet builds what can be fully specified. Opus checks Sonnet's work, which costs much less than Opus doing the work itself. The point is to save tokens without lowering the bar on security-critical code.

**The default loop: Sonnet builds, Opus reviews.**
1. **Opus writes a brief.** It gives the goal, the exact files to read (the step's *Context needed*, nothing more), the files to touch, the acceptance tests, and the constraints (layer rules, custody invariants, vocabulary).
2. **A Sonnet subagent implements it** and runs the tests.
3. **Opus reviews the diff and the test output.** It doesn't re-read the whole context or redo the work. It returns one round of fixes.
4. **If the second round still fails review, Opus takes the task over.** A third Sonnet round usually costs more than it saves.

**Opus writes it directly when any of these hold:**
- the code is security-critical: custody paths, verifier chain logic, contract write checks, inbound verification, recovery;
- the task needs judgment across several specs (spec changes, gap triage, policy design);
- the brief would be about as long as the code.

In those cases, **a separate Sonnet agent writes the adversarial tests from the spec alone.** An independent author catches what the implementer assumed.

**A fresh-context Opus review**, by an agent that didn't write the work, applies to the contract change, custody code, the mainnet runbook, and governance payloads (the "high-stakes" checking rule).

**Sonnet alone, with a quick Opus spot check:** mechanical sweeps (renames, ports to a second language from shared vectors), CI and config, docs, and test suites written from a clear spec.

**Labels used on each step:**
- **S→O**: Sonnet builds, Opus reviews.
- **O**: Opus does it.
- **O+S**: Opus builds, Sonnet writes independent tests.
- **O★**: plus a fresh-context Opus review.
- **D**: David.

Milestone reviews are always Opus.

## How to run this plan

**Start each work session in Opus** and point it at one step:

> Run step 2.3 of `plans/wallet-site-implementation-plan.md`, following its model label and the "How to run this plan" section.

The Opus session is the orchestrator. It runs the delegation loop itself; you don't switch sessions.

**Two agents are defined in the repo** (`card_protocol/.claude/agents/`; copy them to `mcard_wallet/.claude/agents/` when that repo is created in 2.1):
- **`wallet-builder`** (Sonnet). Builds from a brief, runs the tests, and reports back. Used for the S half of S→O and O+S.
- **`wallet-reviewer`** (Opus, fresh context). Reviews ★ items without having seen them being made.

**What the orchestrator does for each label:**

| Label | Orchestrator's actions |
|---|---|
| **S→O** | Write the brief (goal, the step's *Context needed* only, files to touch, acceptance tests, constraints). Hand it to `wallet-builder`. Review the diff and test output. Send back one round of fixes. If it still fails, take the step over (Checkpoint M). |
| **O** | Do the step directly. |
| **O+S** | Write the code. Separately, give `wallet-builder` a brief to write tests **from the spec only**, without the implementation. Run both and reconcile. |
| **★** | Before marking the step done, send the artifact and the step to `wallet-reviewer`. Resolve every "changes required" or "block" finding. |
| **D** | Stop and hand the step to David with exactly what he needs to do. |

**Between sessions:**
- Each session ends by updating the step's working note in `plans/wallet-site/`: what's done, what's left, and any open review findings.
- At the end of a phase, it also writes the phase summary.
- A new session starts by reading that note, not the whole history.
- When David finishes a step, the orchestrator ticks it in this plan.

**Limits:**
- Subagent runs count against the same usage limits as the session. The saving comes from Sonnet's lower cost for long, mechanical work.
- Subagents don't see the conversation, only the brief, so a thin brief means a wasted run.
- Steps that run on David's devices or accounts (device tests, mainnet, governance, invites) can't be delegated.

## Rough calendar

These are estimates.

| Phase | Window | Notes |
|---|---|---|
| 0 | Dec 7–12 | |
| 1 | Dec 8 – Jan 9 | |
| 2 | Dec 10 – Jan 9 | Runs alongside 1 |
| 3 | Jan 12 – Feb 27 | Widened by D23 (devices, holder details) and blocked on final designs |
| 4 | Jan 12 – Feb 27 | |
| 5 | Mar 2–20 | |
| 6 | Apr | |

**Status 2026-12-11 (evening):** Phase 0: 0.2 and 0.3 done; 0.1 not started (needs EAS for device builds); 0.4 done (D26–D32, 2026-12-11); 0.5 developer accounts waiting on David (Apple org enrollment, Play Console, Expo/EAS). Phase 1: see the 2026-12-14 status below. Phase 2: 2.1–2.3 built (2.1 on `mcard_wallet` main; 2.2 and 2.3 on unmerged branches), 2.4 non-custody half on `wallet-core`; native checks wait on EAS.

**Phase 1 status 2026-12-14:** all Phase 1 code is merged on main (88c27dd). 1.1a done (PR 36); 1.2 and 1.3 done (G1, D24, D25, G3, G10; PRs 36 and 39); 1.4 done (G4, D33; PR 40); 1.5 done (PR 41); 1.6 code done, device checks wait on 0.1 (PR 42); 1.7 code done and approved (H1, §6.0 chain and registry binding; PR 43), plus the security audit and its decisions (PRs 44 and 45); 1.8 code done (F13, D8 default wallet, hand-off page, three engines; PR 46), real-iPhone Safari check open; 1.10 done locally (PR 49), live wallet flows and real-device transfer not run, outside review pending; 1.11 done (PR 48). 1.9 paperwork done; publishing is blocked on npm Trusted Publisher settings. The Sepolia redeploy (1.7, and 1.8's login on Sepolia) is blocked by Arbitrum's Stylus activation pause and on hold while David explores a no-chain option. Summary: `plans/milestones/wallet-site-phase-1-summary.md`.

**Design dependency.** Final mockups are being produced from the `mcard_ux` walkthrough. Steps marked **⟂ design** below can't finish until the mockups for their screens are approved: 2.3 (kit changes), 2.4 (interface additions for new screens), 3.1–3.4, 3.6, 3.7, 5.2. Phase 0, Phase 1, 2.1, 2.5 and Phase 4 don't depend on design.

Apple's organization enrollment (0.5) has the longest lead time. If it slips, iOS work proceeds on the simulator and device checks catch up later.

---

## Phase 0 — De-risk and map (Dec 7–12)

**0.1 Passkey and runtime spike, all three targets (D10)** — *Model:* S→O · *Who:* Claude builds; David tests on devices
- *What:* A throwaway Expo app in `mcard_wallet/spikes/runtime/`, built for web, iOS and Android, that does three things against dev:
  - runs `WalletSDK.setupWallet`, re-derives the primary key the way acceptance does, and runs `recoverWallet`;
  - uses `sdk-providers-web` on web and `sdk-providers-rn` on native;
  - on native, measures ML-DSA-44 key generation and signing under Hermes, and confirms the CSPRNG polyfill is active, failing loudly if it isn't.

  David runs it on:
  - iPhone Safari (current and current−1 iOS), Android Chrome, and desktop Chrome, Safari and Firefox;
  - an Android dev build;
  - an iOS dev build (simulator until the Apple account exists).

  Include one synced-passkey recovery on a second device. Native passkeys need associated domains, so the spike uses `my-dev.membershipcard.io` with an `apple-app-site-association` and `assetlinks.json`.
- *Context needed:* `wallet-sdk/README.md` §Worked Example; `sdk-providers-web` and `sdk-providers-rn` source (`SecureKeyProvider.ts` host-app note); `specs/object_specs/wallet_sdk.md` §10; dev endpoint names in `dev-tests/.env`
- *Done when:* `plans/wallet-site/runtime-matrix.md` records, per target and step: pass or fail, the passkey features used, ML-DSA-44 timings, and the React Native version gap between `sdk-providers-rn` (0.75) and the Expo SDK chosen. Opus's review adds a recommendation for each failure. **Checkpoint A** applies.

**0.2 Gap audit** — *Model:* O (a Sonnet Explore agent finds the code; Opus judges) · *Who:* Claude
- *What:* For each gap in strategic plan §Where things stand, plus F13, find:
  - the current code location;
  - whether it's still open;
  - the fix approach;
  - spec impact;
  - the proving test.
- *Context needed:* `branding/capability-status.md` rows 2, 3, 5, 6; `plans/spec-consistency/inconsistencies/code-card.md`, `code-verifier-sdk.md`, `code-app-sdk.md`, `code-contracts.md`, `code-wallet-sdk.md`; `plans/card-login-code-plan.md` (F10, F13)
- *Done when:* `plans/wallet-site/protocol-fixes.md` has one section per gap, marked open, fixed or not-a-bug, with evidence.
- *Status (2026-12-06):* **done.** See `plans/wallet-site/protocol-fixes.md`. Two findings change the plan: G-MAINNET (Arbitrum One contracts were already deployed on 2026-08-20) and G-SIG (the verifier never checks the signatures on card documents). Six decisions are waiting on David, listed under "Suggested order".

**0.3 Screen-to-core map** — *Model:* S→O · *Who:* Claude
- *What:* For each v1 screen, list:
  - the data it shows;
  - the `WalletCore` calls behind it, and the SDK calls under those;
  - its states;
  - any platform difference (anything that must go in an adapter);
  - any missing SDK function.

  Opus's review fixes the `WalletCore` interface, which is the contract every later step builds against.
- *Context needed:* `03_roles_vocabulary_and_ia.md` §Screens; `04_hero_flow.md`; `spec_gaps.md`; `app-sdk/README.md`, `wallet-sdk/README.md`; `specs/process_specs/open_offer_acceptance_*.md`, `card_login.md`; strategic plan §Platform approach
- *Done when:* `plans/wallet-site/screen-core-map.md` covers every v1 screen, and `packages/core/src/WalletCore.ts` (the interface only) is drafted. Missing SDK functions are added to `protocol-fixes.md`, and SG-1 to SG-5 are marked works / needs code / needs spec.
- *Status:* done 2026-12-06 (run during Phase 2). Interface in `packages/core/src/wallet-core.ts` on branch `wallet-core`; Opus rulings and D13 to D15 in the map.

**0.4 Remaining open questions** — *Model:* — · *Who:* D
- *What:* Strategic plan Open Questions 1–8.
- *Done when:* the answers are recorded in the Decisions table.

**0.5 Developer accounts** — *Model:* — · *Who:* D (Claude writes a checklist, S)
- *What:*
  - Start Apple Developer Program enrollment, as an organization under RLab (this needs a D-U-N-S number);
  - create a Google Play Console account;
  - create an Expo account with EAS;
  - give `mcard_wallet` CI access through EAS tokens, stored as GitHub secrets.
- *Done when:* the Android and EAS accounts are active and the Apple enrollment has been submitted.

**Phase 0 Milestone Review** — *Model:* O
- *Context needed:* `runtime-matrix.md`, `protocol-fixes.md`, `screen-core-map.md`, `WalletCore.ts`, Decisions
- *Checks:*
  - Does any runtime result change the custody design, or call for a native crypto module?
  - Do the fixes and additions fit Phase 1?
  - Is the `WalletCore` interface free of platform assumptions?
- *Done when:* `wallet-site-phase-0-summary.md` is written and David agrees to proceed.

---

## Phase 1 — Protocol fixes (in `card_protocol`, Dec 8 – Jan 9)

**1.1 Spec change summary** — *Model:* O · *Who:* Claude drafts; David approves
- *What:* One change summary covering:
  - the verifier log model;
  - the contract's payload↔calldata binding;
  - ~~the rename~~ (D22, applied 2026-12-09: `spec-change-primary-rename.md`);
  - new SDK read functions;
  - the router's default wallet (D8);
  - how native wallets register with the router (universal links), if the specs don't already cover it.
- *Context needed:* `protocol-fixes.md`; `plans/card-login-spec-changes.md` (format); `feedback_spec_corrections_style`
- *Done when:* `plans/wallet-site/spec-changes.md` is approved and the specs are edited. **Checkpoint B** applies.

**1.1a Rename `master` to `primary` across the code (D22)** ✅ *done 2026-12-11, PR 36* — *Model:* S→O · *Who:* Claude
- *What:* A mechanical rename in every package, following the table in `plans/wallet-site/spec-change-primary-rename.md`: the signed-payload key `primary_card_address`, the event field `primary_address`, the notification field `primary_card`, the wallet service's `primary_pubkey` (with a column-rename migration), E-22's name, and the code-only identifiers (`primarySecretKey`, `primaryCard`, `primary-card-signature.ts` and the rest). It also brings the press's deregistration body field in line with `press.md` §5.4: the code sends `master_signature`, while the spec names it `signature`. Done before 1.2–1.5 so those steps don't merge around it. Generated output (`dist/`, `.output/`, `tests/out/`) is rebuilt, not edited.
- *Leave alone:* `paymaster`, `WEBCRYPTO_MASTER_KEY`, the master deployment script, `keymaster`, third-party code (`forge-std`), and the historical amends note in `registry_contract.md`.
- *Context needed:* `plans/wallet-site/spec-change-primary-rename.md`; `plans/TODO.md` (the rename item)
- *Done when:* every package's tests pass (contracts' forge tests included); a grep finds no `master` outside the leave-alone list; the TODO item is struck. The contract files' diff goes to David with 1.7's diff (**Checkpoint C**).

**1.2 Verifier: chain walk and log model** ✅ *done 2026-12-11, PRs 36 and 39* — *Model:* O+S for TS; S→O for the Python port · *Who:* Claude
- *What:* Close the ancestry-chain gap, and move `getLogEntries()` to the IPFS linked-CID log chain. Opus writes the TS fix and the conformance vectors. A Sonnet agent ports the fix to Python against those vectors.
- *Context needed:* `protocol-fixes.md` §ancestry, §getLogEntries; `specs/object_specs/card_verifier.md`; `specs/ARCHITECTURE.md` (log chain); `plans/g2-verifycard-chain-spec.md`; `membership_card_verifier/packages/verifier*`
- *Done when:* `card_validation`, `card_updates` and `open_offer_acceptance_*` run full chain walks without the workaround, and both ports pass the same vectors.

**1.3 Verifier: Phase 2 policy fields** ✅ *done 2026-12-11, PR 36* — *Model:* S→O (Opus writes the vectors first) · *Who:* Claude
- *What:* Add checks for `capabilities`, `valid_until`, `attestation_level` and `chain_card_addresses` in both ports.
- *Context needed:* `protocol-fixes.md` §Phase 2 fields; `specs/protocol-objects.md`; `code-verifier-sdk.md`
- *Done when:* the new vectors pass in both ports, and an expired card shows as not valid.

**1.4 app-sdk: verify inbound messages fully** ✅ *done 2026-12-11 (D33)* — *Model:* O+S · *Who:* Claude
- *What:* Reject inbound messages on any chain, revocation or policy failure. A separate Sonnet agent writes the negative tests (revoked sender, policy mismatch, broken chain) from the spec.
- *Context needed:* `code-app-sdk.md` Finding 3; `specs/messaging_protocol.md` (receive-side verification)
- *Done when:* the negative tests pass and `message_routing` stays green.

**1.5 wallet-sdk: setup ordering, plus SDK additions** ✅ *done 2026-12-11; keyring part moved to 1.10* — *Model:* O★ for the ordering fix; S→O for the read functions · *Who:* Claude
- *What:* Make `setupWallet` register the device sub-card before backups, and add the read functions from 0.3. **D23:** setup creates the v0.5 keyring (random `decryption_key` wrapped per device), so v1 never ships the v0.4 format and needs no migration.
- *Done (2026-12-11):* G6 order test; `readCard` (card face from a public key, not a verification, G11); `openOfferSlots` over a new optional `RpcProvider.getOpenOfferUseCount`; D18 offer hosting in the press (`POST`/`GET /open-offer`, P-30, P-31) and `parseOfferLink` + `fetchOpenOffer` in the wallet SDK (checks the document hashes to the offer id). Fixed `submitOpenOfferClaim`'s path (`/api/open-offer/claim`).
- *Moved to 1.10:* the v0.5 keyring in setup. It needs the wallet-service `holder_devices` table and `device_wrapper` routes that 1.10 builds, and every unlock path changes with it; doing both together avoids a schema change done twice. v1 still never ships the v0.4 format.
- *Still open from the 0.3 list, owned elsewhere:* the router `/offer` route (D18, login router); `listBackups`/`listPendingRecoveries`, scoped unlock and account discovery (recovery work, 1.10); a name field in login requests (SG-5).
- *Context needed:* `code-wallet-sdk.md` Finding 1; `specs/object_specs/wallet_sdk.md`; `screen-core-map.md` §missing
- *Done when:* the ordering test and the new unit tests pass, and the custody-invariant tests are unchanged and green.

**1.6 sdk-providers-rn: production-ready** — *Model:* O+S · *Who:* Claude
- *Status 2026-12-12: code done; device checks wait on 0.1.* React Native 0.88.2 and `@react-native/jest-preset` (Expo SDK 58), `react-native-passkey` 3.7.1. `assertSecureRandom()` throws `InsecureRandomError` at provider construction when there is no working `crypto.getRandomValues` (tested with the global removed). PRF on native (G9). `InProcessMultiInstanceLock` is the RN default (app_sdk.md §5 updated, David 12-12). 64 device-independent tests, run in CI. The native crypto module waits on 0.1's ML-DSA-44 timings.
- *What:*
  - Move to the Expo SDK's React Native version.
  - Make a missing or weak CSPRNG a hard error at startup, never a silent fallback.
  - Add the native crypto module if 0.1 showed ML-DSA-44 is too slow.
  - Confirm `react-native-passkey` works with the wallet-sdk passkey flow on both platforms.
  - Add the instance lock for native.

  A Sonnet agent writes the device-independent tests.
- *Context needed:* `runtime-matrix.md`; `sdk-providers-rn/packages/sdk-providers-rn/src/*`; `app-sdk` provider interfaces
- *Done when:* the providers build against the chosen React Native version, the CSPRNG test fails without the polyfill, and the setup and recovery flows from 0.1 pass on both native platforms.

**1.7 Contract: write integrity** — *Model:* O+S★ (Opus writes the fix; Sonnet writes adversarial forge tests; fresh Opus review). · *Who:* Claude; David approves the diff
- *Status 2026-12-12:* the binding fix was already in (notary 6.4a/6.4b). Step 1.7 added adversarial tests and ran the ★ review, which fixed H1 (a zero-signature quorum for unknown governance bodies). Forge can't run Stylus, so the tests are in Rust and the devnode suites. Findings are in `plans/wallet-site/1.7-contract-review.md`. H2 fixed by chain and registry binding (§6.0, David 12-12). Checkpoint C approved by David (12-12). He runs the Sepolia redeploy from `plans/deployment/sepolia-redeploy-1.7-runbook.md`; Claude then updates the records and runs dev-tests.
- *What:* Cross-check signed payload contents against calldata on every write entrypoint, with forge tests including substitution and front-running, on the field names renamed in 1.1a. The ★ review covers the rename's contract changes too. Redeploy to Sepolia (dev state is abandoned).
- *Context needed:* `code-contracts.md` Finding 1; `contracts/deployments/README.md`; `contracts/plans/gas-costs.md`; `plans/TODO.md`; `plans/deployment/dev-governance-rotation-runbook.md`
- *Done when:* all forge tests pass (unit and fork), the Sepolia redeploy is recorded, dev is re-bootstrapped, and `dev-tests` are green. **Checkpoints C and D** apply.

**1.8 Card login: what v1 needs** — *Model:* O for F13; S→O for the rest · *Who:* Claude
- *What:*
  - F13 (`include_children` policy addressing);
  - the router's default-wallet fallback to `my.membershipcard.io` (D8), with add-only registration kept;
  - native wallet hand-off through universal links and App Links;
  - Firefox and WebKit in the login harness;
  - the login service branch on Sepolia.

  F10 stays in v1.1.
- *Context needed:* `plans/card-login-code-plan.md`; `login-router/src/core.ts`; `specs/object_specs/login_router.md`; `governance/AppCertificationBody/login_service_certification.md`
- *Done when:* router tests cover the fallback and the native hand-off, the login runs in three engines, and `dev-tests/card_login` passes on Sepolia. *(Added 2026-12-13, David:)* a same-device login on a real iPhone in Safari completes, confirming the site's `SameSite=None` state cookie survives the wallet's cross-site `form_post` and the session cookie set in its response sticks. Playwright's Linux WebKit drops both, so the harness resends them in WebKit only.

**1.10 Multi-device wallets (D23)** — *Model:* O★ for the keyring, transfer and cancel-credential paths; S→O for routes and SDK wrappers; a separate Sonnet agent writes adversarial tests from the spec · *Who:* Claude
- *What:*
  - wallet-service: the devices table, transfer mailbox, transfer windows, delayed security actions and cancel credentials (`wallet.md` §7.12), including the 72-hour delay on alert-channel changes and backup removal.
  - wallet-sdk (`wallet_sdk.md` §5.8): per-device wrapping, Process 4 (add a device: QR or 12-word code, 6-digit confirmation, ML-KEM-768 hand-off), the 15-minute transfer window opened by the card-use check, Process 2d early approval, Process 5 (remove; 811 or 810 revocation), and backup-factor cancel and reverse.
  - Desktop targets: device passkey via Windows Hello, Touch ID or a security key; PRF feature detection.
- *Context needed:* `specs/process_specs/wallet_backup_and_recovery.md` v0.5 Processes 4, 5 and 2d; `specs/object_specs/wallet.md` §7.12; `specs/object_specs/wallet_sdk.md` §5.8; `card_login.md` step 19
- *Done when:* an add with the delay, an add in the transfer window, a cancel and a 7-day reverse by a backup factor, and a remove each pass against dev; phone → desktop transfer passes on real devices; custody-invariant tests are green.
- *Depends on:* PR 6 merged; the open OQ-DEVICE-2 to OQ-DEVICE-5 answered or explicitly deferred.

**1.11 Holder details (D23)** — *Model:* O+S (the signed attachment and its verification are security-relevant); S→O for storage routes · *Who:* Claude
- *What:* wallet-service `details_blobs` and `photo_blobs` (`wallet.md` §7.11); wallet-sdk encrypted per-card defaults under `decryption_key`, backup and sync, and restore on recovery and device add; `HolderDetailsAttachment` signing bound to `message_id` (`protocol-objects.md` §36); the post-issuance `holder_details` message (`messaging_protocol.md` §25); receive-side verification in app-sdk and both verifier ports where they read attachments; `details_requests` read from the policy card.
- *Context needed:* `specs/holder_details.md`; `protocol-objects.md` §36; `messaging_protocol.md` §25; `card_login.md` (share sheet)
- *Done when:* a replayed or altered attachment is rejected, a stripped one still verifies the message, details survive recovery and device add, and automated message types never carry them.

**1.9 Publish and confirm** — *Model:* S, with an Opus spot check · *Who:* Claude
- *Status 2026-12-14:* paperwork done: `capability-status.md` refreshed against main, and `protocol-fixes.md` has each gap's status with its proving test plus §Published versions. **Publishing is blocked.** The Deploy Pipeline fails at "publish verifier" with npm `E404` on every push; the likely cause is the npm Trusted Publisher settings (GitHub Actions, this repo, `deploy-pipeline.yml`, environment `dev`), which David must change on npmjs.com. npm still has the 2026-08-10 builds. Once the pipeline is green: pin versions in `protocol-fixes.md` and run `dev-tests`. The dev pipeline publishes under the `next` tag, not `dev`.
- *What:* Publish the changed SDKs and providers (`dev` tag), run `integration_tests` and `dev-tests`, and refresh `capability-status.md`.
- *Done when:* the pipeline is green, versions are pinned in `protocol-fixes.md`, and `capability-status.md` is updated.

**Phase 1 Milestone Review** — *Model:* O
- *Context needed:* `protocol-fixes.md`, `spec-changes.md`, the 1.2–1.9 test reports, `capability-status.md`
- *Checks:*
  - Is every gap closed with a test?
  - Do the spec and code agree in both ports?
  - Did any SDK signature change affect `WalletCore`?
  - Is the contract mainnet-ready?
  - Do the native providers pass on real devices?
- *Done when:* `wallet-site-phase-1-summary.md` is written and David approves the contract build for Phase 4.

---

## Phase 2 — The shared core and three-target foundation (Dec 10 – Jan 9)

**2.1 Monorepo and three-target CI** — *Model:* O designs the layout and rules (short); S→O scaffolds · *Who:* David creates the GitHub repo; Claude scaffolds
- *What:*
  - A pnpm workspace with `packages/core`, `packages/adapters`, `packages/ui` and `apps/my-cards` (Expo, expo-router), with Metro set up for the monorepo and TypeScript strict.
  - Lint rules: `core` imports no React Native, DOM or platform packages; `ui` and `apps` never import SDKs; platform code only in `.web.ts` / `.native.ts` files in `adapters`.
  - CI on every pull request: typecheck, lint, core tests in Node, the web export, and EAS builds for iOS and Android (simulator and emulator profiles on PRs, device builds on `main`).
  - Web previews deploy to `my-dev.membershipcard.io` on Cloudflare Pages.
  - Native dev builds go to EAS internal distribution.
- *Context needed:* strategic plan §Platform approach; `runtime-matrix.md`; `plans/ux-test-harness-cloudflare-setup.md`
- *Done when:* a hello screen ships to all three targets from CI, and a deliberate layer violation fails CI.
- *Status:* scaffold built and reviewed, uncommitted; waiting on David (EAS init, secrets, Pages project). See `plans/wallet-site/2.1-note.md`.

**2.2 Theme from tokens** — *Model:* S→O · *Who:* Claude
- *What:* `packages/ui/theme` is generated from `visual_guide/tokens/theme.ts` by a sync script. Overpass is loaded on all three targets: web subsets within the 100 KB budget, and `expo-font` on native. Dark mode follows the system on every target.
- *Context needed:* `visual_guide/guide.md` §§1–9; `tokens/tokens.json`; `tokens/build.py`
- *Done when:* a token test screen matches `tokens/test.html` in both modes on all three targets, and CI fails if the theme drifts from `tokens.json`.
- *Status:* built and reviewed; PR davidgljay/mcard_wallet#1 (branch `theme-from-tokens`); web verified in both modes, native waiting on EAS (2.1). See `plans/wallet-site/2.2-note.md`.

**2.3 Component kit** — *Model:* S→O, batched (Opus reviews each batch against `guide.md`) · *Who:* Claude; David approves the look
- *What:* Port the prototype's shared components into `packages/ui` and style them by `guide.md`:
  - the card face;
  - §5b layout with the pinned primary button;
  - Verified wording;
  - background stamps;
  - the header with corner icons (Settings now, Messages in v1.1), per Brief 03 D8 (decided 2026-12-06; replaces the tab bar and sidebar);
  - bottom-sheet confirmations;
  - native back behaviour.

  Add a preview route on `MockCore`.
- *Context needed:* `guide.md` §4, §5, §5b, §7; `canva-handoff.md`; prototype components; `03_roles_vocabulary_and_ia.md` §Vocabulary
- *Done when:* the preview shows every component and state in light and dark on all three targets, with 44 px targets and AA contrast checked. **Checkpoint J** applies.
- *Status:* built and reviewed on branch `component-kit`; look approved by David on web (2026-12-06); native checks wait on EAS (2.1). PR davidgljay/mcard_wallet#2. See `plans/wallet-site/2.3-note.md`.

**2.4 Shared core** — *Model:* O for `SdkCore`'s custody paths and the state model; S→O for `MockCore`, fixtures and the interface test suite; ★ on custody · *Who:* Claude
- *What:*
  - `WalletCore` (from 0.3), with `MockCore` (fixtures for every Brief 04 state) and `SdkCore`.
  - App state and sync, and environment config (dev / prod).
  - Keys stay out of state by construction.
  - The core takes its providers from `adapters` by injection and never chooses them itself.
  - **D23:** `WalletCore` gains device methods (list, open transfer window, add, cancel, remove) and holder-details methods (get and set per card, build the share sheet). Their exact shape follows the approved mockups (**⟂ design**).
- *Context needed:* `screen-core-map.md`; `app-sdk/README.md` §Initialize; `wallet-sdk/README.md` §Custody Invariants; `specs/object_specs/wallet_sdk.md` §10
- *Done when:*
  - both implementations pass one interface suite, which runs in Node with `MockCore` and against dev with `SdkCore`;
  - a custody test runs on all three targets and shows no primary-key bytes in state, storage or logs;
  - `mcard_ux` can import `MockCore`.
- *Status:* non-custody half done 2026-12-06 (MockCore, app store, config, contract suite; branch `wallet-core`). SdkCore and custody wait on 0.1 (Checkpoint A) and the protocol fixes. See `plans/wallet-site/2.4-note.md`.

**2.5 Adapters and security baseline** — *Model:* O+S for the crypto runtime, key and passkey providers; S→O for links, lock, transport and the error reporter · *Who:* Claude
- *What:*
  - **Web:** `sdk-providers-web`; invite and login URL entry; the cross-tab lock; SSE.
  - **Native:** `sdk-providers-rn`; the CSPRNG loaded first, with a hard fail; universal links and App Links for invite and login URLs; SSE.
  - **Security:** a strict CSP and `_headers` on web; pinned dependencies; an error reporter whose `beforeSend` strips everything but the error type and stack, on every target; no third-party analytics on any target.
- *Context needed:* strategic plan §Platform approach (adapter table); `runtime-matrix.md`; `login-router/public/_headers`; `specs/object_specs/login_router.md`
- *Done when:*
  - invite and login URLs open the right screen on all three targets (in the installed app on native);
  - the CSP check passes;
  - the native app refuses to start without the CSPRNG;
  - a test shows the error reporter can't send card or key fields.

**Phase 2 Milestone Review** — *Model:* O
- *Context needed:* the outputs of 2.1–2.5, `screen-core-map.md`, the Phase 1 status
- *Checks:*
  - Are the layer rules holding? (Count any platform branches outside `adapters`; the target is none.)
  - Does `MockCore` cover every state?
  - Is the theme faithful on all three targets?
  - Is anything blocked on Phase 1?
- *Done when:* `wallet-site-phase-2-summary.md` is written.

---

## Phase 3 — v1 flows on all three targets, on dev (Jan 5 – Feb 6)

Each flow is built once in `packages/ui` on `MockCore`, then switched to `SdkCore`. **A flow is done only when it passes on web, iOS and Android.**

**3.1 Join flow: J1–J6** (J5N out of the join, D13) — *Model:* S→O · *Who:* Claude · **⟂ design**
- *What:* The invite review (with C11 from "Offered by"), save to your phone with named progress, You're in, the leaving-site preview, and the notification ask. Build the existing-wallet path, and every non-happy state.
- *Context needed:* `04_hero_flow.md` with review notes; `specs/process_specs/open_offer_acceptance_*.md`; `screen-core-map.md` §J
- *Done when:* a single-use dev invite is claimed end to end on all three targets. On native, the link opens the installed app. The new-wallet path takes ≤ 4 taps (**Checkpoint I**).

**3.2 My Cards: C0, C1, C2, C3, C3N, C11** — *Model:* S→O · *Who:* Claude · **⟂ design**
- *What:*
  - the empty wallet;
  - the stack;
  - card detail, with "no sites yet" as a first-class state;
  - info and history, with the real verification chain;
  - your name on the card;
  - someone else's card.
- *Context needed:* `03_roles_vocabulary_and_ia.md` §Screens; `guide.md` §4; `screen-core-map.md` §C
- *Done when:* C3 shows the verifier's real result on all three targets, and a revoked or expired test card shows the revoked or stale treatment.

**3.3 Card login: L1–L4** — *Model:* S→O, with Opus reviewing the request-validation path line by line · *Who:* Claude · **⟂ design**
- *What:* Who's asking, what's shared (with the holder details share sheet, D23), choose a card, "don't have the card", and the return to the site. Every prompted approval runs the fresh card-use check (`card_login.md` step 19); wallet-initiated logins skip the prompt. Register silently with the router on first acceptance; on native, also register the app as a handler.
- *Context needed:* `specs/process_specs/card_login.md`; `plans/card-login-strategic-plan.md` §Design Decisions; `integration_tests/harnesses/web/test/login/referenceSite.ts`
- *Done when:* the reference site logs in through the router to the web wallet (in three browser engines) and to the native apps. The wrong-origin test is rejected before display on every target.

**3.4 Settings and safety: S1, S2, S2A, S2X, S4** — *Model:* S→O★ (the recovery flows get a fresh-context Opus review) · *Who:* Claude · **⟂ design**
- *What:* Names, backup status and the extra-backup prompt, the recovery-in-progress alert, get your cards back (passkey, security key or paper, 72-hour path), and bug reports.
- *Context needed:* `raw_notes/Recovery Flow.md`; `wallet-sdk/README.md` §Setup and Recovery; `03_roles_vocabulary_and_ia.md` S rows; `runtime-matrix.md`
- *Done when:* recovery restores every card in each of these cases:
  - after clearing site data, on a second browser;
  - after deleting the app, on the same phone;
  - moving from web to native, and from native to web.

  A 72-hour recovery can be started and cancelled from S2A.

**3.6 Devices: Settings → Devices and transfer (D23)** — *Model:* S→O★ (fresh-context review of the transfer flow) · *Who:* Claude; David runs the device pairs · **⟂ design**
- *What:* The device list with last unlock, Transfer to a new device (window, QR or 12-word code, 6-digit confirmation), the new-device side, pending-add and removal alerts with cancel or reverse, and remove a device.
- *Context needed:* the 1.10 SDK functions; the approved mockups; `wallet_backup_and_recovery.md` Processes 4 and 5
- *Done when:* transfers pass phone → phone, phone → desktop and web → native, a delayed add can be cancelled from another device and from a backup factor, and every channel is notified.

**3.7 Holder details screens (D23)** — *Model:* S→O · *Who:* Claude · **⟂ design**
- *What:* Edit details and photo per card, the `details_requests` prompt at invite review (J1) and after acceptance, and the share sheet (built for L1, reusable for messages in v1.1). Self-asserted details are shown apart from issuer fields.
- *Done when:* details set at join reach the issuer's `holder_details` message, unchecking a field strips it from a login, and the vocabulary scan passes.

**3.5 Test pass** — *Model:* S, with an Opus spot check · *Who:* Claude automates; David runs the device pass
- *What:*
  - Playwright e2e for web (three engines, virtual authenticator).
  - Maestro flows for iOS and Android (join, login, recovery) on simulator and emulator in CI.
  - Custody tests on all targets.
  - A real-device checklist that David runs on his iPhone and an Android phone.
- *Context needed:* `runtime-matrix.md`; the Phase 3 flows
- *Done when:* the suites are green in CI, and `plans/wallet-site/device-test-results.md` records David's run with no open blockers.

**Phase 3 Milestone Review** — *Model:* O
- *Context needed:* the outputs of 3.1–3.5, `04_hero_flow.md`, partner review notes
- *Checks:*
  - Does every flow match Brief 04 and the vocabulary on all three targets?
  - Did partner reviews change anything that's now built?
  - Do tap counts hold?
  - Are any states still mocked?
  - Are any platform branches outside `adapters`?
- *Done when:* `wallet-site-phase-3-summary.md` is written and David approves v1 for prod.

---

## Phase 4 — Production (Jan 5 – Feb 6)

**4.1 Prod runbook** — *Model:* S drafts → O★ · *Who:* Claude
- *What:* `plans/wallet-site/prod-runbook.md`, covering:
  - accounts;
  - every secret, by name and owner;
  - domains: `my.`, `press.`, `wallet.`, `relay.`, `login.`;
  - associated-domain files on `my.membershipcard.io` (`apple-app-site-association`, `assetlinks.json`);
  - the bootstrap order (from `contracts/deployments/README.md`, extended with the RLab policy, app-certification branches, the press, and the wallet app card);
  - rollback;
  - costs.
- *Context needed:* `contracts/deployments/README.md`; `press/OPERATOR.md`; the `DEPLOYMENT.md` files for each service; `plans/deployment/strategic-plan.md`; `scripts/deploy-all.sh`
- *Done when:* David has reviewed it and created the accounts.

**4.2 Keys** — *Model:* S (scripts and checklists) · *Who:* D
- *What:* David generates, on his own machine or hardware:
  - the deployer keystore;
  - a fresh bootstrap secp256r1 key;
  - governance multi-sig keys;
  - press keys;
  - RLab card keys;
  - wallet-service secrets;
  - the app-signing credentials, managed by EAS.
- *Done when:* every runbook secret is marked "created" and loaded into GitHub, Cloudflare or EAS secrets, with no values in chat or repos.

**4.3 Mainnet contracts** — *Model:* O (verification calls) · *Who:* David runs; Claude prepares and verifies
- *What:* David runs `deploy.sh mainnet` on the build approved in Phase 1. Claude verifies the wiring with read-only calls.
- *Before:* move the abandoned 2026-08-20 record to `deployments/archive/mainnet-2026-08-20.json` (D16), so the new deploy doesn't overwrite or reuse it.
- *Done when:* `deployments/mainnet.json` is filled in and the checks pass. **Checkpoint D** applies.

**4.4 Governance bootstrap** — *Model:* O★ (each payload checked by a fresh Opus agent before David signs) · *Who:* David executes
- *What:*
  1. Register the RLab policy root and the app-certification root with its wallet and login-service branches.
  2. Run the DNS bootstrap.
  3. Authorize the prod press.
  4. Rotate to multi-sig.
  5. Retire the bootstrap key.
- *Context needed:* `contracts/deployments/README.md` §Post-Deployment Bootstrap; `governance/*/mandate.md`; `governance/scripts/`
- *Done when:* each step's tx hash is logged and the rotation is confirmed on chain. **Checkpoint E** applies.

**4.5 Prod services** — *Model:* S→O · *Who:* Claude
- *What:* Deploy the press, wallet-service, relay and login router through `deploy-prod`, with a prod smoke suite (read-only, plus one throwaway test card that is revoked afterward).
- *Done when:* everything is healthy and the smoke suite passes.

**4.6 The wallet on prod** — *Model:* S→O · *Who:* Claude; David approves going live
- *What:*
  - Issue `mcard_wallet`'s app card under the wallet branch.
  - Set the router's default wallet to `my.membershipcard.io` (D8).
  - Deploy the web build there with the associated-domain files.
  - Push prod-config native builds to TestFlight and Play internal testing (D11).
- *Context needed:* `governance/AppCertificationBody/app_certification_body.md`; `specs/subcards.md`
- *Done when:* a fresh browser goes from router `/login` to `my.membershipcard.io`, and a test card is accepted on mainnet from the web, the iOS test app and the Android test app. **Checkpoint F** applies.

**4.7 Monitoring and gas** — *Model:* S · *Who:* Claude sets up; David funds
- *What:* Uptime and error alerts, a press gas-balance alert, a top-up procedure, and crash reporting for the native apps through the scrubbed reporter.
- *Done when:* a test alert reaches David and the press is funded for 1,000 cards.

**Phase 4 Milestone Review** — *Model:* O
- *Checks:*
  - Does the deployed build match the approved build?
  - Is governance multi-sig?
  - Do any test keys or endpoints remain in prod config on any target?
- *Done when:* `wallet-site-phase-4-summary.md` is written.

---

## Phase 5 — Early Adopter card (Feb 9–27)

**5.1 Policy** — *Model:* O · *Who:* Claude drafts; David approves
- *What:*
  - **holder:** RLab;
  - **open offers:** allowed, used only for single-use personal links;
  - **fields:** `tier` (First 100 / 500 / 1,000 / 5,000 / 10,000) and the holder's chosen name;
  - **`preferred_services`:** empty;
  - **revocation:** RLab only;
  - **granter logo:** the Membership Card mark.
- *Context needed:* `specs/card_protocol_spec.md` (policy fields, open offers); `specs/protocol-objects.md` §2; the 0.4 decision on unclaimed invites
- *Done when:* `policies/early-adopter/policy.json` validates against the press and is approved.

**5.2 Card face** — *Model:* S (writes the face spec) · *Who:* David designs in Canva
- *Done when:* the face renders correctly in C1 and C2 on all three targets.

**5.3 Invite tool** — *Model:* S→O, with Opus reviewing the tier and ledger logic and the signing path closely · *Who:* Claude
- *What:* A CLI on David's machine. For each invite it creates a per-person `OpenCardOffer` (`max_acceptances: 1`, 30-day expiry, and the current tier). It signs with an RLab inviter key held in the OS keychain.
  - It keeps a ledger reconciled with the on-chain `OpenOfferUseCounts`.
  - It returns an expired link's slot to the tier still open, and refuses to exceed a tier's cap.
  - It only prints links; it never sends them.
- *Context needed:* `specs/card_protocol_spec.md` §open offer issuance; `specs/object_specs/registry_contract.md` §4.5; wallet-service open-offer routes; the 5.1 policy
- *Done when:* tests cover tier boundaries (100 → 101, 9,999 → 10,000, and refusing past 10,000), expiry release, and ledger rebuild from chain.

**5.4 Dry run on dev** — *Model:* S runs it; O checks the results · *Who:* Claude; David claims on devices
- *What:* 12 invites with a test cap of 10, claimed across web, iOS and Android, including one existing wallet, one expired link and one race.
- *Done when:* the tiers match the ledger, the race yields exactly one card, and the expired slot is released. Results go in `early-adopter-dry-run.md`.

**5.5 Launch** — *Model:* — · *Who:* D
- *What:* Register the policy on mainnet, issue card #1 to David, and send the First 100.
- *Done when:* David holds card #1 and the first links are out. **Checkpoints G and H** apply.

**Phase 5 Milestone Review** — *Model:* O
- *Checks:* Do the cards on chain match the ledger? Any support issues, broken down by target? Is gas spend on estimate?
- *Done when:* `wallet-site-phase-5-summary.md` is written.

---

## Phase 6 — Past 100 holders, and app store readiness (Mar)

**6.1 Security review** — *Model:* O prepares the packet and triages; S→O fixes low and medium findings; O fixes high ones · *Who:* third party
- *What:* Review the web build (CSP, custody), the native apps (key storage, CSPRNG, link handling), the wallet-service inference surface, and the contract delta.
- *Done when:* high and medium findings are fixed or accepted in writing by David. That lifts **Checkpoint H**.

**6.2 Docs** — *Model:* S writes; a fresh Sonnet agent runs the blind test · *Who:* Claude
- *What:* An `mcard_wallet` README, an "add a screen" guide (from a Brief 03 ID to a screen shipped on all three targets), and operator notes.
- *Done when:* a fresh Sonnet agent given only the docs builds a P1 placeholder screen that passes CI on all three targets. Sonnet is deliberately the test: if Sonnet can follow the docs, future screens can be delegated to it.

**6.3 Store readiness** — *Model:* S→O · *Who:* Claude prepares; David decides on release (**Checkpoint F**)
- *What:* Store listings, privacy labels (Apple) and the data-safety form (Google), stating no tracking and no data collected beyond what the protocol needs. Add review notes explaining passkeys and the card flow, and EAS Submit configuration. Nothing is submitted for public release without David's decision (strategic plan OQ 8).
- *Done when:* both store listings are ready to submit, and the internal tracks carry the current build.

**Final Review** — *Model:* O
- *Done when:* `wallet-site-final-summary.md` marks each Key Objective met or not with evidence, and lists v1.1 as the next plan: messages with F10, inviter tools, S3, S5, push, QR, and the store release.

---

## Clarification Checkpoints

- **A — Runtime spike fails (0.1).** A browser or phone that can't set up or recover, a missing CSPRNG, or ML-DSA-44 too slow on Hermes: stop and bring David the matrix and options before any custody code.
- **B — Spec changes.** No spec edit without David's approval of the change summary.
- **C — Contract changes.** David approves the contract diff, and confirms abandoning dev state, before the Sepolia redeploy.
- **D — Real money and mainnet.** Claude prepares; David runs. Claude never handles mainnet keys or seed material.
- **E — Governance actions.** David executes each one, after seeing the payload and the fresh-context review.
- **F — Going live.** DNS, publishing `my.membershipcard.io`, moving npm packages to `latest`, and any App Store or Play Store submission beyond internal testing each need David's yes.
- **G — Invites.** David sends every invite. Claude never contacts invitees or partners.
- **H — The 100-holder gate.** No invites beyond the first 100 until 6.1's findings are handled.
- **I — Tap count.** If the hero flow grows past Brief 04's counts on any target, stop and discuss.
- **J — Visual drift.** New values go into `tokens.json` through the visual guide, never hardcoded. Conflicts go to David.
- **K — Scope.** Pulling a v1.1 item into v1 needs David's yes.
- **L — Platform branch.** If a feature seems to need different behaviour in `core` or `ui` per platform, stop and propose an adapter instead. If no adapter fits, ask David before branching.
- **M — Delegation not saving.** If a step needs a third Sonnet round, or Opus's review costs more than doing the step, Opus takes it over and notes why in the phase summary. That way the delegation rules improve over time.
- **N — Schedule.** If Phase 1 isn't done by Jan 16, or Apple enrollment isn't approved by Jan 9, tell David and re-plan before compressing testing.
