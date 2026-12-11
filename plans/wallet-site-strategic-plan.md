# My Cards Site (Wallet v1) — Strategic Plan

**Status:** v3 · 2026-12-05 (v1 drafted 2026-12-02; v2 added David's answers; v3 builds one shared codebase for web, iOS and Android from day one)
**Companion:** [wallet-site-implementation-plan.md](wallet-site-implementation-plan.md)
**Merged in:** `wallet-site-platform-strategy.md` (2026-12-05), now §Goal 3 and §Platform approach below. That file is kept as the record of the conversation.
**Builds on:** Brief 03 (roles, vocabulary, IA, screen IDs), Brief 04 (hero flow), the `mcard_ux` prototype (`wallet-prototype/`), `design_briefs/visual_guide/` (guide v1.1 and `tokens/`), `plans/card-login-strategic-plan.md`, `plans/deployment/`, `branding/capability-status.md`

## Where things stand

- **The SDKs exist and are published to npm (dev tag).** `wallet-sdk` (custody: setup, backup, recovery, offer acceptance, sub-card grants) sits on `app-sdk` (offers, messaging, relay, verification). Browser providers live in `sdk-providers-web`, phone providers in `sdk-providers-rn`, chain walking in the TS and Python `verifier`.
- **The phone providers exist but have never run in an app.** `sdk-providers-rn` (v0.0.1) has a Keychain-backed key provider, `react-native-passkey`, AsyncStorage and SSE, built against React Native 0.75. It needs the host app to install a secure-random polyfill; without one, key generation may throw or quietly use weak randomness. ML-DSA-44 runs in plain JavaScript, and its speed under Hermes has not been measured.
- **The services run on dev only.** Press, wallet-service and relay deploy on every push and are tested by `dev-tests` against Arbitrum Sepolia. An Arbitrum One deployment from 2026-08-20 exists (`contracts/deployments/mainnet.json`). It predates the write-integrity fix and is abandoned (D16); nothing has been issued on it. The `deploy-prod` job exists but has no environment to target.
- **Known protocol gaps** (from `capability-status.md`; confirmed unfixed 2026-12-05):
  - the verifier's ancestry-chain gap;
  - the verifier's out-of-date `getLogEntries()`;
  - Phase 2 policy fields (`capabilities`, `valid_until`, `attestation_level`, `chain_card_addresses`) are missing from both verifier ports;
  - `app-sdk`'s inbound-message check throws away chain, revocation and policy results;
  - the contract doesn't cross-check signed payloads against calldata;
  - `setupWallet` registers backups before the device sub-card, against the spec.
- **The login router is built but not deployed.** It has no domain, and the login service branch isn't provisioned on any chain.
- **The UX is designed but runs on fake data.** The prototype has 31 screen IDs and every hero-flow state.
- **The visual guide is done** (rules plus tokens). `tokens.json` generates `theme.ts` for the React Native code. Final visuals are iterated in Canva.

## Decisions

| # | Decision | Date |
|---|---|---|
| D1 | The real wallet lives in a new repo, **`mcard_wallet`**, on Expo + React Native + react-native-web. The site and the phone apps come from the same codebase (see D11). `mcard_ux` stays the lo-fi test bed. | 12-02 |
| D2 | The Early Adopter card shows a **tier only** (First 100 / 500 / 1,000 / 5,000 / 10,000), never an exact rank. **Tiers stop at 10,000 for now.** | 12-02, 12-05 |
| D3 | **Standing up production is part of this plan:** mainnet contracts, governance bootstrap, and a prod press, wallet-service, relay and login router. | 12-05 |
| D4 | **Relationality Lab holds the Early Adopter policy.** | 12-05 |
| D5 | **The first cards go out by personal invite link only.** There is no public claim link. | 12-05 |
| D6 | **The card unlocks nothing for now.** `preferred_services` is empty, so the card uses the designed "no sites yet" state. | 12-05 |
| D7 | The site lives at **my.membershipcard.io**. | 12-05 |
| D8 | **The first wallet is not listed in `wallets.json`.** The router sends people to it by default. | 12-05 |
| D9 | **The protocol gaps listed above get fixed inside this plan**, before mainnet. | 12-05 |
| D10 | **Passkey support gets tested in the first week**, before any screens are built on it, on both browsers and native phone builds. | 12-05 |
| D11 | **One shared codebase is built for web, iOS and Android from day one.** Every step builds and tests all three targets. The site is released publicly first; the iOS and Android apps run on internal test tracks (TestFlight, Play internal testing) until a store release is decided. | 12-05 |
| D12 | **Navigation follows Brief 03 (D8) on every target:** My Cards is home, with corner icons for Settings (Messages from v1.1). No bottom tab bar or desktop sidebar. | 12-06 |
| D13 | **The join stays at 4 taps: J5N ("Hear from [community]?") leaves the join flow.** The ask moves to card detail or the first time something arrives, with push notifications in v1.1. | 12-06 |
| D14 | **Setup works without a recovery-alert contact.** The wallet service and `setupWallet` make the channel optional; S2 nudges people to add one. Until they do, a recovery attempt can't alert them. | 12-06 |
| D15 | **An invalid or blocked login request shows a short notice**: the request couldn't be used, with no site name or details, and a way back to My Cards. Matches card_login.md; Brief 04 round 1's "fail silently" is superseded. | 12-06 |
| D16 | **Redeploy mainnet fresh.** The 2026-08-20 Arbitrum One deployment is abandoned, not upgraded. Phase 4 deploys new storage, logic and verifier contracts, and the new storage address becomes the protocol identifier. `mainnet.json` is archived, not overwritten. | 12-06 |
| D17 | **Wallet device sub-cards carry `attestation_level: "T1"`**, and verifiers that accept wallet-signed messages (login, offers) list `["T1","T2"]` in `acceptedAttestationLevels`. No app-binary attestation in v1. T1 is redefined in `subcards.md` as a device-bound key (an ML-DSA-44 key wrapped by a non-extractable platform key), since no keystore holds ML-DSA keys. | 12-06 |
| D18 | **The press hosts open offers.** The press named in the offer stores the signed offer and serves it by ID; invite links go through the login router's new `/offer` route, which forwards to the wallet this browser has registered, or else to the sender's wallet. The fragment carries the offer ID, the press and an optional wallet service for a new wallet. Closes OQ-WALLET-6. Spec change summary: `plans/wallet-site/spec-change-offer-hosting.md`. | 12-06 |
| D19 | **A fresh device finds the account from the passkey.** The synced recovery passkey's user handle is an account locator (a service tag plus a random account tag, not secret and not linkable across services), and starting a passkey recovery requires a passkey assertion. Spec change summary: `plans/wallet-site/spec-change-account-locator.md`. | 12-06 |
| D20 | **Paper backup is in v1.** A printed recovery sheet: a 128-bit code shown as 12 words and a QR code, which unwraps the wallet key after the usual 72-hour window. Spec change summary: `plans/wallet-site/spec-change-paper-backup.md`. | 12-06 |
| D21 | **Router registration with no return address ends on the wallet's own page.** The router's onboarding screen keeps its one button (a Safari storage mitigation), which now continues to the wallet's `handler_url`. Applied to `login_router.md`, `card_login.md` and the wallet certification obligations. | 12-06 |
| D22 | **Rename `master` to `primary` in the contract, payloads and code before the fresh mainnet deploy.** Rides the write-integrity fix (Checkpoint C). Summary: `plans/wallet-site/spec-change-primary-rename.md`. | 12-07 |
| D23 | **Holder details and multi-device wallets are both fully in v1.** v1 builds the per-device keyring (`wallet_backup_and_recovery.md` v0.5, PR 6), Process 4 (add a device, with the 72-hour default delay and the 15-minute "Transfer to a new device" window), Process 5 (remove a device), backup-factor cancel credentials, Settings → Devices, and transfers phone → phone and phone → desktop. It also builds holder details (`specs/holder_details.md`, PR 5): encrypted per-card defaults, photos, the `details_requests` prompt at invite review, the post-issuance `holder_details` message, and the share sheet on login approval and messages. Every prompted login approval requires the fresh card-use check (`card_login.md` step 19). Accepted cost: the launch likely moves into March. | 12-11 |
| D24 | **"Verified" covers the signatures on every card document.** Open-offer cards carry their signed offer (`open_offer`) and the claim signature; every card carries the press's ML-DSA-44 key (`press_pubkey`), checked against `mldsa44_key_hash` in `PressAuthorizations`; the verifier checks issuer, holder and press signatures on every card in the chain. Summary: `plans/wallet-site/spec-change-card-signatures.md`. | 12-11 |
| D25 | **Scope attenuation means capabilities.** A policy may list `subcard_capabilities`, the message types its cards' sub-cards may carry; absent means no limit. The wallet, the press (`P-32`) and both verifiers (`SUBCARD_SCOPE_EXCEEDED`, Stage 2 step 13a) enforce it. Replaces the undefined step 3e. Summary: `plans/wallet-site/spec-change-scope-attenuation.md`. | 12-11 |
| D26 | **iOS builds use an Apple Developer account in Relationality Lab's name, started now.** David requests RLab's D-U-N-S number and submits Apple's organization enrollment this week; no interim personal account. iOS work stays on the simulator until enrollment clears (Checkpoint N if it isn't approved by Jan 9). Open Question 7, Apple half. | 12-11 |
| D27 | **David holds the mainnet governance keys at launch: three hardware keys, 2-of-3, on each governance body** (RootPolicyBody, PressRegistryBody, DnsGovernanceBody). Interim; other holders rotate in later through governance. Open Question 1. | 12-11 |
| D28 | **The card login router lives at `login.membershipcard.io`** for now, separate from `my.membershipcard.io`. A neutral domain can replace it later; that only changes the router URL login services are configured with. Open Question 4. | 12-11 |
| D29 | **Unclaimed Early Adopter invite links expire after 30 days, and the slot returns to the tier still open**, so tiers count cards actually held. Open Question 3. | 12-11 |
| D30 | **The pre-100-holder security review (6.1) is done by a trusted independent reviewer David knows**, not a paid firm. Scope: the site, wallet-service and the contract delta. Who: David to name. Open Question 5. | 12-11 |
| D31 | **RLab funds the press's gas up to a cap for now** ($500, confirmed by David 2026-12-11), revisited before going past 100 holders (6.1). Phase 4 adds a low-balance alert. Open Question 6. | 12-11 |
| D32 | **Store release is decided after the security review (6.1).** Until then the apps stay on internal test tracks (TestFlight, Play internal) for David, testers and partners. Open Question 8. | 12-11 |
| D33 | **Inbound messages: every signer must verify, and trust is flagged, not hidden.** The app SDK rejects an envelope if any signature fails; an accepted one carries `trusted` and per-signer problems (chain, scope, app card, revocation, validity, policy), and may be shown only marked. Keeps §9.2's show-with-warning design (G4, step 1.4). | 12-11 |

## Goals

1. **The hero flow works for real.** A person opens a personal invite link, accepts a card, saves it to their phone, and sees it in My Cards. It runs on production infrastructure with real keys. Card login works end to end as soon as a site accepts the card.
2. **Custody, recovery and verification are trustworthy from the first real user.** Nobody loses a card to cleared browser data or a lost phone. "Verified" on screen means the full chain was checked.
3. **One core codebase serves the site, the iOS app and the Android app from day one.** Each feature is built once and tested on all three. The apps are ready for a store release when the decision comes, without a port.
4. **Everyone starts with a card worth holding.** The Early Adopter card is a real card on day one and marks the holder's place in line.
5. **Production exists and is ready for pilots.** A partner community can get cards on mainnet without new infrastructure work.

## Rationale

1. **Hero flow first.** The wireframes, the partner reviews and the UX harness all bet on "receive a card, then use it" as the way in. Until it runs on real keys, no one outside the project has felt what the protocol promises. Messages, inviter tools and card-type management are worth building only once this works.
2. **Trust before features.** A browser wallet adds risks a phone app doesn't have:
   - storage can be evicted;
   - passkey support varies by browser;
   - a compromised script is a compromised wallet.

   The verifier gaps are worse. A "Verified" mark that doesn't walk the full chain is a false promise, and it's the one assurance (A2) the accountability story rests on. A lost Early Adopter card is an annoyance; a lost card in a pilot community breaks a promise to a partner. So the fixes, backup (S2) and recovery (S2X) all ship before real users.
3. **Three targets from the start.** The phone apps are where the protocol's custody is strongest: a hardware-protected wrapping key, native passkeys, and push. They're the eventual home for most holders. Building web first and porting later is how cross-platform projects end up with web-only assumptions baked into the core: synchronous storage, browser routing, `window` and WebCrypto calls. Each of those has to be dug out later.

   Building all three targets in CI from the first commit catches those assumptions the day they're written. It also tests the never-run phone providers while there's time to fix them, not after the site has launched. The extra cost is modest: one Expo build per platform, a few native adapters, and a device check each phase. The SDKs were split into web and React Native providers for exactly this.
4. **Early Adopter card.** An empty wallet is the worst first screen. One card everyone holds:
   - exercises offers, the press and the wallet end to end on mainnet;
   - gives real usage before the pilots;
   - is a small story people tell ("I was in the first 100").

   Personal invites (D5) keep the tiers meaningful and slow-paced, which suits a v1 that hasn't had an outside security review.
5. **Production now.** The Early Adopter card is meant to last, so it has to be issued on the network it will live on (D3). A fresh mainnet deploy (D16 abandons the August one) is also the cheapest moment to fix the contract's write-integrity gap: there's no 7-day upgrade timelock and no state to migrate. Partners pick their first use cases in Dec–Jan, and prod should be waiting for them, not the other way round.

## Platform approach (merged from the platform strategy, 2026-12-05)

**Stack.** One Expo / React Native codebase, with the web build through react-native-web. The SDKs are TypeScript and already split into web and React Native providers.
- **Rejected:** Flutter (Dart would mean bridging the crypto), Capacitor (weakest on hardware keys, passkeys and push), Kotlin Multiplatform (not a TypeScript stack).
- **Accepted trade-off:** the web version feels a bit like a phone app in a browser. That fits, since web is the lower-security option that nudges people toward the phone app.

**Four layers, as packages in one `mcard_wallet` monorepo.** Layers 1 and 3 never check which platform they're on.

| Layer | Package | What it holds | Runs on |
|---|---|---|---|
| 1. Shared core | `packages/core` | Plain TypeScript, with no React Native or DOM imports: the `WalletCore` interface, `SdkCore` (SDK calls, card logic), `MockCore`, app state, sync, and environment config | All three targets, plus Node for tests. `mcard_ux` can import `MockCore`. |
| 2. Platform adapters | `packages/adapters` | One interface per concern, with `.web.ts` and `.native.ts` implementations picked at build time: SDK providers (`sdk-providers-web` / `sdk-providers-rn`), the crypto runtime (secure random, fast ML-DSA-44), incoming links, QR, notifications, instance lock | Web, and iOS + Android |
| 3. Shared screens and UI | `packages/ui` | React Native components, screens, the theme generated from `tokens.json`, and navigation definitions | All three targets |
| 4. Shell | `apps/my-cards` | One Expo app (expo-router) with three outputs: the static web export for my.membershipcard.io, an iOS build and an Android build (EAS Build). Configuration, entry points, app icons, associated domains. | One target per build |

The rules are enforced by lint and CI:
- `core` imports nothing platform-specific;
- screens never import SDKs;
- every pull request builds the web export and both native apps, and runs the core tests in Node.

**Where the platforms differ.** These are the adapters built in v1:

| Concern | Web | iOS / Android |
|---|---|---|
| Key storage | WebCrypto, software only | Keychain / Keystore-wrapped key (`SecureEnclaveKeyProvider`) |
| Passkeys | WebAuthn | `react-native-passkey`, with associated domains for my.membershipcard.io |
| Secure random | WebCrypto | A native CSPRNG module installed before anything else loads. The app refuses to start without it. |
| ML-DSA-44 speed | WebCrypto plus JavaScript | Measured under Hermes in Phase 0; a native crypto module if it's too slow |
| Links | Plain URLs | Universal links and App Links for invite and login URLs |
| Realtime | SSE / WebSocket | SSE now; push notifications in v1.1 |
| Instance lock | Lock across tabs | Single instance |

QR scanning and push notifications are v1.1.

**Links.**
- A QR code is just a link, and one link per invite works everywhere.
- Phones with the app open it through universal links or App Links. Everything else opens the site, which runs the whole flow there. There's no forced hand-off to a phone.
- An iOS App Clip is possible later. Android Instant Apps are gone, so the site is everyone's "partial app".

**Look and feel.**
- The brand look is identical everywhere: the visual guide's tokens, Overpass, the printed park-pass feel, and subtle background stamps on Accept card, My Cards, Card detail and Settings.
- Each platform keeps its own navigation, gestures and system dialogs.
- Adopted conventions:
  - navigation follows Brief 03 (D8): My Cards is home, with small corner icons for Settings (and Messages from v1.1), on every target. On desktop the same header sits above the centred column. (Decided 2026-12-06, replacing a bottom tab bar and desktop sidebar.)
  - one main action, pinned at the bottom;
  - confirmations as bottom sheets, with the system biometric prompt on top;
  - native back behaviour.

**Deferred:** whether some actions should require the phone app.

## Key Objectives

**Goal 1 — the hero flow works for real**
- On iPhone Safari and Android Chrome, and in the iOS and Android test apps (where an invite link opens the installed app directly), a new person gets from a personal invite link to their card in My Cards on mainnet in no more than 4 taps: Accept, Save to my phone, the phone prompt, Go to my cards. This is the Brief 04 count before the login taps.
- An existing wallet accepts a second card without setting up a new passkey.
- Card login (L1–L4) completes against a test site on dev, ready for the first real site to list itself on a card.
- Every hero and P0 non-happy state in Brief 04 is reachable with real data, including "no sites yet", which is now the Early Adopter card's normal state.

**Goal 2 — trustworthy custody, recovery and verification**
- Each listed protocol gap is fixed, has a regression test, and passes in `integration_tests` and `dev-tests`. Where a spec changes, both verifier ports (TS and Python) pass the shared conformance vectors.
- An automated test shows that the shared code keeps every `wallet-sdk` custody invariant on every target: no primary key in app state, storage or logs. The native apps refuse to start without a secure random source.
- A person who clears site data, deletes the app or changes phones gets their cards back through S2X, using either a passkey or the 72-hour recovery path.
- The site ships with a strict CSP, no third-party scripts and pinned SDK versions. An outside security review is done before more than 100 people hold cards.

**Goal 3 — one core codebase, three targets**
- Every merged change builds the web export, an iOS build and an Android build, and the core tests pass in Node. A broken target blocks the merge.
- Every v1 screen and flow works on all three targets: the web on browsers, and the native apps on at least one real iPhone and one real Android phone, against dev and then prod.
- Of the code in `core` and `ui`, 90% or more is shared with no platform branches. Platform differences live only in `adapters` and the shell.
- The native apps run hardware-protected key storage, native passkeys and universal or App Links for invite and login URLs. They're on TestFlight and Play internal testing by the end of v1.
- The theme is generated from `visual_guide/tokens/tokens.json`, with no hand-copied values, and light and dark mode work on all three targets. `MockCore` powers screen previews and can replace the prototype in the UX harness.

**Goal 4 — the Early Adopter card**
- The Early Adopter policy (holder: Relationality Lab) and its press are live on mainnet, and the card face shows its tier.
- An RLab invite tool creates single-use personal invite links. Each link carries the tier that is current when it's created, and the tool never issues more cards than a tier allows.
- David holds card #1, and the first 100 links have gone out from him personally.

**Goal 5 — production ready for pilots**
- Mainnet contracts are deployed. Governance is rotated from the 1-of-1 bootstrap key to multi-sig, and the bootstrap key is destroyed or put in cold storage.
- Prod press, wallet-service, relay and login router run behind `deploy-prod`. `dev-tests` pass against prod as a smoke suite (read-only where possible).
- The wallet's app card is issued on prod, and the router sends logins to my.membershipcard.io by default.
- Monitoring alerts on service health and gas balance. Error reporting never captures keys, card contents or personal data.

## Scope

- **In v1:**
  - empty wallet: C0, with "I already have a wallet". "Try it out" waits on D16.
  - cards: C1, C2, C3 (including "How we know this card is real"), C3N, C11
  - join flow: J1–J6 (J5N moves out of the join flow, D13)
  - card login: L1–L4
  - settings, backup and recovery: S1, S2, S2A, S2X, S4
  - devices (D23): Settings → Devices, add a device (QR or 12-word code, 6-digit confirmation), Transfer to a new device, pending-add and removal alerts with cancel or reverse, remove a device
  - holder details (D23): per-card details and photo, the `details_requests` prompt, the share sheet on login and messages
  - the RLab invite tool
  - all of the above on web, iOS and Android, with the apps on internal test tracks
- **Next (v1.1):** messages (M1–M3; the holder details share sheet is built in v1 for login and reused here), inviter tools (C4–C6, C8, C9), S3, S5, push notifications, QR scanning, and a public App Store and Play Store release if decided.
- **Later:**
  - C10, C12, M5, M6, S2C
  - an iOS App Clip
  - Matrix rooms gated by the Early Adopter card, which needs the revocation watcher started first

## Open Questions (remaining)

1. ~~**Mainnet governance keys.**~~ **Decided 2026-12-11 (D27): David, 3 hardware keys, 2-of-3, interim.** Who holds the multi-sig keys for the RootPolicyBody, PressRegistryBody and DnsGovernanceBody, and how many? The deploy README asks for at least 3 keys with a majority quorum. Until there are other key holders, is David holding 3 hardware keys acceptable as an interim step?
2. ~~**Contract changes before mainnet.** Should the `master` → `primary` rename of on-chain fields ride the first mainnet deploy?~~ **Decided 2026-12-07 (D22): yes.**
3. ~~**Unclaimed invites.**~~ **Decided 2026-12-11 (D29): 30-day expiry, slot reopens.** If someone never claims a personal link, does it still count toward its tier? **Recommended: links expire after 30 days, and an expired link's slot goes back to the tier still open, so tiers always reflect cards actually held.**
4. ~~**Login router domain.**~~ **Decided 2026-12-11 (D28): `login.membershipcard.io`.** The router needs a protocol-neutral domain separate from my.membershipcard.io. **Recommended: `login.membershipcard.io` for now.**
5. ~~**Outside security reviewer.**~~ **Decided 2026-12-11 (D30): a trusted independent reviewer David knows; name to follow.** Who reviews the site, the wallet-service and the contract delta before more than 100 holders? This needs a budget line.
6. ~~**Gas budget.**~~ **Decided 2026-12-11 (D31): RLab funds it up to a $500 cap, revisited at 100 holders.** Each write is roughly $0.10, so 10,000 cards plus their sub-cards is about $1–3k of ETH on Arbitrum One over time. RLab funds the press's gas balance.
7. **Developer accounts.** *Still open: David creates the Google Play Console and Expo (EAS) accounts (step 0.5).* *Apple half decided 2026-12-11 (D26): RLab organization enrollment, started now.* iOS builds need an Apple Developer Program membership, in Relationality Lab's name if it's to publish later (enrolling an organization needs a D-U-N-S number and can take a couple of weeks). Android needs a Google Play Console account and an Expo (EAS) account. **Recommended: start Apple's organization enrollment this week**, because it has the longest lead time of anything in Phase 0.
8. ~~**Store release timing.**~~ **Decided 2026-12-11 (D32): after 6.1.** **Recommended: decide after the security review (6.1).** Until then, the apps stay on internal test tracks for David, testers and partners.
