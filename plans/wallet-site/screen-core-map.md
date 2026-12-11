# Screen-to-core map (step 0.3)

**Status:** draft for Opus review, 2026-12-05. Nothing here is decided until Opus rules on the open points in the report.
**Interface:** `mcard_wallet/packages/core/src/wallet-core.ts` (branch `wallet-core`). Method names below are the interface's.
**Sources read:** Brief 03 (vocabulary, IA, screens table), Brief 04, `spec_gaps.md`, both SDK READMEs, the two open-offer acceptance specs, `card_login.md`, the strategic plan, the SDK source for exact signatures, and the `mcard_ux` prototype screens. I did not read `specs/object_specs/wallet_sdk.md` §10; the custody invariants below come from the `wallet-sdk` README, which cites it.

## The layer rule

- Screens (`packages/ui`) call only `WalletCore`. They never import an SDK, an adapter or a platform API.
- `SdkCore` (in `packages/core`) implements `WalletCore` by calling `wallet-sdk`, `app-sdk` and the verifier. `MockCore` implements it with fake data.
- Adapters (`packages/adapters`) supply the providers `SdkCore` needs: secure keys, passkeys, storage, realtime, lock, secure random, links. They are injected into `SdkCore` by the shell. Platform files (`.web.ts`, `.native.ts`) exist only there.
- The core returns structured data. Wording (sentences, labels, date formats) is the UI's, so the vocabulary rules in Brief 03 are enforced in one place.
- Anything a screen must react to is a union member. No screen parses an error string.

SDK calls below are written `package.function`. "Needs:" marks a missing SDK function, collected in the list near the end.

---

## Screens

### C0: No cards yet

- **Shows:** nothing from the wallet beyond the fact that it is empty. Source: `getStartupState` returns `wallet: "none"`.
- **Actions:**
  - "I already have cards" opens S2X (no core call).
  - "Try it out" is out of v1 (waits on D16); the button is absent.
- **States:** loading (until `getStartupState` resolves), empty (this screen). If `wallet: "recovering"`, go to S2X waiting instead. No error state: a failed storage read is treated as `none` and logged without contents.
- **Platform:** on web the same state appears when the browser clears site data. This is the case S2X exists for; no adapter work, but the copy for S2X should not assume a new person.
- **Missing:** none.

### C1: My Cards

- **Shows:** the card stack (`CardView`: community, card type, holder name, status), search filter, Settings icon. Source: `listCards`, then `watchCards`. Search is a client-side filter in `ui`. Messages icon is v1.1.
- **Actions:** open a card (navigation, no core call); Settings icon (navigation).
- **States:** loading; empty (go to C0); populated; per-card status from `CardStatus`: `checking`, `verified`, `limited`, `ended`, `could-not-check`. Brief 04 names no state here beyond Verified; the others are from the goals ("Checking… to Verified, or Ended").
- **Platform:** web nudge toward the phone app comes from `getBackupStatus().keyProtection === "software"` (OQ-SDK-1 asks hosts to surface it). Storage eviction risk comes from `getBackupStatus().storage` (adapter reports whether persistence was granted).
- **Missing:** reading a card's display fields from its public key (SDK: verifier `readCardFields` is not exported); live revocation watching (listed under Later in the strategic plan).

### C2: Card detail

- **Shows:** the card face (`CardView`); "What this card unlocks" tiles (`ServiceView`: name, icon, host); the Verified mark and "Info & history" link on the card. Source: `getCard`, `listServices`, `watchCards`.
- **Actions:**
  - Tap a tile → `startServiceLogin(cardId, serviceId)` → `wallet-sdk.resolveEffectiveServices` (for `start_url`), `wallet-sdk.startWalletInitiatedLogin`. The shell opens the returned URL.
  - Open Info & history → C3 (navigation).
- **States:** loading (tiles), populated, "Nothing to open yet" (`ServicesResult` `none`; J5E, and the Early Adopter card's normal state per D6), `could-not-load` (network; retry), card `ended` or `limited` (tiles are still shown; whether login is blocked is decided by the site, not the wallet).
- **Platform:** opening the site is the links adapter (new tab on web, system browser on native). Core returns the URL and never navigates.
- **Missing:** the add-a-resource tile (C12) is Later.

### C3: Card info and history, including "How we know this card is real"

- **Shows:** trust steps as linked cards (`TrustChainView`), "Checked just now" time, History (`HistoryItemView`), card info rows (type, expiry, holder name). Source: `getCardInfo`.
- **Actions:** tap a step → C11 with its `CardRef`; "Your name here" → C3N; re-check (`recheckCard`) → `CardVerifier.verifyCard` with the card's pubkey.
- **States:** loading; ok; `problem: "revoked" | "limited" | "could-not-complete"` on the chain; empty History (a card always has "given", so empty is an error and shows `could-not-complete`).
- **Platform:** none.
- **Missing:** `getLogEntries` is out of date in the verifier (known gap), so History needs that fix; `verifyCard` needs the card's pubkey (kept in the local card index, which is public data); the DNS-confirmed domain for the "community" step needs checking in the verifier result (`ChainLink`), which I did not confirm. The prototype's "Leave [community]" button is not in the v1 scope and is not in the interface.

### C3N: Your name on this card

- **Shows:** the name this card uses, all names used before (`NameView`). Source: `getCardInfo`, `listNames`.
- **Actions:** Save → `setCardName(cardId, name)`. Local write; a profile update to people who hold the card needs the SG-5 profile object.
- **States:** loading; `invalid-name`; `failed`.
- **Platform:** none.
- **Missing:** the `profile` field in the signed, encrypted message payload (SG-5 option B). No messaging screen is in v1, so v1 can store the name locally and show it on the holder's own card, but nobody else sees the change.

### C11: Someone else's card

- **Shows:** `OthersCardView`: face, "Name chosen by them" (SG-5), holder since, what the card lets them do, "Invited by", trust steps. Source: `getOthersCard(ref)`. The "Message" button is v1.1.
- **Actions:** tap a trust step → another C11.
- **States:** loading; not found (`undefined`; shown as "Couldn't open this card"); chain `problem`.
- **Platform:** none.
- **Missing:** reading another card's public fields by pointer (same gap as C1). Names never carry the Verified mark: the UI must not draw it next to `holderName`.

### J1: Invite review

- **Shows:** the card as it would look (`InviteView.face`), "Offered by [name], [title]" with Verified, "What this card unlocks" tiles, slots left, expiry, no-contact line. Source: `reviewInvite(link)`, called when the link opens so the check finishes before the first tap.
- **Actions:**
  - Accept card → navigation to J4 (no core call; the work happens in `acceptInvite` on the J4 tap).
  - Decline → drop the invite (navigation).
  - Tap Offered by → C11 with `face.offeredBy.card`.
- **SDK under `reviewInvite`:** `wallet-sdk.reviewOpenOffer` (issuer binding, signature, chain, press check), `wallet-sdk.resolveEffectiveServices` (tiles from the offer's proposed fields), `CardVerifier.verifyCard` (granter).
- **States:** loading ("Checking this invite…": `reviewInvite` can take a few seconds; the screen must show something); ok; J2 (`could-not-verify`); J3 (`expired` or `full`); `unavailable` (could not fetch; retry). Brief 04 lists J2, J3, J3F; `unavailable` is mine (offline is "treated like slow" in Brief 04, but the first fetch has no slow fallback).
- **Platform:** the link arrives as an HTTPS URL on web, a universal or App Link on native. The incoming-links adapter hands the URL string to `reviewInvite`.
- **Missing:** fetching the offer from the claim link (hosting undecided, OQ-WALLET-6); slots used (`OpenOfferUseCounts` read); issuer card display fields (name, title).

### J2: Couldn't verify this invite

- **Shows:** fixed text only. The cause is never shown (Brief 04: "never shown").
- **Actions:** Close (navigation).
- **States:** the screen is the state.
- **Platform:** none. **Missing:** none.

### J3: Link expired or full (J3F)

- **Shows:** which one (`expired` or `full`) and the granter's name from the link if available. The `InviteReviewResult` carries `endedAt` for expired only.
- **Actions:** Close.
- **States:** expired; full.
- **Platform:** none.
- **Missing:** "full" requires reading slots used before accept; without it, `full` appears only when the press rejects (`acceptInvite` returns `full`, and J4 routes to J3).

### J4: Save to your phone (J4, J4S, J4E)

- **Shows:** the card face with the typed name appearing as the person types, a name picker (`listNames` for an existing wallet), one sentence about the phone lock, then named progress. `InviteView.walletMode` picks J4 or J4E.
- **Actions:** "Save to my phone" (new) or "Add to My Cards" (existing) → `acceptInvite(inviteId, { displayName }, onProgress)`.
  - New wallet: `wallet-sdk.acceptOpenOfferForNewWallet` → `reviewOpenOffer`, `setupWallet`, `acceptOpenOfferAndCountersign` (in the setup hook), `submitOpenOfferClaim`, then `registrationField` for the router URL.
  - Existing wallet: `wallet-sdk.acceptOpenOfferForExistingWallet` (needs the keyring decryption key, see Missing).
  - "I already have cards" → S2X.
- **States:** name entry; passkey prompt (system); progress steps `setting-up`, `creating-card`, `checking-with-community`, `done`; J4S (`stalled: true`, "we'll finish in the background": the call keeps running and the card appears through `watchCards`); J4E (existing wallet; no `setting-up` step); `passkey-cancelled` (stay on J4); `passkey-unsupported`; `failed` with `retryable`, `cause`; `could-not-verify`, `expired`, `full` (route to J2 or J3).
- **Platform:**
  - Passkey registration: WebAuthn on web, `react-native-passkey` on native (adapters).
  - Secure random: native must have its CSPRNG installed before this runs (the app refuses to start without it).
  - Key storage: WebCrypto on web, Keychain or Keystore on native.
  - The router registration URL: web navigates the tab; native opens the system browser.
  - Instance lock: web must take the cross-tab lock for the whole call so two tabs cannot both set up a wallet.
  - Persistent storage: web should request it before the first key is written.
- **Missing:** `setupWallet` requires at least one notification channel (the wallet service rejects a backup registration without one) but the hero flow asks for none ("No phone number or email needed"); needs code and possibly a service change. A way to finish a claim after an app restart (J4S's background promise survives only while the app is open). `acceptOpenOfferForExistingWallet` takes `decryptionKey` as an argument and nothing derives it (README invariant 1 forbids a general unlock).

### J5: What this card unlocks (just claimed)

- **Shows:** "You're in", the new card (`AcceptInviteResult.card`), tiles. Source: result of `acceptInvite`, then `listServices(card.id)` and `watchCards` (the card shows "Checking…" then "Verified").
- **Actions:** tap a tile → `startServiceLogin`; Continue → J5N.
- **States:** populated; "Nothing to open yet" (J5E; the Early Adopter card is always this state, D6); card `checking` then `verified`.
- **Platform:** none.
- **Missing:** none beyond C2.

### J5N: Hear from [community]?

- **Shows:** community name only.
- **Actions:** Turn on notifications / Not now → `setNotificationPreference(cardId, enabled)`. v1 stores the choice. Asking the OS for permission and push delivery are v1.1 (notifications adapter).
- **States:** the screen is the state.
- **Platform:** the OS permission prompt, if shown in v1, is the notifications adapter. I assumed it is not shown in v1 because push is v1.1 (decision for Opus).
- **Missing:** push registration (v1.1).

### J6: Leaving for [site]

- **Shows:** `InviteRedirect.url` in full, why ("[granter]'s invite sends new members here"). Source: `AcceptInviteResult.redirect`.
- **Actions:** Continue → the shell opens the URL (links adapter); the router URL goes first when `routerRegistrationUrl` is present. Stay in My Cards → C1.
- **States:** the screen is the state. Shown only when the invite has a redirect.
- **Platform:** links adapter (new tab on web, system browser on native).
- **Missing:** the known-phishing check the process spec asks for (step 22). Brief 04 lists it as "noted, not drawn"; there is no data source. If an invite has no redirect, the router never learns the wallet (see doubts).

### L1: Log in with your card

- **Shows:** headline site name, "Run by [owner]", verified host, "They'll see" list (`LoginShareItem`), the card used with "Use a different card", warnings. Source: `openLoginRequest(link)` → `wallet-sdk.parseLoginHandoff`, `fetchAndValidateLoginRequest`, `matchLoginCredentials`.
- **Actions:**
  - Log in → `approveLogin(requestId, { cardId, nameToShare, rememberCard })` → passkey prompt, then `wallet-sdk.buildLoginResponse` (sub-card signs), `formPostFields`.
  - Not now → `declineLogin` → `wallet-sdk.buildDecline`.
  - Choose another (name) → `listNames`.
  - Use a different card → L2.
- **States:** loading (fetch and validate the request: network); ok; warnings (`LoginWarning`, spec step 16; Brief 04 has no wireframe for them); `dropped` (invalid or blocked: nothing shown, per Brief 04 round 1); `unavailable` (could not fetch the request); on approve: `passkey-cancelled`, `expired`, `failed`.
- **Platform:**
  - Handoff in: web gets the router URL as a page load; native gets a universal link or `mcard://auth`.
  - Passkey assertion: WebAuthn or `react-native-passkey`.
  - Delivery out: web submits a form; native uses the form-relay page in the system browser (links adapter wraps `LoginDelivery.form-post` with `formRelayUrl`).
  - Two tabs: on web the wallet tab that handles the request may be a second instance; the instance lock must not block a read-only login.
- **Missing:** the "Your name" line needs a login request field that asks for a name (no such field in `AuthenticationRequest`); until then `shares` never contains a `name` item. Nothing in the SDK binds the sub-card signature to a fresh passkey assertion.

### L2: Choose a card

- **Shows:** `LoginRequestView.cards`; "Always use this card for [site]".
- **Actions:** Use this card → back to L1 with the chosen `cardId`; the choice and `rememberCard` are passed to `approveLogin`. The remembered choice is stored by the core (local), keyed by site host.
- **States:** the screen is the state (two or more cards).
- **Platform:** none. **Missing:** none (remembered choice is core state, not SDK).

### L3: You don't have the card required

- **Shows:** site name, owner name. Source: `OpenLoginResult` `no-matching-card`.
- **Actions:** Close → `declineLogin`? No: no request id exists, so nothing is sent to the site (spec: the user can only close, treated as a decline). I left the decline out because the request is not held. Opus to confirm.
- **States:** the screen is the state.
- **Platform:** none. **Missing:** none.

### L4: Back to the site

- **Shows:** "You're logged in to [site]", "Opening it in a new tab…". Source: `ApproveLoginResult` `ok`.
- **Actions:** none; the shell hands `LoginDelivery` to the links adapter, which opens the site in a new tab.
- **States:** the screen is the state.
- **Platform:** links adapter.
- **Missing:** `ok` means the answer is signed and delivered, not that the site accepted it. The site can still reject it (bad cookie, expired state). L4's "You're logged in" is therefore optimistic on the `form_post` path. See doubts.

### S1: Settings

- **Shows:** "Your names" (`NameView`: name, where used), rows to Backup and recovery, Report a bug (Notifications and Devices are v1.1). Source: `listNames`, `getBackupStatus` (for an alert dot).
- **Actions:** Add a name → `addName(name)`.
- **States:** loading; ok; `invalid-name`.
- **Platform:** none. **Missing:** none beyond SG-5.

### S2: Backup and recovery

- **Shows:** `BackupStatus`: passkey backup, security key and paper rows, alert contacts, "My card may be compromised" (S2C is not in v1, so the link is absent). Source: `getBackupStatus`, `watchBackupStatus`.
- **Actions:**
  - Security key → `addSecurityKeyBackup` → `wallet-sdk.registerBackup` (type `yubikey`) with `YubiKeyProvider.deriveWrappingKey`.
  - Paper backup → `addPaperBackup` (no SDK).
  - Alert contacts → `setAlertContact(kind, value | null)`.
- **States:** loading; ok; `passkeyBackup: "none"` (setup left it unfinished); add-backup results `cancelled`, `not-accepted`, `failed`; `last-contact` (cannot remove the last alert channel).
- **Platform:** security key needs NFC or USB (a `YubiKeyProvider` adapter; not yet in the adapter list). Web storage persistence status. Native: key protection `hardware`.
- **Missing:** `listBackups`/pending-recovery reads; paper backup; update alert channels.

### S2A: Recovery in progress

- **Shows:** `BackupStatus.recoveryInProgress` (started, ready, where from). Source: `watchBackupStatus`.
- **Actions:** "This wasn't me, cancel it" → `cancelRecovery(recoveryId)` → `wallet-sdk.cancelRecovery`. "It was me" → `dismissRecoveryAlert`.
- **States:** the alert; `already-finished`; `passkey-cancelled`; `failed`.
- **Platform:** the alert should also reach the person outside the app (notification, email). Push is v1.1; email and text go through the wallet service.
- **Missing:** a pending-recovery lookup for the holder; `cancelRecovery` takes the primary secret key as a parameter, which forces app code to hold it (see custody).

### S2X: Get your cards back

- **Shows:** three choices (passkey, security key or paper, none), then the waiting state (`RecoveryState`: ready date). Source: `getStartupState`, `watchRecovery`.
- **Actions:**
  - Use my passkey / security key or paper → `beginRecovery(method)` → `wallet-sdk.initiateRecovery`, `releaseRecoveryKey`, `fetchKeyringBlob`, `recoverWallet`.
  - I don't have any of these → `beginRecovery("none")` starts the 72-hour path.
  - When ready → `finishRecovery()`.
- **States:** choosing; working; `recovered`; `waiting` (72 h); `too-early`; `cancelled` (the holder cancelled it); `no-backup-found`; `cancelled-by-user`; `failed`.
- **Platform:** passkey assertion on a fresh device (adapter); security key (adapter); the waiting state must survive app restarts (storage adapter); on web, a browser with no stored wallet.
- **Missing:** on a fresh device nothing knows the `cardHash` or `backupId`, and `initiateRecovery` needs both; `PasskeyProvider.assert` returns no user handle. `recoverWallet` returns no list of recovered cards, so `CardView[]` cannot be built from it.

### S4: Report a bug

- **Shows:** text box, two toggles (screenshot, technical details).
- **Actions:** Send → `submitBugReport(report)`. The core sends exactly what the UI supplies; nothing from keyring, storage or cards.
- **States:** form; `sent`; `failed`.
- **Platform:** screenshot capture (adapter); app version and device type (adapter).
- **Missing:** an endpoint. No SDK or service takes bug reports. Brief 04 says replies may come "in Messages", which is v1.1.

---

## `WalletCore` methods

Custody column: **K** touches keys or passkeys (written in step 2.4 with a fresh-context review), **S** touches a wallet-service session only, **-** none.

| Method | Screens | SDK calls under it | Custody | Kind |
|---|---|---|---|---|
| `getStartupState` | C0, C1, S2X | local storage reads | - | async |
| `listCards` | C1 | `CardVerifier.verifyCard` (status); local index | - | async |
| `watchCards` | C1, C2, C3, J5 | `CardVerifier.verifyCard` | - | subscription |
| `getCard` | C2, C3, C3N, J5 | local index | - | async |
| `listServices` | C2, J5 | `wallet-sdk.resolveEffectiveServices` | - | async |
| `getCardInfo` | C3 | `CardVerifier.verifyCard`, card log reads | - | async |
| `recheckCard` | C3 | `CardVerifier.verifyCard` | - | async |
| `getOthersCard` | C11, J1, C3 | `CardVerifier.verifyCard` | - | async |
| `listNames` | S1, C3N, J4, L1 | none (local) | - | async |
| `addName` | S1 | none (local) | - | async |
| `setCardName` | C3N | none today; messaging profile later | - | async |
| `reviewInvite` | J1, J2, J3 | `wallet-sdk.reviewOpenOffer`, `resolveEffectiveServices`, `CardVerifier.verifyCard` | - | async |
| `acceptInvite` | J4, J4S, J4E, J5 | `acceptOpenOfferForNewWallet` or `acceptOpenOfferForExistingWallet`, `setupWallet`, `submitOpenOfferClaim`, `registrationField` | **K** | async, with progress callback |
| `setNotificationPreference` | J5N | none (local) | - | async |
| `openLoginRequest` | L1, L2, L3 | `parseLoginHandoff`, `fetchAndValidateLoginRequest`, `matchLoginCredentials` | - | async |
| `startServiceLogin` | C2, J5 | `startWalletInitiatedLogin`, `resolveEffectiveServices` | - | async |
| `approveLogin` | L1, L2, L4 | passkey assert (provider), `buildLoginResponse`, `formPostFields` | **K** (passkey, sub-card) | async |
| `declineLogin` | L1, L3 | `buildDecline` | **K** (sub-card, if it signs) | async |
| `getBackupStatus` | S1, S2, S2A, C1 | local record; `listBackups` and pending recoveries (missing) | **S** | async |
| `watchBackupStatus` | S1, S2, S2A | as above | **S** | subscription |
| `addSecurityKeyBackup` | S2 | `registerBackup` (`yubikey`), `YubiKeyProvider.deriveWrappingKey` | **K** | async |
| `addPaperBackup` | S2 | none yet | **K** | async |
| `setAlertContact` | S2 | none yet | **S** | async |
| `cancelRecovery` | S2A | `cancelRecovery` | **K** (primary key) | async |
| `dismissRecoveryAlert` | S2A | none (local) | - | async |
| `beginRecovery` | S2X, C0, J4 | `initiateRecovery`, `releaseRecoveryKey`, `fetchKeyringBlob`, `recoverWallet` | **K** (primary key) | async |
| `watchRecovery` | S2X | `releaseRecoveryKey` polling | - | subscription |
| `finishRecovery` | S2X | `releaseRecoveryKey`, `fetchKeyringBlob`, `recoverWallet` | **K** (primary key) | async |
| `submitBugReport` | S4 | none | - | async |

---

## Tap counts: does the hero flow add a core round-trip?

Goal 1 caps the join at 4 taps: Accept, Save to my phone, the phone prompt, Go to my cards.

| Tap | What the core does | Extra tap? |
|---|---|---|
| (open link) | `reviewInvite` runs on arrival, so the chain check is done before the first tap | No. It adds waiting time, not a tap. |
| 1. Accept card (J1) | Navigation only | No |
| 2. Save to my phone (J4) | `acceptInvite` starts. Name was typed on the same screen (autofilled from the previous name when the wallet exists). | No |
| 3. Phone prompt | Inside `acceptInvite` (passkey create on a new wallet, assert on an existing one) | No. One prompt each way. |
| 4. Go to my cards (J5) | Local navigation. The new card is already in `watchCards`. | No |

So the core adds no tap. Two things the count does not cover:

- **J5N.** Brief 04 round 3 puts J5N between J5 and C1: Continue, then Turn on or Not now. That is two more taps than Goal 1's count, unless J5N is skipped or merged into J5. Goal 1 and Brief 04 disagree; I did not resolve it.
- **Existing wallet.** Brief 04 adds "Add to My Cards" as its own tap (6 taps to be logged in, versus 6 for a new wallet). Goal 1 says an existing wallet "accepts a second card without setting up a new passkey", which matches; the extra tap is in Brief 04, not the core.

Login: site icon → `startServiceLogin` (async, no tap) → the site opens in a new tab → the site starts a login and sends the browser to the router → the router opens the wallet at L1. No extra tap, but the person sees a site page and a router redirect between the icon and L1, which the prototype does not show (it jumps to L1).

---

## Spec gaps SG-1 to SG-6

| Gap | Verdict | Reason |
|---|---|---|
| SG-1 Plain links on a card | **needs spec** | Not blocking v1: D6 leaves `preferred_services` empty, so J5E is the normal state. Plain links need a spec decision (a second field, or a `login: false` flag) before any real resource tile ships. |
| SG-2 Disabling a leaked invite link | **needs spec** | No v1 screen turns an invite off, but the RLab invite tool needs it, and a disabled link would reach the wallet as "ended" (J3) with no signal. Spec choice (policy update or contract entry point) is open. |
| SG-3 Policy update authority | **needs spec** | The field does not exist. No v1 screen depends on it (C10 is Later). |
| SG-4 Merging two wallets | **needs spec** | Out of v1 by David's note. v1 effect: a person on web who clears data and accepts another invite makes a second wallet. S2X and the C0 copy are the mitigation. |
| SG-5 A name for each card | **needs spec, then code** | Local names, C3N, S1, J4 and the name picker can be built now. Sharing a name needs: a `profile` in the message payload, a name field in the login request, and a carrier at open-offer acceptance (an open claim has no message to the granter). Until then names are visible only to their holder. |
| SG-6 No text in card images | **needs spec** | The upload-time check lives in the granter's tools and the press, not the wallet. The wallet only draws `backgroundImageUrl` and must never overlay issuer-supplied text on it. Where the check runs is undecided. |

None of the six blocks the hero flow's core path. SG-5 limits what J4, L1 and C3N can do beyond the holder's own screen.

---

## Missing SDK functions

| Function (proposed) | Why the screen needs it | Belongs in |
|---|---|---|
| `fetchOpenOffer(claimLink)` | J1 has a link, not an offer document; hosting is undecided (OQ-WALLET-6) | `wallet-sdk` (offers) |
| A card reader: display fields and policy of a card from its public key | C1, C2, C11, J1 (granter), J5 | `verifier` (export `readCardFields`) plus a wallet-sdk wrapper |
| `getOpenOfferUseCount(offerId)` | J1 slots left; J3 `full` before the tap | `app-sdk` or `verifier` (chain read) |
| Modern `getLogEntries` | C3 History | `verifier` (known gap) |
| Revocation watcher or status stream | `watchCards` Ended state live | `verifier` or `wallet-sdk` (Later in the strategic plan) |
| Scoped unlock: derive the decryption key inside an SDK call and clear it | Existing-wallet `acceptInvite`, `addSecurityKeyBackup` (invariant 1: no general unlock) | `wallet-sdk` (wallet) |
| `cancelRecovery` that derives the primary key itself | S2A; the current function takes the secret key as an argument | `wallet-sdk` (wallet) |
| Account discovery on a fresh device (card hash and backup id from a passkey, key or paper) | S2X; `initiateRecovery` needs both | `wallet-sdk`, plus a user handle on `PasskeyProvider.assert` in `app-sdk` and both provider packages |
| `recoverWallet` returning recovered cards (public data) | S2X, to build `CardView[]` | `wallet-sdk` |
| `setupWallet` with optional notification channels | J4: the hero flow collects none | `wallet-sdk`, and the wallet service's backup route |
| `listBackups` and `listPendingRecoveries` | S2, S2A | `wallet-sdk` (wallet), over wallet-service routes (existence not checked) |
| `updateNotificationChannels` | S2 alert contacts | `wallet-sdk` (wallet) |
| Paper backup type, with format and recovery path | S2, S2X | `specs` first, then `wallet-sdk` |
| Resume a claim after restart | J4S "we'll finish in the background" | `wallet-sdk` (offers) |
| Passkey-gated sub-card signing for login | L1 second phone prompt | `wallet-sdk` (login) |
| A name request field in `AuthenticationRequest`; a `profile` in message payloads | L1, C3N (SG-5) | `specs`, then `app-sdk`, `verifier` and `wallet-sdk` |
| Cross-device `sendLoginMessage` recipient lookup (`resolveRecipients`) | L1 via QR (v1.1) | `wallet-sdk` (README: "Limit today") |
| Phishing-domain list | J6 (process spec step 22) | a data source; no package owns it |
| Bug-report endpoint | S4 | not an SDK function; an app-level service |

---

## Custody: methods Opus writes in step 2.4

These are the methods that touch keys, passkeys or recovery. Each is written by Opus and reviewed in a fresh context. The invariants come from the `wallet-sdk` README (§Primary Card Key Custody Invariants); the full formal text is `specs/object_specs/wallet_sdk.md` §10, which I did not read.

Invariants that apply to every method in this list:

- **I1.** The primary card key never leaves `setupWallet` or `recoverWallet`. There is no general "unlock" primitive. Whenever it is needed it is re-derived through the person's own authentication (passkey plus the service secret) and kept to the smallest call that needs it.
- **I2.** Per-card acceptance keys are persist-before-sign: a fresh key pair is written to the keyring and stored before the acceptance is signed.
- **I3.** Every function that handles the primary key clears it in a `finally` block. The same holds for the decryption key.
- **I4.** Sub-card keys are hardware-backed and non-exportable through `SecureKeyProvider`.
- **A1.** No key, secret, wrapped blob, passkey output or session token appears in app state, storage outside the SDK's own keyring cache, logs, error reports or any view type.
- **A2.** Errors cross into the core's result types as enum values only. No exception text from SDK code reaches a screen or a log.
- **A3.** No custody test is skipped or loosened.

| Method | Touches | Invariants it must keep, and why |
|---|---|---|
| `acceptInvite` | Generates the primary key (new wallet); passkey create or assert; writes the keyring; signs the claim with the new card key | I1 (the primary key is made and used inside `setupWallet`, which returns no field that can carry it); I2 (the card key is persisted to the keyring before the claim is signed); I3; A1; A2. For an existing wallet the decryption key must not be created outside the SDK call. |
| `approveLogin` | Passkey assertion; device sub-card signature | I4 (sub-card signs, never the card key or primary key); A1 (the assertion output is not kept); a fresh assertion per approval, since the sub-card key alone is not a user-presence proof. |
| `declineLogin` | Device sub-card signature (if `buildDecline` signs) | I4. |
| `addSecurityKeyBackup` | Decryption key; wrapping key from the security key | I1, I3 (wrapping key and decryption key cleared in `finally`); A1. The wallet service must never see either key (`wrapDecryptionKey` output only). |
| `addPaperBackup` | Creates recovery material | I1, I3, A1. The material is shown once and never stored by the app. Needs spec first. |
| `cancelRecovery` | Primary secret key to sign the cancellation | I1, I3. As written in the SDK the key is a parameter, so the core would hold it in a variable; the scoped replacement keeps it inside the SDK call. |
| `beginRecovery` | Passkey or security key; may release a wrapped decryption key; calls `recoverWallet` | I1, I3, I4 (new device sub-card), A1. `releaseRecoveryKey` results `too_early` and `cancelled` are outcomes, not errors. |
| `finishRecovery` | As `beginRecovery` | As `beginRecovery`. |

Nearby, not on the list but worth a look in review:

- `getBackupStatus` / `watchBackupStatus` and `setAlertContact` call the wallet service with a session token. The token must not be held in app state or logged (A1). If a session needs a fresh passkey assertion to obtain, opening S2 would raise a passkey prompt; I assumed it does not and that status comes from a local record refreshed in the background.
- `getCardInfo`, `getOthersCard` and `listCards` use public keys only. The local card index must hold public keys and addresses, never entries decrypted from the keyring.
- `submitBugReport` must not attach anything but the supplied description, screenshot and details.

---

## Opus review (2026-12-06)

The draft interface is accepted as the contract for 2.4, with one change: `OpenLoginResult.no-matching-card` now carries the request `id`, so L3's Close can call `declineLogin`. card_login.md counts a close on no match as a decline.

**Rulings on the draft's open points**
1. **J5N and the 4-tap goal:** the core adds no tap. The conflict between Goal 1 and Brief 04 round 3 is a design question → David (below).
2. **`setupWallet` requires an alert channel:** a protocol and service gap. It goes to `protocol-fixes.md` → David on the product side (below). It doesn't block MockCore.
3. **Recovery on a fresh device** (account discovery, user handle, recovered-cards list): Phase 1 protocol fixes. It blocks `SdkCore.beginRecovery` only.
4. **Custody methods take keys as arguments** (`cancelRecovery`, existing-wallet accept): agreed. Scoped SDK functions that derive, use and clear the key inside the call. They're listed as protocol fixes, and `SdkCore` will not hold a primary key to work around them. The login approach (assert, then sign) stands until a passkey-gated signing function exists.
5. **L1 `dropped` vs card_login.md:** the type stays. Whether the screen shows "This login request isn't valid" is a `ui` decision → David (below). `ApproveLoginResult.ok` meaning "signed, not yet accepted" stands. L4's wording must not claim the site accepted it until the delivery returns. `warnings` stays and needs a wireframe.
6. **The wallet-initiated round trip** stays as drafted. Second-tab behaviour on web is checked in Phase 3.
7. **L3 decline:** fixed (above).
8. **Router registration with no `redirect`:** a spec gap. It goes to `protocol-fixes.md`.
9. **Wording lives in `ui`:** agreed. The core returns structured data and enum errors only.
10. **Backup status without a prompt:** `getBackupStatus` must never raise a passkey prompt. If the server list needs a session, it refreshes when one already exists (after any custody action) and otherwise shows the local record.
11. **Separate `openLoginRequest` and `startServiceLogin`:** agreed.
12. **Also noted:**
    - `BugReport.screenshotPng` may show card contents, so it's sent only when the person ticks the box. It never goes through the error reporter (2.5).
    - `CardStatus.limited` has no CardFace state yet. 2.4 maps it to Verified plus a Limited notice on C2 until the design says otherwise.

**Decided by David, 2026-12-06** (strategic plan D13 to D15)
- **A. J5N taps → D13: drop J5N from the join; the join stays at 4 taps.** Goal 1 counts 4 taps (Accept, Save to my phone, phone prompt, Go to my cards). Brief 04 round 3 adds J5N, the "Hear from [community]?" screen, between J5 and My Cards. Which wins?
- **B. Alert contact at setup → D14: optional at setup; S2 nudges.** the wallet service requires an email or phone contact when the backup is registered, but J4 collects none. The options are making it optional in the service, or adding a step to the flow.
- **C. Invalid login request → D15: show a short notice with no site details.** `dropped` stays in the type, and `ui` renders the notice. card_login.md says to show "This login request isn't valid". Brief 04 round 1 says invalid requests fail silently. Which one?
