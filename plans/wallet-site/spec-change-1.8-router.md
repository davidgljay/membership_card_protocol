# Spec change proposal: login router default wallet (D8) and native hand-off (step 1.8)

**Status:** approved by David 2026-12-13 ("Use my phone" in the wallet; the rest as drafted). Applied to `login_router.md`. Touches `specs/object_specs/login_router.md` §3, §3a, §4, §5, §6, §8, §10.

## 1. Default wallet (D8)

D8 says the first wallet isn't on the certified list (`wallets.json` is empty until the certification body certifies wallets) and that the router sends people to it by default. The spec has no default today: a browser with no stored wallet gets the recovery screen.

Proposed:
- **Build configuration.** The router build takes one **default wallet** entry: `{ app_card, app_card_pubkey, name, icon, handler_url, platforms, store_urls? }`, the same shape as a certified entry. For v1 it is the my.membershipcard.io wallet. It is treated as listed for token validation (§5 step 2) and for the delisting check (§3 step 2). It is not written into `wallets.json`.
- **`/login` with no stored wallet and no usable `wallet_hint`:** forward to the default wallet instead of the recovery screen. The recovery screen stays reachable through the picker's "My wallet isn't here", and through a new `choose=1` on `/login`, which the default wallet links to as "I already have a wallet". `/offer` already has `choose=1`.
- **`/offer` with no stored wallet and no certified `wallet_hint`:** forward to the default wallet.
- **Registration is unchanged:** add-only, never replaces a default. A user whose stored wallet is someone else's never gets sent to the default wallet.
- **"Use my phone" (`fallback_uri`):** today it shows only on the recovery screen, which a browser with no wallet would no longer reach automatically. Proposed: pass `fallback_uri` through to the default wallet in the fragment (`#request_uri=…&fallback_uri=…`), so the default wallet can offer "Use my phone" on its no-wallet screen. The alternative is to keep it router-only and lose it on the first visit.
- **Threat model row:** "Router sends everyone without a wallet to the default wallet" is accepted. It's the D8 decision, and the default wallet is still a wallet that can't answer for a card it doesn't hold.

## 2. Native hand-off needs a tap

iOS opens a universal link only from a user tap: not after a JavaScript or HTTP redirect (Apple DTS, iOS 18+). Android Chrome often requires a gesture as well. The router forwards with `location.replace`, so a native wallet's `handler_url` loads as a web page instead of opening the app.

Proposed (§3 step 4, §3a step 4):
- When the chosen wallet's certified entry (or the default entry) lists `ios` or `android` for the current platform, the router shows a one-button **hand-off page** ("Continue in <wallet name>"), whose link is the forward URL, instead of calling `location.replace`. One tap opens the app, or the web page at the same URL if the app isn't installed.
- Web-only wallets keep the silent `location.replace`.
- The button carries the fragment in its `href`, and the fragment is cleared from `location` and history before the page renders, as it is today.
- The hand-off page counts as the first-party interaction Safari's storage rules want (§11), which helps with ITP expiry.
- **Wallet side (certification obligation):** a native wallet's `handler_url` must sit on a domain it has associated, through `apple-app-site-association` and `assetlinks.json`, and the page served at that URL must work for a user without the app. For my.membershipcard.io, the Expo web export serves the same route.

## 3. Acceptance criteria to add (§10)

- `/login` and `/offer` with no stored wallet forward to the default wallet. With `choose=1` they show the picker or the recovery screen.
- `/register` accepts a valid token from the default wallet, which isn't in `wallets.json`.
- A stored wallet whose entry lists the current mobile platform gets the hand-off page with a working link. A web-only wallet still forwards silently.
- All criteria run in Chromium, Firefox and WebKit (already required).
