# Login router

The static site that forwards a card-login request from a website to the user's registered wallet. Spec: [`specs/object_specs/login_router.md`](../specs/object_specs/login_router.md). Flow: [`specs/process_specs/card_login.md`](../specs/process_specs/card_login.md).

- `src/core.ts` — all router rules (choosing a wallet, add-only registration, token validation, storage). Pure functions, unit-tested.
- `src/pages.ts` — browser glue for `/login`, `/offer`, `/register`, and `/settings`, plus the §3b hand-off page.
- `public/` — the four pages, stylesheet, and `_headers` (CSP, no referrer, no framing).
- `wallets.json` — the certified wallet list baked into the build (§5). Empty in the repo; generated from wallet cards under the wallet branch as part of deployment.
- `default-wallet.json` — the default wallet (§5a, D8), one entry in the certified-entry shape, or `null`. `null` in the repo; the deployment build sets it to the my.membershipcard.io wallet's entry (`ROUTER_DEFAULT_WALLET=<path>` overrides it). With `null`, a browser with no wallet gets the recovery screen.

## Commands

```bash
npm install
npm test            # unit tests (src/core.ts)
npm run build       # dist/
npm run test:e2e    # Playwright in Chromium, Firefox, WebKit (needs `npx playwright install` once)
```

The browser tests build a separate copy (`dist-test/`) with two test wallets baked in, and intercept the `https://*.test` hosts they use for wallet pages, so they make no external requests.

Tests: 40 unit tests and 18 browser tests per engine (2026-12-13: unit tests and Chromium pass locally; `integration_tests/run.sh` runs the browser tests in all three engines). The integration harness (`integration_tests/harnesses/web/test/login.spec.ts`) also runs a full same-device login through a built router.

## Not done yet

- Filling `default-wallet.json` with the my.membershipcard.io wallet's app card and key (needs its app card, part of deployment).

- Generating `wallets.json` from the chain (needs the wallet branch address and an RPC/IPFS endpoint; part of deployment, checkpoint CP5).
- Choosing the router's domain and deploying it (CP5).
