# card-verifier

Runtime-neutral TypeScript verifier for private card format 0.10 (plan step 6.1). It does not replace `membership_card_verifier`, which is untouched. Crypto comes from `press-core`. The package returns structured results and codes only, with no UX wording.

## Layout
- `src/interfaces.ts`: `RegistryReader`, `BlobReader`, `ContentKeySource`, `PressClient` and the wire types.
- `src/card.ts`: `CardVerifier.verifyCard` (V0 to V10 for cards), `verifyPolicyCard` (Stage 5a), `verifySubcardStatement`, `verifyLink`.
- `src/subcard.ts`, `src/presentation.ts`, `src/link.ts`, `src/trust.ts`, `src/policy.ts`, `src/memory.ts`, `src/types.ts`.
- `test/`: suites run against the press-service Node adapter in-process (`test/harness.ts`, reusing the press-service `World`).

## Run
`node_modules` is a symlink to `../press-service/node_modules`. Then `npm test` and `npm run typecheck`.
`npm run build` emits `dist/` (tsconfig.build.json, rootDir at the repo root): `dist/card-verifier/src` plus a compiled copy of `dist/press-core/src`, which is bundled in because the sources import press-core by relative path. `npm run check:publish` (after build) checks the tarball listing, scans dist for Buffer/`node:` imports, and installs and imports the tarball in plain Node.

## Alpha rule
Stage 6 is not in alpha: `annotations` is always `[]`.

## Matrix rows
Done: 3, 7, 10, 11, 16 (verifier side), 20 to 23, 25, 26, 28, 37, 77, 82, 105 to 108, 114, 136, 137, 146, 192, 204 to 206, 213 to 215, 233, 250 to 252, plus the Stage 5 certificate and report checks and Stage 5a.
Done in 6.3: 43 (`verifyOfferPackage`), 142, 188, 230 (`governanceView`, `configFromGovernance`, `usableLoginSites`; the rules are press-core's), 184 (verifier half: one step at a time, a changed successor is the new target; the limit and notices are press-service 133), and the verifier half of the beta path (per-record `q` and press list in `GovernanceState.rules`).
Deferred: 139 (a compromised issuer rotation suspends links: needs a scan of the issuer's proof parts for `rotation_kind: compromised`, and the form of "confirmed by the new key" is not defined in PCF 7.3), 147 (only min version and expiry), 216 (the press refuses `compromised_since` on a revocation, so no served version can carry it; `verifyProofPart` covers it), 271 (static check of every SDK call site: the adapter tests of 6.2 hold the scans; the e2e suite proves `readCard` and the wallet-service readers over HTTP), `policy_party` link signers. Press-side rows belong to press-service.

## 6.3 additions
- `src/http-client.ts`: `HttpPress` implements `RegistryReader`, `BlobReader` and `PressClient` over the press HTTP routes (`press-service/src/routes.ts`). `fetch` is supplied by the caller (OHTTP gateway or Tor); a press that cannot be reached is the code `PRESS_UNREACHABLE`. Copies of it are in `app-sdk/.../press/http.ts` and `wallet-service/src/press/http-client.ts` (structural types, no package dependency, as in 6.2).
- `src/ports.ts`: `CardKeyResolver` (a signing key from the DID log, checked against the head's certificate and attestation; with a `keyRef`, the key of that log version) and `CardOpener` (the face of a card from its content key, through the verifier's own loading; not a verification). Both fit the 6.2 interfaces structurally; the SDK types are looser, so a caller casts.
- `src/governance.ts`, `src/offer.ts`: above. Found while testing offers over HTTP: the issuance block of an offer card dated the issuer's key from the entries of `offer_id` instead of the offer's registry object `offerObj(offer_id)`; fixed.
- The harness reads sub-card heads, entries and the app list from the press now (the harness no longer signs heads).

## Spec questions
- (Resolved in 6.3) The press now serves a sub-card head attestation (`GET /v1/obj/{id}/head`) and an entries list for cards, sub-cards and offers (`GET /v1/obj/{id}/entries?from=n`).
- Where the verifier gets the proof-blob nonce to open a sealed key (put in `SealedKey.nonce`).
- Default `didPathSegment` rule for "no name in the path" is a heuristic.
- `subcard_capabilities` absent: press-core means none allowed, card_validation V9 says no limit.
- `field_definitions` is opaque; a subset of types is evaluated.
- "At least as restrictive" for regexes: the same pattern is required.
- The statement signature context is undefined; the presentation signature is used.
- Two status calls per verification, since the ancestor list is known only after the blob opens.
- Certificate verification lives in press-service; it is reimplemented here and could move to press-core.
- A refused fetch proof cannot be told from a missing answer.
- For `policy_party` link signers the card cannot be found from `key_ref` alone.

## Browser safety
`src/` (and the `press-core/src` modules it imports) uses no Node `Buffer`, no `node:` or other Node built-in module, no `fs`, and no `process`: bytes are `Uint8Array`, hashes and ciphers come from `@noble/*`, and encodings from `@scure/base` and `press-core/src/bytes.ts`. `test/browserSafe.test.ts` scans both source trees and fails on any of these. `fetch`, the clock and randomness are supplied by the caller or by the platform's Web Crypto.

## Note: what publishing would need (nothing is published, no npm name is chosen)
- **Name and scope.** `package.json` is `private: true`, version `0.0.0`, and named `@membership-card-protocol/card-verifier`. Whether that scope exists and is ours to publish under is undecided; a name must be chosen and registered first.
- **Bundled `press-core`.** The source imports `../../press-core/src/index.js` by relative path. A published package needs `press-core` either published too (and imported by package name) or bundled into this package's build output. Until that is decided, the verifier cannot be installed on its own.
- **Build output.** There is no build step: `typecheck` is `tsc -p .` with no emit, and tests run against the sources. Needed: a `tsconfig.build.json` that emits ESM `.js` and `.d.ts` into `dist/` (or a bundler for the browser build), with source maps.
- **Exports.** Add `"exports"` (`"."` with `types` and `import` conditions, and `"./http"` only if `HttpPress` is to be public), `"main"`/`"module"`/`"types"`, `"files": ["dist"]`, and `"sideEffects": false`. Today `src/index.ts` is the only entry.
- **Dependencies.** `@noble/*` and `@scure/base` (used by `press-core`) become real `dependencies`; `better-sqlite3` and `@types/node` stay dev-only (the tests use the press-service adapter). `engines.node` is `>=24` for development; the runtime target is any ES2022 environment with Web Crypto.
- **Tag and release.** Decide the dist-tag (`alpha`, not `latest`, while the private card format is in alpha), the version scheme (tie the major to the format version, 0.10), and whether a release needs a changelog and provenance (`npm publish --provenance` from CI).
- **Checks before a release.** `npm test` (including `browserSafe.test.ts`), `tsc`, and a smoke test that imports the built package in a browser bundle and under Hermes with `Buffer` and `process` removed.

## Publishing status

Prepared for npm (`@membership-card-protocol/card-verifier` 0.0.1) but **publishing is not wired up**: it is not in `scripts/publish-npm-package.sh`, `scripts/deploy-all.sh`, `deploy-pipeline.yml` or any workflow, and `test/manifest.test.ts` fails if it is added by accident. Nothing has been published and no npm trusted-publisher entry exists. The bundled press-core copy means a wallet that also installs `@membership-card-protocol/press-core` ships two copies of that code. See `plans/private-card-format/publishing-card-verifier-and-press-core.md`.
