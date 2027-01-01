# press-core

Runtime-neutral TypeScript library for the private card format 0.10 (`specs/private_card_format.md`) and the press (`specs/press_registry.md`): step **5.1** of `plans/private-card-format/implementation-plan.md`. No Node-only APIs and no `Buffer` in `src/` (a test checks it); only `@noble/*` and `@scure/base`, pinned exactly. Strict TypeScript, ES2023 target, vitest. The library itself needs only Node >=22 (or any browser/Hermes with `globalThis.crypto.getRandomValues`); the pinned DID library used by the tests declares `engines.node >=24`, but the test suite was also run on Node 22.24.

```
npm install        # .npmrc sets legacy-peer-deps
npm test           # vitest run: all tests below
npm run typecheck
npm run build          # tsc -p tsconfig.build.json: dist/ (JS + .d.ts), src only
npm run check:publish  # after build: npm pack --dry-run lists dist, browser-safe scan of dist, tarball installs and imports in plain Node
npm run gen-fixtures   # rewrite fixtures/ (deterministic); test/fixtures.test.ts fails if they drift
python3 fixtures/second_impl.py   # independent second implementation (needs python3 + `cryptography`)
```

Specs were not edited. Where they are ambiguous, `SPEC-QUESTIONS.md` records the question and the reading the code uses.

## What is in `src/`

| File | Content |
|---|---|
| `bytes.ts`, `jcs.ts`, `schema.ts` | byte helpers, RFC 8785 canonical JSON, the strict "as received" parser (duplicate keys, floats, non-canonical form, bad UTF-8, hex, base64url bits, date form), a small exact-member schema validator |
| `hash.ts`, `multihash.ts` | the labelled hash `H`, every named hash input of PCF 4.0, contexts, AAD, `aad_hash`, **key commitment covering the AAD** (the spike defect of 13 item 17), card id from the identifier only |
| `aead.ts`, `envelope.ts`, `blob.ts` | key-committing XChaCha20-Poly1305, X-Wing envelopes (deterministic for certified headers, randomised for showing), recipient tags and trial opening, envelope list and hash, blob header layouts and hashes, content padding |
| `objects.ts`, `version.ts` | schemas of PCF 4.8, build and verify one card version: proof part, content part, issuance block (direct and offer), ancestor list, content results |
| `requests.ts` | update header, allowed-recipient list, fetch key and fetch proof, key possession, `pressCheckUpdate` (what a non-reader press can check) |
| `did.ts`, `did-build.ts`, `rotation.ts` | own did:webvh 1.1 ML-DSA-44 verifier with the PCF 3.2 rules, builder, recovery commitment and "none" rules, key change authority, rotation fields, epoch step, key-sharing index |
| `governance.ts` | (5.3) governance record schema and chain checks, committee signatures, quorum and reader-set sizes, delays from the holder's receipt, emergency swap routes, expiry, app and login-site lists, recertified-list and gap record |
| `policy.ts`, `revocation.ts`, `deletion.ts` | policy `parties` checks, permissions, the twelve results and priority, date rules, date correction, frozen fields, chain date table, deletion rules |

`fixtures/*.json` are the committed byte vectors (hashes, AAD, commitment, XChaCha20-Poly1305 known answer, envelopes, blob headers, two full card versions, registry entries, update header, fetch proof, key possession, other 4.8 objects, DID logs: 5 valid and 17 refusal cases). `fixtures/second_impl.py` reproduces every hash input, layout and canonical form without any press-core code.

## Matrix rows (package `core`, phase 5, pure library)

**Done (passing):** 1, 2, 5, 9, 12, 14, 15, 74, 85, 86, 87, 88, 89, 90, 91, 92, 93, 95, 96, 97, 98, 103, 104, 109, 110, 113, 131, 132, 135, 145, 153, 159, 164, 169, 190, 195, 199, 210, 211, 212, 220, 225, 228, 236, 239, 240, 241, 242, 243, 253, 257, 268, 269, 270.

**Partly done (library half only; the rest needs the storage layer or is a spec gap):** 13 (everything a press sees is equal except the proof ciphertext length, see Q-proof-length; the registry, header and envelope parts pass, checkpoint timing is DO), 125 (pins and our verifier on serialised logs; the "test hooks absent from the production class" half is DO), 170 (`ALLOW_LIST_INCOMPLETE` recompute; the header fetch is DO), 176 (daily key cannot swap the recovery receiving key; required-envelope check; the press-side refusal path is DO), 189 and 221, 244 (rules in `policy.ts` and `revocation.ts`; chain evaluation with real certificates is 6.x), 229 (every 4.8 object has a schema and a fixture; the object kinds that need other layers, see below, are missing), 235 ("none" strings, u64be, sorted ids, date and base64url rules; first-entry rules of every object kind are not all covered), 183 and 182 (rules as functions; the full request path is DO).

**Done in 5.4 (pure parts):** `src/subcard.ts` (document, ids, three signatures, scope, app branch, attestation level, regex rule, entry chain, deregistration and registration orders; rows 19, 34, 39, 40, 79), `src/offer.ts` (the offer core schema of Q-offer-core, ids, fetch token, encrypted package, entry chain, claim, update orders, receipt, link; rows 42, 53, 54, 159 parts), `src/sealing.ts` (sealing-key sets, rotation timing, key choice, app-list update rules; rows 76, 124, 218, 254 pure parts). `AppEntry` gained an optional `branch`.

**Left for 5.2 / 5.3 / 5.4 (core rows not done here):**
- (done in 5.3) 119, 140, 141, 143, 197, 223, 247 and the rule parts of 120 and 227: `test/governance.test.ts`. The certificate-chain rows 115, 116, 148, 246 are in `press-service/test/unit/gov-cert.test.ts` (they need the Merkle code of the service).
- 238: the full one-card state model with freeze, hold, recovery, deletion and key change. Only the revocation and date part exists (test 257 model in `test/revocation.test.ts`).
- 39, 40, 54, 76, 79: sub-card capabilities, login-service scope, offer `claim_code_hash`, app-branch rules, DNS-admin primary (5.4).
- 248: header challenge contexts, offer terms row, kind exceptions, status purpose, unknown members: the schemas and contexts exist (`objects.ts`, `hash.ts`), the behaviour test is not written.
- Phase 6 rows 61, 166, 186 are placeholders.
- Not implemented from PCF 4.6 and 3.2: log and version capacity reserves (storage counts; Q-recovery-capacity), the Ed25519 fallback path for `did_methods`, the recovery hold, issued-ack and revocation order behaviours (schemas only for hold and ack).

Rows needing storage or Durable Objects (all `DO` rows, 4, 6, 8, 16, 17, 18, 94 replay memory, and the rest) belong to 5.2 onwards.

## How the tests are laid out

`test/world.ts` builds actors (signing and receiving keys, a key resolver) and a version-0 builder. `test/*.test.ts` name the matrix row in each `describe`/`it`. Fixtures are deterministic (fixed seeds and nonces, `extraEntropy: false` signatures, which are for fixtures only).

## Lessons carried from the spikes

Pin `@interop/did-method-webvh` exactly at 5.24.0 and pass `method: 'did:webvh:1.1'`; our own verifier reads the same serialised logs and accepts the library's logs, and the library accepts ours. The library's multihash text has no `z` prefix (Q-none-prefix). `encapsulate(pk, seed)` overwrites its seed argument, so a copy is passed; the installed ML-KEM accepts out-of-range public key coefficients, so `checkRecipientKey` range-checks them (13 item 4).

## Publishing status

The package is prepared for npm (`@membership-card-protocol/press-core` 0.0.1: `dist/` with declarations, `exports` for `.` and every module as a subpath such as `/subcard`, `files`, `publishConfig.access: public`) but **publishing is not wired up**: it is not in `scripts/publish-npm-package.sh`, `scripts/deploy-all.sh`, `deploy-pipeline.yml` or any workflow, and a test (`test/manifest.test.ts`) fails if it is added by accident. Nothing has been published and the npm trusted-publisher entry does not exist yet. See `plans/private-card-format/publishing-card-verifier-and-press-core.md`.
