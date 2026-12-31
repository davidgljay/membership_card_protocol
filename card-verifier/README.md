# card-verifier

Runtime-neutral TypeScript verifier for private card format 0.10 (plan step 6.1). It does not replace `membership_card_verifier`, which is untouched. Crypto comes from `press-core`. The package returns structured results and codes only, with no UX wording.

## Layout
- `src/interfaces.ts`: `RegistryReader`, `BlobReader`, `ContentKeySource`, `PressClient` and the wire types.
- `src/card.ts`: `CardVerifier.verifyCard` (V0 to V10 for cards), `verifyPolicyCard` (Stage 5a), `verifySubcardStatement`, `verifyLink`.
- `src/subcard.ts`, `src/presentation.ts`, `src/link.ts`, `src/trust.ts`, `src/policy.ts`, `src/memory.ts`, `src/types.ts`.
- `test/`: suites run against the press-service Node adapter in-process (`test/harness.ts`, reusing the press-service `World`).

## Run
`node_modules` is a symlink to `../press-service/node_modules`. Then `npm test` and `npm run typecheck`.

## Alpha rule
Stage 6 is not in alpha: `annotations` is always `[]`.

## Matrix rows
Done: 3, 7, 10, 11, 16 (verifier side), 20 to 23, 25, 26, 28, 37, 77, 82, 105 to 108, 114, 136, 137, 146, 192, 204 to 206, 213 to 215, 233, 250 to 252, plus the Stage 5 certificate and report checks and Stage 5a.
Deferred: 43, 139, 184 (link suspension, one-step following), 142, 188, 230 (independent witness timing), 147 (only min version and expiry), 216 (press refuses; `verifyProofPart` covers it), 271 (6.2 SDK adapter), `policy_party` link signers. Press-side rows belong to press-service.

## Spec questions
- The press-service has no sub-card head-attestation read and no card `entries` list; the harness signs sub-card heads itself.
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
