# Phase 0 milestone summary: spec review of the private card format

Inputs: [review-1-inventory](private-card-format/review-1-inventory.md) (spec conflicts), [review-2-internal](private-card-format/review-2-internal.md) (42 findings between the two new specs), [review-3-code-coupling](private-card-format/review-3-code-coupling.md) (15 packages), [review-4-edge-cases](private-card-format/review-4-edge-cases.md) (42 findings). Reviews were done by Sonnet agents from targeted reading and grep; some rows rest on grep hits and should be re-verified when the spec is edited.

## Verdict

The design holds together at the level of ideas, but it is not yet buildable. The specs disagree with each other on what is hashed, the certificate and governance record have no schema, the n=1 alpha mode is only sketched, and the repo's older specs and code still assume the public key opens the card. Nothing found blocks the approach itself. Several items need your decisions (list below). Phase 1 spikes (did:webvh, key-committing encryption) can start without them.

## Decision 3 answered: wallet and SDKs are NOT only behind the verifier and presses

- The card id is `keccak256(pubkey)`, computed locally everywhere (wallet-sdk 55 calls, verifier 37, press 34, wallet-service 12 plus ~459 uses of `card_hash`, app-sdk 13). It is also the wallet account id, keyring id and Matrix account id.
- Offers carry `ancestry_pubkeys` (app-sdk builds, wallet-sdk and press check).
- Policy documents are fetched straight from an IPFS gateway in wallet-sdk and wallet-service room discovery.
- Wallet-service reads sub-cards from chain and IPFS itself.
- The wallet keyring and backup format must now also hold each card's content key and DID, so wallet-sdk is a large change.
- Card key derivation (HKDF "card-content-v1") is duplicated in six places including a Python verifier and the Rust notary.

Proposed boundary (Phase 6): new `RegistryReader`, `BlobReader`, `ContentKeySource` interfaces in the verifier, plus a `PressClient` for writes, all returning structured results and codes (`CARD_UNREADABLE`, `KEY_STALE`, `CERT_STALE`), no UX.

## Highest-impact findings

**Spec contradictions to fix (Phase 4, no decision needed):**
1. The registry key is "hash of the DID" in some places and "hash of the DID's identifier" in others; the byte form is unspecified.
2. `blob` is the whole encrypted card in §4.1 but only the proof part in §4.2. As written, deleting content breaks the hash check, so test 6 cannot pass.
3. No schema exists for the press certificate, the governance record needs an algorithm field, and hash algorithms are mixed (SHA3-256, SHA-256).
4. With one press, "second reader" is empty; alpha needs an explicit rule, and the alpha certificate must match the beta commit message so verifiers do not change. n=2..5 with f=0 is less available than n=1.
5. Revocation (§7.2) has the press build and encrypt the revoked version, contradicting "encrypted on the updater's device". Test 8 is not guaranteed as written.
6. The key commitment must sit outside the plaintext and be covered by the blob hash, and must apply to both card parts and every key envelope.
7. Cards carry a press signature today; the new certificate replaces it.
8. Sub-card approvals and open-offer claims link objects publicly, contradicting test 1.
9. Time: the certificate needs a time field; `deadline_block`, notary close time and chain-based effective dates have no replacement; median of an even number of readings is undefined.
10. Smaller: version number mismatch (press_registry v0.3 vs "0.2" cited), wrong cross-references, three names for the reader presses.

**Design gaps:** card creation needs a three-step issuer/holder exchange; update frequency of alpha press is full surveillance of verifications (state it to communities); restoring a lost press from holders allows rolling back a revocation; re-certification at beta is best done as one cut-over statement over the alpha log head.

## Decisions needed from David (CP-A), with my recommendation

| # | Question | Recommendation |
|---|---|---|
| 1 | Which of these are in alpha: card login, DNS domains, the notary, login-service cards? They all read chain state the new specs do not cover. Domains were deferred to later. | Decide per item. Card login needs domains (or a stop-gap: committee-signed domain bindings in the governance record). Notary frozen for alpha unless a community needs derived cards. |
| 2 | Can a revoked card ever become active again? (§7.1 says every later version stays revoked; `update_codes.md` has `supersedes`.) | No. |
| 3 | May a press keep a content key to execute a pending revocation order? Touches §1.1 ("presses discard"). | No. Instead the issuer-sealed copy of any new key must be in the same certified entry, and readers check it opens the new blob. |
| 4 | Key changes: seal the new key to holder and issuer only (not under the old key), and treat a community key change that excludes people differently from a routine one? | Seal to designated parties only. Two kinds of change. |
| 5 | Register a neutral DID host domain now, used from the first card. | Yes. Otherwise every alpha DID embeds the press hostname for good. |
| 6 | Sealing algorithm for content keys (harvest-now-decrypt-later applies to keys on relays). | ML-KEM-768 + X25519 hybrid HPKE. |
| 7 | With did:webvh pre-rotation, issuer-initiated recovery cannot rotate the DID. Is it acceptable that recovery issues a new DID? | Yes. |
| 8 | If the Ed25519 fallback is used for the DID update key, DID control is classical-only. Acceptable for alpha with a plan to move to ML-DSA? | Yes. |
| 9 | Sub-card model: document travels with the signer and the registry holds only a hash-only entry (active/deregistered), instead of a press-hosted private document. Drop the `active_subcards` directory inside the primary card (it makes every app install a tied update). | Yes to both. |
| 10 | Open-offer links carry an ancestor key bundle, so the link discloses the community policy and issuer card to anyone holding it. Acceptable? | Yes; communities needing secrecy use targeted offers. |
| 11 | Require the fetch token (§11.1)? | Yes. |
| 12 | Stapled certificates with a max-age, to reduce the press seeing every verification? | Offer as an option, not required. |
| 13 | Alpha backups: back up the encrypted store only and replay deletion orders on restore. Who holds the alpha committee key and a second copy? | Yes to the backup rule. Committee key: you, plus one offline backup. |
| 14 | Is the card id used by wallet-service and wallets to equal the hashed DID identifier? | Yes (one id everywhere). |
| 15 | Deletion cannot be blocked when other cards depend on a policy version (presses cannot see dependents). Accept "warn only"? | Yes. |

## Decisions recorded 2026-12-30 (David)

- Q1: alpha login uses a stop-gap whitelist of domains, signed by the committee and listed in the governance record. No DNS registry port in alpha.
- Q2: revoked cards never reactivate, but a revoked card may point to a new active card.
- Q3: accepted. Presses never keep content keys; the issuer-sealed copy of a new key sits in the same certified entry.
- Q4: accepted. New keys are sealed to designated parties only; exclusion re-keys differ from routine ones.
- Q5: DID host is `did.membershipcard.io` for now. DIDs are created portable so the host can be transferred later (domain transfer to a neutral holder before beta is the plan; `mcard.id` and a generic TLD were considered and not chosen). Verifiers must never depend on the host.

- Q6-Q14: accepted as recommended (ML-KEM-768 + X25519 hybrid sealing; recovery issues a new DID; Ed25519 update-key fallback acceptable for alpha; sub-card documents travel with the signer with a hash-only registry entry and no `active_subcards` directory; open-offer links carry ancestor keys; fetch token required; stapled certificates optional with max-age; encrypted-store-only backups replaying deletion orders, committee key held by David plus one offline copy; card id = hashed DID identifier everywhere).
- Q15 (+ new rule): **the latest version of a card can never be deleted**; to remove harmful content, publish a clean new version, then delete older ones. This keeps deletion from standing in for revocation. Deleting an old policy version is allowed with a warning (dependents count where the community knows); cards issued under it are then checked by signatures, chain and the issuance-time certificate, accepting a small trust gap.

All 15 Phase 0 decisions are made (CP-A closed 2026-12-30).

## Gaps to carry into later phases

- Phase 1 must also test: ML-KEM sealing library choice, certificate and governance schemas, and the n=1 certificate matching the beta format.
- The Python verifier and Rust notary twins: decide whether they are kept for alpha (part of decision 1).
- Press today is Nitro on Cloudflare with a KV binding; the Durable Object press is a new adapter.
- `deadline_block` does not appear in current source; sequence numbers and gas code in the press are deleted.

## Next step

After your answers, Phase 1 (risk spikes) and Phase 2 (sub-card and open-offer design) can start. Phase 2 will use your answers 9 and 10.
