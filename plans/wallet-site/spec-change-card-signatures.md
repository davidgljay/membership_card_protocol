# Spec change summary: verifying the signatures on card documents (G-SIG)

**Status:** approved by David and applied to the specs, 2026-12-11 (D24): `protocol-objects.md` §1, §1.0a, §1.0b; `card_verifier.md` §4.1 (`CardChainEvent.press_address`), §7.3 step 3d, §9; `card_validation.md` step 15d; `press.md` §5.1; both open-offer acceptance specs.

## The problem

`card_verifier.md` §7.3 step 3d says to verify "the issuer's ML-DSA-44 signature" on each card in the chain. Today the verifier checks no document signatures at all (G-SIG in `protocol-fixes.md`). Building that check turned up three gaps where the specs and the press don't give a verifier enough to check against.

1. **Open-offer cards can't be checked.** For a targeted offer, the card document's `issuer_signature` covers the offer's fields and `holder_signature` covers the offer plus `recipient_pubkey`, as `protocol-objects.md` §1 says. An open-offer card is different. The press copies the `OpenCardOffer` fields into the card, adds `ancestry_pubkeys` (which the issuer never signed), and stores `recipient_signature` (which signed the claim payload, not the card) as `holder_signature`. Neither signature verifies against the card document. **Every Early Adopter card is an open-offer card,** so a strict check would mark all of them unverified.
2. **The press's signing key can't be found.** `press_signature` is a bare signature. The document names its press only by `press_card`, which the press fills with the CID of its own press card document. Nothing on chain or in the document gives the verifier the press's ML-DSA-44 public key to check against. (A `LogEntry`'s `press_signature` does carry the key, but nothing ties that key to an authorized press either.)
3. **Step 3d's wording is ambiguous.** "Using `entry_pubkey`" reads as the ancestor's own key. The issuer of a card is its parent, so the key that checks a card's `issuer_signature` is that card's own `ancestry_pubkeys[0]`. This is how the press and wallet-sdk already check offers.

## Proposed change

1. **Open-offer cards carry their signed offer.** The press stores the verbatim `OpenCardOffer` (with its `issuer_signature`) and the claim's `recipient_signature` in the card document, as `open_offer` and `claim_signature`. A verifier checks the issuer's signature on the embedded offer, checks `claim_signature` with `recipient_pubkey`, and confirms the card's policy fields equal the offer's `proposed_fields`. Targeted cards are unchanged.
2. **The press key comes from chain.** Card documents gain `press_pubkey` (covered by `press_signature`). A verifier checks `keccak256(press_pubkey)` against `mldsa44_key_hash` in `PressAuthorizations[policy_address][press_address]`, where `press_address` comes from the `CardRegistered` or `CardHeadUpdated` event that wrote that object. `getCardEventLog` returns `press_address` alongside `cid` and `timestamp`. The same rule applies to a `LogEntry`'s embedded key. The `mldsa44_key_hash` is already registered by `AuthorizePress`.
3. **Step 3d is reworded.** For each card in the chain, including the start card: check `issuer_signature` with the card's own `ancestry_pubkeys[0]` (skipped only for a trusted root), `holder_signature` with its `recipient_pubkey`, and `press_signature` with the press key from (2). Any failure is a hard reject with `INVALID_CARD_SIGNATURE` and names the card and the signature.

## What it costs

- **Press:** stores two more fields on open-offer cards and `press_pubkey` on every card.
- **Verifier, both ports:** the signature checks, plus `press_address` in the event-log reader.
- **Dev data:** cards already on Sepolia fail the new check. That's acceptable, because dev is re-bootstrapped after the contract redeploy (1.7).
- **No contract change.**

## Not changed

- Scope attenuation (step 3e) stays as written. It's a separate G1 item.
- A press that has since been revoked still doesn't invalidate its old cards, because the authorization entry keeps the key hash.
