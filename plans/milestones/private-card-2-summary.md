# Private Card Format, Phase 2 summary: sub-cards and open offers

Design: `plans/private-card-format/design-subcards-open-offers.md` (revision 2). Spec writing only; no code, nothing committed.

## What the design is now

**Sub-cards.** A signed document plus a one-way hash-only registry entry (`active`, then `deregistered`, permanent). No DID, no blob, no directory in the primary card.
- Three signatures: the sub-card key proves possession, the app signs, the primary countersigns. Fresh key per registration; attestation bound to holder, nonce and keys.
- Deregistration by holder, sub-card key, or app (app only for `purpose: app` sub-cards, with the app card's current key, holder notified). Device sub-cards are holder-only (own key also allowed).
- `subcard_epoch` (u32, holder-only, never decreases) on the primary: a bump kills all older sub-cards and their past signatures.
- Freshness: press-signed `head_attestation`; a bare certificate is never proof of current state.
- Message delivery: primary-signed delivery manifest at the wallet service, behind a token derived from the card content key; senders check epoch, seq and registry state.
- Notice mailbox with three queues, no early deletion; card_issued notices carry the sealed envelope.
- App-certification branch is public-read through a committee-signed keyring list in the governance record; key changes there are forbidden. No registry exception.
- Wallet account id is separate from any card; one device binding per (device, card), created on first use.

**Open offers.** Signed core (no free text, goes in the card proof part) plus details (content part, deletable) inside an encrypted package opened by the link key. The public entry shows only existence, state, epoch, blob hash.
- Counters (`max`, `claims`, `expires`) are private to the single alpha press; a claim writes only the new card entry. No claim commitment, no jitter, no claim code.
- Fetch token bound to offer and press; junk requests are dropped before any rate counter.
- Atomic claim in one Durable Object transaction with re-read; idempotent retries; every entry and counter goes to the off-site journal; restore freezes counted offers until replay.
- Policy limits with fixed defaults; kill switch `allow_open_offers`.
- Rotation stops new claims only. Leaked-link readers keep read access to later issuer and policy versions until keys change. Issue offers from a role card. Cards never contain PII.

## What changed from the draft

- All 8 high review findings fixed (key possession, delivery endpoint, epoch visibility to senders, head attestation, claim code dropped, timing link reduced and disclosed, issuer envelope reachable, offer text out of the proof part).
- Medium and low findings fixed or listed as deferred (beta claim vote, beta shared count, domain-admin signature).
- Removed: `active_subcards`, `app.chain` keys in documents, public offer counters and claim entries, claim commitment and salt, claim code, log jitter, pair vote.
- Tests: kept 19-61, rewrote those that changed, added 62-84.

## Remaining open questions for the owner

1. How fast a newly certified app must be usable, which sets the committee signing cadence for the app keyring list (recommended: threshold-sign on demand in alpha).
2. Whether open offers must be issued from a role card (policy-enforced) or only recommended (recommended: recommend, with a wallet warning).

## Phase 4 notes (decide later)

- Beta shared offer count across presses without public per-claim entries.
- Beta claim voting (after modelling). Requirements: no place taken before full validation; one card has one version 0.

## Existing specs to change in Phase 4

`subcards.md`; `process_specs/subcard_creation_policy.md`; `protocol-objects.md` (§1.1, §2, §6, §7, §15, §16); `card_validation.md`; `card_verifier.md`; `message_routing.md`; `messaging_protocol.md` (§9-§11, envelope); `key_rotation.md`; `update_codes.md`; `open_offer_creation.md` and both acceptance specs; `card_offering_and_acceptance.md`; `card_protocol_spec.md`; `press_registry.md` (§5.2, §6.3, §7, §8.4, §9, §9.1, §11, §12); `private_card_format.md` (§9, §10.2, §11, §12); governance record spec (app keyring, defaults); `press.md`; `wallet.md`, `wallet_sdk.md`, `app_sdk.md`, `client_sdk.md`; `matrix_join_attestation_and_revocation.md`, `matrix_synapse_module.md`; `card_login.md`; `registry_contract.md` (not carried forward); Phase 0 wallet account id decision.
