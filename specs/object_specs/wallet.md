# Wallet Service — Service Spec

**Version:** 0.3 (draft)
**Date:** 2026-07-04 (amended 2026-12-31)
**Status:** Draft — describes the wallet service as implemented (`wallet-service/`, all six build phases complete). Production deployment remains blocked on an independent security review (`wallet-service/docs/security-review-cp3.md`); this spec describes current code behavior regardless of that gate.
**Source of truth:** Every claim in this document traces to `wallet-service/server/` or `wallet-service/src/` as of the review underlying `plans/wallet-service/spec-phase1-*.md`, cross-checked against the process specs it implements (`plans/wallet-service/spec-discrepancies.md`). Where the build plans (`plans/wallet-service/strategic-plan.md`, `implementation-plan.md`) described an earlier design the code has since moved past, this spec describes the current behavior only.

> **Revised 2026-12-31 (version 0.3; was 0.2).** David chose the backup slot: §4.1 states that the service holds no account linking cards. Account-scoped sections use `wallet_id` and the account key. Padding, timing and per-card-authentication rules added. Code still uses the old names (Phase 6.2).

> **Revised 2026-12-31 (Phase 4.1, version 0.2; was 0.1).** Wallet account id is a random `wallet_id`, separate from any card; sub-card, keyring and open-offer sections point to the new design; card hash is the hash of the DID identifier.

**Changelog (1.10 seventh security review, 2026-12-14, approved by David):** A reviewer showed that two synced passkeys a thief holds could each cancel the other's `backup_removal`: the service refused only the asserting backup's *own* removal, nothing made a `cancel_credential` unique per account, and the lookup by credential took the oldest match. §7.12: `POST /security-actions/{id}/cancel` on a `backup_removal` is accepted **only** with the primary card key signature together with the session of an active device of the account; any backup-factor assertion is `403` (message prefix `backup_removal_needs_primary_key`), checked right after the assertion is verified and before the action's status is answered. The other kinds are unchanged. §7.4: `POST /accounts/{card_hash}/backups` with a `cancel_credential` whose `webauthn_credential_id` is already on a live backup registration of the account, or on its pending `backup_add`, is `409` (message prefix `cancel_credential_taken`), on the immediate and the delayed path, under a lock per (account, credential); an identical retry under a chosen `backup_id` still gets its original success first. A `backup_add` whose credential became a live registration's before it falls due is marked `failed` (`failure_reason` prefix `cancel_credential_taken`) and registers nothing. Data model: migration `1772402300000_cancel-credential-unique` flags newer live registrations that share a credential with an older one of the same account (`cancel_credential` cleared, `needs_reregistration`), cancels duplicate pending adds (`cancelled_by: duplicate_cancel_credential`), and adds partial unique indexes `backup_registrations_cancel_credential_key` (`holder_id`, credential id; live rows) and `pending_security_actions_backup_add_cancel_credential_key` (`holder_id`, credential id; pending `backup_add`s). Implemented in `wallet-service/` and `wallet-sdk/`.

**Changelog (oblivious fetch on Workers) (2026-12-15, approved by David: Workers deployment):** §7.9 `GET /fetch` also runs on Cloudflare Workers. There the address check is best-effort (A and AAAA checked over DNS-over-HTTPS before the fetch, not pinned; one attempt), the deployment's own domains are refused (new `FETCH_REFUSED_HOST`, `FETCH_BLOCKED_DOMAINS`), and the residual is stated. `FETCH_UNAVAILABLE` now only means a runtime that is neither Node nor Workers. Implemented in `wallet-service/src/oblivious-fetch/workers-transport.ts`.

**Changelog (oblivious fetch) (2026-12-15, approved by David; plans/wallet-site/spec-change-oblivious-fetch.md):** §7.9: new gateway-only `GET /fetch`. Through the OHTTP gateway, the service fetches a login site's `request_uri` or `/.well-known/membership-login` for a wallet (`https`, port 443, DNS names, public addresses only, pinned to the checked address, no redirects, 5 s, 256 KiB, JSON only, per-host and global limits) and answers `{ status, content_type, body }` or a `FETCH_*` code. It has no plaintext route. Implemented in `wallet-service/src/oblivious-fetch/`. (security review fixes) DNS through a resolver cancelled at the deadline; at most `FETCH_MAX_CONCURRENT` fetches in flight (new `FETCH_BUSY`); per-host limit checked first and a separate `FETCH_RATE_LIMIT_FAILURES` budget for fetches refused before any connect; bounded limiter memory; empty host labels refused; the next checked address tried on a connect failure; residual limits stated.

**Changelog (key-config CORS, 2026-12-15, approved by David):** §7.9: `GET /ohttp/key-config` answers browsers from the origins in `OHTTP_CORS_ORIGINS` (exact-origin allowlist, `GET` and its `OPTIONS` preflight only, no credentials). No other route has CORS.

**Changelog (OHTTP gateway login routes, 2026-12-15, bug fix found by the 0.1 runtime spike):** §7.1, §7.12: `POST /auth/passkey/challenge`, `POST /auth/passkey/login` and `GET /accounts/{card_hash}/service-secret` are also reachable through the OHTTP gateway (same limits), so a browser wallet that reaches this service only through the relay can log in and unlock; the gateway had answered `404` for them.

**Changelog (1.10 fifth security review, 2026-12-14, approved by David as drafted):** A recovery does not change the primary card key, and a thief keeps the old synced passkey, so after the holder recovered he could still cancel the holder's removal of that passkey and hold it back by starting recoveries with it (`plans/wallet-site/spec-change-1.10-review5.md`). §7.12: `POST /security-actions/{id}/cancel` with a primary card key signature also needs `Authorization: Bearer` with the session of an active device of the account (`401` otherwise, checked before the signature, so a refused call spends no challenge); a backup factor's assertion still needs none, but a backup never cancels its own `backup_removal` (`403`). `DELETE /accounts/{card_hash}/backups/{backup_id}`: a pending recovery holds back the removal (`409`, and a due removal waits) only for a `yubikey` backup; removing a `synced_passkey` or `paper` backup cancels its pending recovery. `DELETE …/devices/{device_id}` with `reverse`: a device added by a recovery (`added_via_recovery_id`) is weighed as that recovery's backup, so the synced passkey can't reverse a device a YubiKey recovery added (`403`). §7.4: new `GET /accounts/{card_hash}/recoveries` (an active device's session) lists the account's open recoveries. `POST /accounts/{card_hash}/backups` with `yubikey`: the client now chooses `backup_id` and writes it into the YubiKey credential's user handle (`wallet_backup_and_recovery.md §Recovery Ids`); no service change. Also documented, code-only fixes of the same review: a delayed action whose effect raises is marked `failed` (`failed_at`, `failure_reason`) and stalls nothing else; at most one live `backup_add` holds a `backup_id`; an identical retry of a registration under a chosen `backup_id` gets the original success, not `409` (migrations `1772402100000_backup-id-unique-and-action-failures`, `1772402200000_flag-queued-mac-paper-adds`). No schema change for the spec change itself. Implemented in `wallet-service/` and `wallet-sdk/`.

**Changelog (1.10 fourth security review, 2026-12-14, approved by David as drafted):** A thief who can unlock the setup phone also holds the synced passkey, so he could start a recovery with it, approve it early from the same phone and rotate, evicting every other device, then cancel the holder's YubiKey recovery with the synced passkey (`plans/wallet-site/spec-change-1.10-review4.md`). §7.3: a rotation needs a released recovery that was **not approved early**; one with `approved_at` set is `403`, message prefix `recovery_approved_early`, even after its 72 hours. §7.12: an early-approved recovery instead adds its recovering device: `POST /accounts/{card_hash}/devices` takes `recovery_id` (signed action `recovery-device-register`, §6.1), spends the recovery, adds the device `active` with no wrapper, notifies every channel and returns a session; the device then installs its own wrapper with a keyring-only-blob `PUT` (`rotate_service_secret: false`). Nothing else changes. §7.4: `GET /recovery/{id}/release` returns `approved_early`. `POST /recovery/{id}/cancel`, device `restore` and `reverse`: the synced passkey never overrides a YubiKey (it can't cancel a YubiKey recovery, restore a device whose suspension a YubiKey restore caused, or reverse a device a YubiKey restored; `403`). The 3-a-day recovery limit counts per (`card_hash`, `backup_id`), and a same-device retry of a running recovery uses no slot. `POST /accounts/{card_hash}/backups` takes an optional client-chosen `backup_id` (lowercase UUID; `409` if taken), so the synced passkey's user handle and the paper sheet can carry it (`wallet_backup_and_recovery.md §Recovery Ids`; OQ-WALLET-9 resolved without a lookup route). `paper_verifier` is an Ed25519 public key and `paper_proof` an Ed25519 signature (verified with `@noble/curves`, which also runs under workerd). Data model: migration `1772402000000_review4-early-approval-and-paper-ed25519` adds `holder_devices.added_via_recovery_id` and flags every live paper backup `needs_reregistration` (its verifier was a MAC key). Implemented in `wallet-service/` and `wallet-sdk/`.

**Changelog (account-creation rate limit configurable, 2026-12-13):** §7.2: the per-IP limit shared by `POST /accounts/challenge` and `POST /accounts` is read from configuration `ACCOUNT_CREATION_RATE_LIMIT` (default 5, unchanged in production). The integration test stack sets it to 1000, because every harness there reaches the service from one address (the OHTTP relay or the host's port mapping) and the default ran out mid-run, so account creations got `429`. `TRUSTED_RELAY_IPS` could not separate those clients: oblivious transport hides their addresses by design. Implemented in `wallet-service/src/config.ts`.

**Changelog (1.10 third security review, 2026-12-13, approved by David as drafted):** A third review showed that a thief holding the primary card key and a session could start a "recovery" of the holder's own YubiKey backup without the YubiKey, approve or wait it out, and rotate, evicting the holder; and that strangers or stuck windows could block a real recovery (`plans/wallet-site/spec-change-1.10-review3.md`). §7.4: `POST /accounts/{card_hash}/recovery` needs proof of the backup factor, bound to `{card_hash, backup_id, recovering webauthn_credential_id}` through a `security-challenge` of the new kind `recovery` (§7.12): for `synced_passkey` and `yubikey` a WebAuthn assertion by the backup's own registered credential (`cancel_credential`), verified against its stored public key and signature counter; for `paper` an HMAC under `recovery_mac_key`, a key the client derives from the paper secret and registers as `paper_verifier` (`wallet_backup_and_recovery.md §Byte Formats`, Paper recovery proof). Without a valid proof: `401` (message prefix `backup_proof_rejected`) and no window. The one route now takes all three backup types; the separate `POST /recovery/passkey/challenge`, `POST /recovery/passkey` and `POST /recovery/paper` (D19, D20), never implemented, are withdrawn, and finding an account from the passkey locator or paper code alone is deferred (OQ-WALLET-9). Only calls with a valid proof count toward the 3-a-day limit; failed calls are limited separately, 20 per `card_hash` per hour, and never block a valid one. A pending window past its 72 hours counts as ended for every check; a new initiation with a fresh proof replaces every pending window of that backup (the old ones are cancelled, the 72 hours restart, every channel is told: `recovery_replaced`), so the `409` for "a window is already pending" is gone; `409` (prefix `recovering_credential_conflict`) remains for a recovering credential that belongs elsewhere. `POST /accounts/{card_hash}/backups`: a `synced_passkey` or `yubikey` backup needs its `cancel_credential` (it proves the backup at recovery); a `paper` backup needs `paper_verifier` and has none. §7.3: a rotation cancels every other pending recovery window of the account in its own transaction and notifies every channel (`recovery_cancelled`). Data model: migration `1772401800000_recovery-backup-proof` adds `backup_registrations.paper_verifier` and allows type `paper`. Implemented in `wallet-service/` and `wallet-sdk/`.

**Changelog (1.10 second security review, 2026-12-13, approved by David as drafted):** A second review found four ways a thief holding one unlocked device could still get around the step 1.10 protections (`plans/wallet-site/spec-change-1.10-review2.md`). §7.4: `POST /accounts/{card_hash}/recovery` takes the recovering device's `webauthn_credential_id` and `webauthn_public_key` and records them on the window (`recovery_windows.recovering_credential_id`, `recovering_public_key`); a repeat from the same credential returns the same window; the route is reachable through oblivious transport. §7.3: a rotation must name a `device` (`400` without), and it must be the recovery's recording device (`403` otherwise). A rotation cancels every pending security action of every kind, not only device adds and removals, and removes every other device. A keyring-only `PUT` (`rotate_service_secret: false`, no `device`) needs a device session and notifies every channel (`keyring_replaced`); device wrappers are kept, and the line saying they were cleared is corrected. The service never tells peers to delete a keyring that a live backup registration, or a pending `backup_add`, still references. §7.12: `security-challenge` challenges are stateless (HMAC-bound, 5 minutes, single use at assertion time) and issued without a rate limit; only failed backup-factor assertions are counted, 20 per `card_hash` per hour (`429` after), and a valid assertion is never refused. `X-Forwarded-For` is trusted only from peers in `TRUSTED_RELAY_IPS` (§7.9). A recovery window that expired without being released no longer blocks removing its backup. The stale mailbox read proof `401` carries `server_time`. Data model: migration `1772401700000_recovery-device-binding` adds the two `recovery_windows` columns and `spent_security_challenges`. Implemented in `wallet-service/` and `wallet-sdk/`.

**Changelog (spec change 1.10, mailbox read proof and expected keyring, 2026-12-13):** §7.12: the transfer mailbox is no longer single-read. `PUT /transfer/{id}/payload` also takes `mailbox_read_key` (32 bytes, HKDF of `transfer_secret`; the service never sees the secret), stored in `transfer_sessions.mailbox_read_key` (migration `1772401500000_mailbox-read-proof`). Every `GET /transfer/{id}/payload` must carry `Authorization: TransferRead <issued_at>.<mac>` (`wallet_backup_and_recovery.md §Byte Formats`, Mailbox read proof). A read no longer deletes the blob: it is deleted when the target registers, or when the transfer expires or is cancelled. Failed proofs are rate-limited per hashed IP and per transfer (429), and a valid proof is never refused. §7.3: `PUT /accounts/{card_hash}/keyring` requires `expected_keyring_id` in its signed body and answers `409 stale_keyring` unless it names the account's current keyring, checked under a row lock in the same transaction, so of concurrent PUTs only one succeeds. §7.2, §7.3, §7.4: the current `keyring_id` is returned by `POST /auth/passkey/login`, `GET /accounts/{card_hash}/service-secret` and `GET /recovery/{id}/release` (`current_keyring_id`).

**Changelog (step 1.10 security fixes, 2026-12-13, approved by David at Checkpoint B):** Two endpoints let a thief holding one unlocked device undo the v0.5 protections, and the spec allowed it. §7.3: `PUT /accounts/{card_hash}/keyring` signs its whole body as a signed action (purpose `keyring-update`); `rotate_service_secret: true` needs the `recovery_id` of a released or approved recovery of this account, usable once, and notifies every channel; `rotate_service_secret: false` with a `device` object is accepted only from that device's own session; a removed device is never revived. §7.4: after the wallet's first setup, `POST /accounts/{card_hash}/backups` is a 72-hour delayed security action (`backup_add`) signed by the primary card key; a backup that started a pending recovery cannot be removed until that recovery ends. §7.12: `security-challenge` is limited per client IP, with a higher ceiling per card; a backup factor names its action (`reverse` or `restore`), bound to its challenge; a device added in the last 7 days can be reversed while suspended. §6.1 pins the signed-action bytes. Data model: `pending_security_actions.kind` gains `backup_add`, `recovery_windows` gains `rotation_used_at` (migration `1772401400000_security-review-1-10`). Implemented in `wallet-service/` and `wallet-sdk/`.

**Changelog (multi-device and transfer, 2026-12-11):** Added proposed `POST /recovery/{recovery_id}/approve` (§7.4), §7.12 Devices and Transfer (multi-device data model, transfer windows, delayed security actions, backup-factor cancel credentials), and OQ-WALLET-8, for `wallet_backup_and_recovery.md` v0.5. Nothing in this changelog entry is implemented yet.

**Changelog (2026-12-07, wallet v1 D22):** `master` identifiers renamed to `primary` (for example `master_card_address` → `primary_card_address`). See `plans/wallet-site/spec-change-primary-rename.md`.

**Changelog (2026-12-06, wallet v1 D20):** Paper backup: `backup_registrations.type` gains `paper` and the table gains `initiation_proof_hash`; §7.4 gains `POST /recovery/paper`; `POST /accounts/{card_hash}/recovery` refuses paper backups. **Specified ahead of the code.**

**Changelog (2026-12-06, wallet v1 D19):** Passkey recovery is found and started by the synced passkey's account locator (`wallet_backup_and_recovery.md §Account Locator`). §7.4 gains `POST /recovery/passkey/challenge` and `POST /recovery/passkey`; `synced_passkey` backups can no longer be recovered through `POST /accounts/{card_hash}/recovery`. `backup_registrations` gains `account_tag` and the passkey credential; `auth_challenges` gains purpose `passkey_recovery`. **Specified ahead of the code:** these are not yet implemented in `wallet-service/`.

**Changelog (2026-12-06, wallet v1 D18):** OQ-WALLET-6 closed: the press hosts open offers and claim links go through the login router. §1's open scope note replaced.

**Changelog (2026-11-11, notaries):** OQ-WALLET-6 notes that notary job announcements are hosted by the notary host (`object_specs/notary_host.md`), not the wallet service. Open-offer hosting remains open.

**Changelog (spec-consistency Phase 1):** Fixes #11–#13, #15, #29 — added §7.10 Matrix endpoints, `matrix_credentials` data model row, OQ-WALLET-6/7, and corrected the retired `client-sdk` reference to `app-sdk`. See `plans/spec-consistency/inconsistencies/phase-1-consolidated-fixes.md`.

**Changelog (spec-consistency Phase 3, Tier 3 item (g)):** §7.10's `POST /matrix/rooms` description now documents the load-bearing `m.room.join_rules: "public"` state event — omitted before this correction, though already present and tested in code. See `plans/spec-consistency/inconsistencies/phase-3-consolidated-fixes.md`.

**Changelog (spec-consistency Phase 2):** Fix #52 — added §6.5.1 documenting cardholder-signature verification (including sub-card-chain resolution) for `card_migration`-type `CardBindingAnnouncement`s, and updated §7.5's `POST /bindings/announce` description to cite it. See `plans/spec-consistency/inconsistencies/phase-2-consolidated-fixes.md`.

**Changelog (spec-consistency Phase 3, 2026-07-16):** Corrected Fix #52 — David confirmed migration is a primary-card-key-only operation; the code (`wallet-service/src/federation/binding.ts`) never implemented the sub-card-chain path described in old §6.5.1, and that allowance should not have been added to the spec. Folded §6.5.1 back into §6.5 (now "Peer wallet-service and cardholder signatures") describing only the direct primary-card-key check for the `cardholder` signer, and updated §7.5's cross-reference accordingly. See `plans/spec-consistency/inconsistencies/phase-3-consolidated-fixes.md` Tier 3 item (j).

**Changelog (spec-consistency Phase 3, Tier 1 items 9–10):** §7.10 gains documentation for two already-implemented, previously-undocumented Matrix endpoints (`POST /matrix/token`, `PUT /matrix/transactions/{txnId}`); §5's migration count corrected from "8" to "10" (two Matrix migrations were added in Phase 1 but the count was never updated). See `plans/spec-consistency/inconsistencies/phase-3-consolidated-fixes.md`.


**Amended 2026-12-11 (holder details, specified — not yet implemented):** §5 gains `details_blobs` and `photo_blobs`; §7.11 adds details-profile backup and photo-blob endpoints; §4 notes what they reveal. See `specs/holder_details.md`. Unlike the rest of this document, these sections describe intended behavior, not current code.

---

## Table of Contents

1. [Overview](#1-overview)
2. [Relationship to Existing Specs](#2-relationship-to-existing-specs)
3. [Actors](#3-actors)
4. [Privacy Properties](#4-privacy-properties)
5. [Data Model](#5-data-model)
6. [Authentication](#6-authentication)
7. [Endpoints](#7-endpoints)
   - 7.1 [Health](#71-health)
   - 7.2 [Account Creation and Login](#72-account-creation-and-login)
   - 7.3 [Keyring and Service Secret](#73-keyring-and-service-secret)
   - 7.4 [Backup Registration and Recovery](#74-backup-registration-and-recovery)
   - 7.5 [Federation and Routing](#75-federation-and-routing)
   - 7.6 [Message Routing](#76-message-routing)
   - 7.7 [Sub-card and UUID Lifecycle](#77-sub-card-and-uuid-lifecycle)
   - 7.8 [Admin](#78-admin)
   - 7.9 [Oblivious Transport (OHTTP)](#79-oblivious-transport-ohttp)
   - 7.10 [Matrix](#710-matrix)
   - 7.11 [Holder Details](#711-holder-details)
   - 7.12 [Devices and Transfer (Proposed)](#712-devices-and-transfer-proposed)
8. [Error Codes](#8-error-codes)
9. [Open Questions](#9-open-questions)

---

## 1. Overview

The wallet service is the always-online server component a card holder's client relies on for keyring custody, recovery infrastructure, and message routing. It plays two roles defined in `process_specs/wallet_backup_and_recovery.md`:

- **Primary service** — holds each holder's `service_secret` (one half of the keyring decryption key: `decryption_key = KDF(device_passkey_output, service_secret)`), stores a replica of the holder's encrypted keyring blob keyed by `keyring_id = keccak256(encrypted_blob)`, and never sees wallet plaintext or the full decryption key. The keyring blob is stored using traditional, deletable storage — not IPFS (`ARCHITECTURE.md` ADR-009-AMEND) — and is broadcast to every other wallet service in the federation; every instance holds replicas for holders across the whole federation, not just its own.
- **Backup service** — stores wrapped decryption-key blobs (synced-passkey and/or YubiKey variants), manages the 72-hour recovery cancellation window, dispatches notifications across all configured channels, and releases key material after the window expires without a valid cancellation.

On top of keyring custody, the wallet service is the terminus for inbound message routing: it receives per-sub-card routing envelopes from peer wallet services, queues them, hands them to the relay for device delivery, and manages the UUID pools that make that delivery possible. It never decrypts message content, and — since `message_routing.md` v0.4 — never holds any key material capable of transforming ciphertext at all (the prior UMBRAL proxy re-encryption design was replaced by sender-side per-sub-card encryption before this service was built).

The wallet service also runs an OHTTP gateway (`specs/process_specs/oblivious_transport.md`) that lets a device reach any of the endpoints below without exposing its IP address to this service, by routing an HPKE-encapsulated request through the relay.

**What this service does not do:** card offer construction, press communication (the app-sdk talks to a press directly), chain verification at the routing layer, or relay service functions (message buffering, push delivery — that's `specs/object_specs/relay.md`, a separate service). On-device card operations (signing, key generation) stay on-device.

**Deployment model:** built on the [Nitro](https://nitro.unjs.io) server framework, one codebase targeting `cloudflare-module` (default), `node-server`, and `aws-lambda` presets. It is a stateless HTTP API plus one scheduled sweep task family (notification retries, nonce/UUID pruning) — see `wallet-service/docs/operations.md` for the operator-facing deployment reference this spec does not duplicate.

**Open-offer hosting is not a wallet-service function.** The press hosts open offers and the login router routes claim links (OQ-WALLET-6, closed 2026-12-06). Inbound targeted-offer delivery and the SCIP/audit-record delivery `card_offering_and_acceptance.md` steps 23–24 describe are ordinary encrypted messages over the generic `POST /messages` routing path (§7.6).

---

## 2. Relationship to Existing Specs

| Spec | Relationship |
|---|---|
| `specs/process_specs/wallet_backup_and_recovery.md` | Process-level spec for keyring custody, backup registration, and the two recovery flows (synced passkey, YubiKey) this service implements as the primary + backup service roles. |
| `specs/process_specs/message_routing.md` | Defines the routing envelope, the Wallet Service Registry (peer list, binding announcements, conflict resolution, startup sync), and delivery/retransmission behavior this service implements on the receiving side. |
| `specs/process_specs/notification_relay.md` | UUID pool lifecycle, sub-card registration/deregistration signed-envelope requirements, and the wallet-relay delivery/clearance contract this service implements on the wallet side. |
| `specs/process_specs/open_offer_acceptance_new_wallet.md` | New-holder wallet creation flow; this service's `POST /accounts` is the account-creation step in that flow. |
| `specs/process_specs/open_offer_acceptance_existing_wallet.md` | Existing-holder keyring update flow; this service's WebAuthn passkey login and `PUT /accounts/{card_hash}/keyring` implement its Step 6. |
| `specs/process_specs/card_migration.md` | Dual-signature migration protocol; this service implements the routing-table side (`POST /bindings/announce`, `410 Gone` handling) but not client-side migration initiation. **§6's "old wallet service" behavior on receiving a migration announcement (forwarding queued messages to the new wallet service, removing the card from its local store) is not confirmed as implemented — see OQ-WALLET-7.** |
| `specs/process_specs/subcard_creation_policy.md` | Defines on-chain sub-card revocation (`SubCardEntry.active`), which this service's sub-card UUID registration/deregistration endpoints deliberately do not consult (§6, §7.7). |
| `specs/subcards.md` | §Step 5 defines the on-chain-registry → IPFS → `recipient_pubkey` resolution chain this service's sub-card signed-envelope verification depends on. |
| `specs/process_specs/oblivious_transport.md` | Defines the OHTTP envelope, key-configuration discovery, and relay-forwarding protocol this service's `/ohttp/*` endpoints implement on the destination side. |
| `specs/object_specs/relay.md` | The relay this service calls (`POST /deliver/{uuid}`) and receives clearance calls from (`DELETE /messages/{uuid}`). Not a bridge or WebSocket peer — all communication is HTTPS in both directions. |
| `specs/messaging_protocol.md` | Defines `SignedMessageEnvelope`, encrypted end-to-end inside the routing envelope's opaque payload. |
| `specs/ARCHITECTURE.md` | ADR-009-AMEND (keyring storage, no IPFS); ADR-007 (transport, OHTTP precedent); the Wallet Service Registry and message-server design this service is the concrete implementation of. |
| `specs/object_specs/matrix_room.md` | Defines the room predicate document and the `POST /matrix/rooms` room-creation request/response shape this service implements (§7.10). |
| `specs/object_specs/matrix_synapse_module.md` | The Synapse policy module this service's Matrix subsystem provisions credentials and configuration for (§5 `matrix_credentials`); the module itself is not part of this service's own request-handling code. |
| `specs/object_specs/matrix_encryption.md` | Defines shadow-account derivation (`deriveMatrixUserId`) and sender-binding verification; this service provisions the shadow Matrix account (via the Application Service bridge) at room-creation/first-use time as described there. |
| `specs/process_specs/room_discovery.md` | Defines the room index (`GET /matrix/room-index`) and server-hosted discovery (`POST /matrix/discover-rooms`) this service implements (§7.10), plus the client-side discovery path that consumes the same index. |
| `specs/process_specs/matrix_join_attestation_and_revocation.md` | Defines the join-attestation and revocation flow the Synapse policy module implements; this service's only role in that flow is the one-time shadow-account provisioning and room creation, not join/post authorization, which never queries this service. |

---

## 3. Actors

| Actor | Role |
|---|---|
| **Holder device** | Card holder's client. Creates accounts, retrieves `service_secret`, registers backups, initiates/cancels recovery, registers UUID pools per sub-card. |
| **Peer wallet service** | Another operator's wallet-service instance. Exchanges binding announcements, keyring blob replicas, and routed messages over HTTPS. |
| **Relay** | Receives `POST /deliver/{uuid}` calls from this service; sends `DELETE /messages/{uuid}` clearance calls back. Never opens a persistent connection to this service. |
| **Operator (admin)** | Holds `ADMIN_API_KEY`. Reads aggregate operational state via `/admin/*` — never plaintext key material or device-correlating data. |
| **Notification providers** | Email (SendGrid-compatible), SMS (Twilio-compatible), webhook, secondary contact — dispatched to during recovery initiation/cancellation. |

---

## 4. Privacy Properties

The wallet service must not be able to determine which cards are held on which devices. This is an architectural invariant (not best-effort), enforced by a combination of design and (for two routes) an automated test:

| Party | Knows | Does not know |
|---|---|---|
| Wallet service | `wallet_id` (a random slot id with its account key, device passkeys, recovery backups and their notification channels, and the keyring ciphertext), and, separately, per-card `card_hash`, `subcard_hash`, UUID(s) currently in each sub-card's pool, `keyring_id`, `service_secret` (envelope-encrypted at rest) | Device identity, push token, device credential, IP address of any device-facing request, which `subcard_hash`es belong to the same physical device |

Concretely:

- No log, metric, trace, database record, or admin endpoint may link a `device_key`, IP address, or session to a `card_hash` or `subcard_hash`. (There is no `device_key` concept at this layer at all — it was removed from the routing model in `message_routing.md` v0.3.)
- Device-facing I/O (inbound messages, UUID registration/deregistration) is not logged at the request/response level — only outcome events, stripped of network identifiers.
- `subcard_hash` is visible in the routing header (`message_routing.md v0.4 §What Wallet Services Observe` — a deliberate trade from removing UMBRAL re-encryption) but remains opaque and is never correlated to a device, IP, or session.
- `test/audit-log-schema.test.ts` statically enforces the no-IP/no-raw-body/no-subcard-hash-interpolation rules against files under `server/routes/messages/` and `server/routes/cards/`. **Known gap:** as of this review, the actual `console.info` calls for message receipt and sub-card UUID registration/deregistration live in `src/routes/messages-create.ts`, `src/routes/subcard-uuid-registration.ts`, and `src/routes/subcard-deregistration.ts` — outside the test's scanned directories. Manual review of all three confirms they log only `card_hash` and aggregate counts, never `subcard_hash`, IP, or session data — so the invariant currently holds, but the automated enforcement no longer covers where the logging code actually lives. Recommend extending the test's scan roots to include `src/routes/`.
- **Holder details (specified, not yet implemented — §7.11).** The service stores the holder's details profiles only as ciphertext under the keyring's `decryption_key`, and photo blobs only as ciphertext whose keys it never receives. Photo blob IDs are random and MUST NOT encode or be derivable from any `card_hash`, so a photo URL seen by a recipient can't be linked to the holder's other cards. Photo fetches are not logged against a requester. They still reveal to the service roughly when a photo is viewed, which is why clients fetch through OHTTP (§7.9) where available.
- Federation and admin surfaces (`/federation/keyrings*`, `/federation/details*`, `/admin/*`) are excluded from the device-correlation invariant by construction — they carry peer-wallet-service or operator identity, not device identity, and admin responses are keyed by `card_hash`/`subcard_hash` only, never joined against anything device-identifying.

### 4.1 The wallet slot: no account that links cards (David, 2026-12-31)

The service has **no concept of an account that links a holder's cards.** What it holds for a holder is a **backup slot**: a random `wallet_id`, the slot's account key, the encrypted keyring blob, the device passkeys that unlock it, the recovery backups and their notification channels. It is the backup, nothing more.

1. **No card id in the slot.** No slot-scoped table, token, log line, blob, federation message or admin response may carry a card id, `subcard_hash`, `route_id` or DID, and no per-card table may carry a `wallet_id`. The keyring and details blobs are opaque; the service never learns which cards a slot holds.
2. **Per-card calls never use the slot session.** UUID registration, deregistration, manifests, messages and Matrix are authenticated by the card's own signature or token. A slot session (which names the slot and a device) must never accompany a per-card request. *Known link until then (David, 2026-12-31): `POST /matrix/token`, the room-create route and `POST /matrix/discover-rooms` still take the slot session and derive the shadow Matrix account from it, so all of one person's cards share **one Matrix identity**, and the service can join them. Matrix therefore stays off in the alpha, or is listed to communities as a known link. The routes move to per-card authentication once PR 100's DID card ids and the SDK's new card format land (Phase 6.2).*
3. **No federation announcement of the slot.** A `wallet_id` is not a card and is never announced as one (`/bindings/announce` carries cards only, signed by the card).
4. **Blob size.** The client pads the keyring and details plaintext to a size bucket before encryption (4 KiB, doubling), so the ciphertext length gives only a coarse card count.
5. **Timing.** The client keeps three kinds of traffic apart (the SDK's `TrafficScheduler` holds each per-card task for at least an hour after slot activity and at least ten minutes apart from every other task, with random jitter): (a) slot traffic (unlock, keyring and details updates, backup and device calls), (b) each card's own calls, (c) relay calls. Between a slot update and any per-card call, and between the calls of different cards, it waits a random delay (minutes to hours; `notification_relay.md §Registration Privacy`). Every per-card call uses its own oblivious or Tor session. Calls of different cards are never in one request. Manifest re-publication after a device or epoch change is staggered per card.
6. **Costs the holder sees.** A newly claimed card receives nothing until its delayed registration lands, and a recovered device gets each card's notifications back over hours. A card enters the backup after its delay, so a device lost inside that window loses the new card's keys.
7. **What cannot be removed.** On a small service the anonymity set is small: a card add may be linkable by timing alone. The relay always groups a device's UUIDs by push token. Padded size still gives a coarse card count. In alpha one party may run the relay and the wallet service, which joins everything they see. These are stated risks, not guarantees.

---

## 5. Data Model

PostgreSQL, schema managed via `node-pg-migrate` (`server/db/migrations/`, 10 migrations applied in sequence — the original 8 plus two Matrix-related migrations added in this initiative's Phase 1). Current state:

### `holder_accounts`

> **Legacy (superseded 2026-12-31):** this describes the pre-private-card-format model (address `keccak256(pubkey)`, content key from the public key, chain registry). Authoritative: `private_card_format.md` (card id from the DID identifier; the public key only verifies).

| Column | Type | Notes |
|---|---|---|
| `id` | uuid PK | |
| `wallet_id` | text, unique, not null | 32 random bytes chosen by the wallet at account creation (hex or base64url). Never derived from a key or a card; never a card id. The holder never types or remembers it: it rides in the recovery passkey's user handle, the YubiKey credential and the paper QR code (`wallet_backup_and_recovery.md` §Recovery Ids). *The request, response, signed-payload and session-token field names are `wallet_id` in the code. The database column is still named `card_hash` until a later migration renames it; the service treats the value as opaque. With `REQUIRE_RANDOM_WALLET_ID` set, `POST /accounts` refuses an id that is not 32 random bytes or that equals `keccak256(primary_pubkey)`.* |
| `primary_pubkey` | text, not null | The account key: ML-DSA-44 pubkey, base64url. Replaceable; never a card key (design §1.8). *Column name kept until the code rename.* |
| `keyring_id` | text, not null | Lookup key into `keyring_blobs` (no hard FK) |
| `service_secret_enc` | text, not null | AES-256-GCM ciphertext |
| `service_secret_dek_enc` | text, not null | Envelope-encrypted DEK (§6.4) |
| `webauthn_credential_id` | text, nullable | Unique when non-null |
| `webauthn_public_key` | text, nullable | COSE public key, base64url |
| `webauthn_sign_count` | bigint, not null, default 0 | Replay protection |
| `created_at` | timestamptz | |

### `keyring_blobs`

`keyring_id` (PK, text = `keccak256(encrypted_blob)`), `wallet_id` (indexed), `encrypted_blob` (opaque ciphertext), `received_at`. A row may belong to a holder served by this instance or any peer in the federation — full replication, no distinction made on read. Insert is `ON CONFLICT (keyring_id) DO NOTHING` (idempotent); delete of an absent `keyring_id` is a no-op (idempotent).

### `details_blobs` (specified, not yet implemented)

`details_blob_id` (PK, text = `keccak256(encrypted_blob)`), `wallet_id` (indexed, the wallet account), `encrypted_blob` (opaque ciphertext: the holder's per-card details profiles, encrypted under the keyring's `decryption_key`), `received_at`. Replicated across the federation exactly like `keyring_blobs`. Unlike the keyring it is mutable: each update supersedes the previous blob, whose replicas are deleted. At most one current blob per `wallet_id`.

### `photo_blobs` (specified, not yet implemented)

`blob_id` (PK, 256-bit random, base64url — never derived from `wallet_id`), `wallet_id` (indexed, owning account, used only for quota and deletion and never exposed by any fetch route), `encrypted_blob` (AES-256-GCM ciphertext; at most 256 KB), `created_at`. Not federated: the holder's client keeps the plaintext image in its details profile and re-uploads after recovery if the hosting service is gone.

### `backup_registrations`

`id` (PK), `holder_id` (FK → `holder_accounts`, `ON DELETE CASCADE`), `type` (`synced_passkey` | `yubikey` | `paper`), `wrapped_blob` (opaque ciphertext — never decrypted by this service), `notification_channels` (jsonb: `email`, `sms`, `webhook`, `secondary_contact`), `cancellation_pubkey` (ML-DSA-44 pubkey — the holder's account key), `keyring_id` (text — the `keyring_id` this registration can unwrap to, independent of the account's *current* `keyring_id`, since recovery may be initiated against an older registration), `cancel_credential` (jsonb `{ webauthn_credential_id, webauthn_public_key }`; required for `synced_passkey` and `yubikey`, absent for `paper`) and `cancel_sign_count`, `paper_verifier` (base64url, 32 bytes; `paper` only — since 2026-12-14 the Ed25519 public key of `paper_signing_key`, derived from the paper secret on the holder's device, §7.4; before, the MAC key `recovery_mac_key`), `needs_reregistration` (boolean; a backup flagged so can't start a recovery: set by migration `1772401900000` for backups that could not recover, and by `1772402000000` for every paper backup registered with a MAC key), `removed_at`, `created_at`. A `cancel_credential`'s `webauthn_credential_id` is unique among the live registrations of one account (partial unique index `backup_registrations_cancel_credential_key`, 2026-12-14, seventh review, migration `1772402300000_cancel-credential-unique`). *(`paper` and `paper_verifier` were added 2026-12-13, third 1.10 review, migration `1772401800000_recovery-backup-proof`. The D19/D20 columns `account_tag`, `initiation_proof_hash` and `passkey_*`, specified 2026-12-06 ahead of the code, were never built; they are withdrawn with the routes that used them, OQ-WALLET-9. The synced passkey's credential is its `cancel_credential`.)*

### `recovery_windows`

`id` (PK), `backup_reg_id` (FK → `backup_registrations`), `initiated_at`, `expires_at` (= `initiated_at` + 72 hours), `status` (`pending` | `cancelled` | `released`), `cancelled_at`, `released_at`, `approved_at` and `approved_transfer_window_id` (Process 2d; a recovery with `approved_at` set never authorizes a rotation, only a device add, 2026-12-14), `rotation_used_at` (nullable; set when the recovery is spent, by a `PUT /accounts/{wallet_id}/keyring` rotation, §7.3, or for an early-approved one by the device add, §7.12 — each recovery is spent once), `recovering_credential_id` and `recovering_public_key` (the WebAuthn credential and COSE key of the device that started the recovery, §7.4; the rotation that spends the recovery must keep exactly that device). *(`rotation_used_at` added 2026-12-13, step 1.10; the `recovering_*` columns added the same day, second review, migration `1772401700000_recovery-device-binding`. A window opened before that migration has no recovering device and cannot be spent on a rotation: the holder starts a new recovery.)*

### `message_queue`

| Column | Type | Notes |
|---|---|---|
| `id` | uuid PK | |
| `card_hash` | text, not null | |
| `subcard_hash` | text, nullable | Which registered sub-card this copy is for; nullable only for rows predating the sender-side-encryption change, always set on new rows |
| `payload` | text, not null | Opaque ciphertext — already encrypted to the target sub-card's key by the sender |
| `received_at` | timestamptz | |
| `cleared` | boolean, default false | |
| `cleared_at` | timestamptz, nullable | |
| `delivery_uuid` | uuid, nullable | Most recent relay UUID this row was handed to; `DELETE /messages/{uuid}` looks up by this column |
| `deliver_after` | timestamptz, nullable | A held notice (`delay_class: "notice"`, §7.6): not sent to the relay, and not redelivered when the sub-card registers UUIDs, until this time has passed. The sweep `deliver-held-notices` (every 5 minutes) clears it and delivers. Migration `1772402500000_message-deliver-after` |

Indexes: `(card_hash, cleared)`, `(card_hash, subcard_hash, cleared)`, `delivery_uuid`.

### `uuid_pools`

> **Legacy (superseded 2026-12-31):** this describes the pre-private-card-format model (address `keccak256(pubkey)`, content key from the public key, chain registry). Authoritative: `private_card_format.md` (card id from the DID identifier; the public key only verifies).

`uuid` (PK), `card_hash`, `subcard_hash` (opaque, `keccak256(subcard_pubkey)`), `consumed` (bool), `registered_at`, `expires_at` (= `registered_at` + 30 days). Index: `(card_hash, subcard_hash, consumed)`.

### `routing_table`

`card_hash` (PK), `wallet_service_id`, `endpoint`, `type` (`card_registration` | `card_migration`), `announced_at`, `nonce` (unique), `signatures` (jsonb — the original announcement envelope's signature array, so `GET /bindings` can re-serve independently verifiable envelopes, not just resolved fields).

### `routing_nonces`

`nonce` (PK), `seen_at` — federation-wide replay cache for binding announcements, pruned on a rolling 24-hour window.

### `kv_store`

`key` (PK), `value` (jsonb), `expires_at` — Postgres-backed fallback for Nitro's `storage()` abstraction on `node-server`/`aws-lambda` presets (session revocation, rate-limit counters). The `cloudflare-module` preset uses a Cloudflare KV binding instead.

### `auth_challenges`

`id` (PK), `purpose` (`account_creation` | `passkey_login` | `keyring_rotation` | `passkey_recovery`), `wallet_id` (nullable — null for `account_creation` and `passkey_recovery`, issued before the account is known), `challenge`, `expires_at`, `consumed`, `created_at`. Index: `(wallet_id, purpose)`. Shared single-use challenge store for all three challenge/response auth flows (§6.1).

### `spent_security_challenges`

`challenge_hash` (PK, SHA-256 of a spent `security-challenge` challenge), `expires_at`. Index: `expires_at`. The challenges themselves are stateless (§7.12); this table only makes each one single-use. A row is kept until its challenge would have expired anyway, then pruned. *(Added 2026-12-13, 1.10 second review.)*

### `notification_jobs`

`id` (PK), `recovery_id` (FK → `recovery_windows`, `ON DELETE CASCADE`), `channel` (`email` | `sms` | `webhook` | `secondary_contact_email` | `secondary_contact_sms`), `payload` (jsonb), `status` (`pending` | `sent` | `failed`), `attempts`, `next_attempt_at`, `sent_at`, `created_at`. Indexes: `(status, next_attempt_at)`, `recovery_id`.

### `subcard_action_nonces`

`subcard_hash`, `nonce`, `action` (`register` | `deregister`), `seen_at`. PK: `(subcard_hash, action, nonce)`. Replay protection for the two sub-card signed-envelope endpoints (§7.7), scoped per sub-card and per action so registration and deregistration nonces never collide.

### `matrix_credentials`

Audit-trail table for the Matrix-subsystem credentials generated by the Matrix bring-up scripts (Synapse's signing key and `registration_shared_secret`, the watcher's Synapse login credential, and the membership registry's encryption key). Not consumed at runtime by this service — the consumers (the `synapse` container / Python policy-module process) read the raw material directly from a mounted file; this table exists purely as an audit/recovery/rotation record, mirroring the envelope-encryption pattern already used for `holder_accounts.service_secret_enc`.

| Column | Type | Notes |
|---|---|---|
| `credential_name` | text PK | e.g. `synapse_signing_key`, `synapse_registration_shared_secret` |
| `ciphertext` | text, not null | AES-256-GCM ciphertext of the raw credential (`SecretsService`) |
| `dek_enc` | text, not null | Envelope-encrypted DEK (`SecretsService`) |
| `key_file_path` | text, not null | Where the raw material was actually written, for whichever process reads it directly |
| `description` | text, not null | |
| `created_at` | timestamptz, not null | |
| `rotated_at` | timestamptz, nullable | Set on every re-generation after the first |

### Historical: `reencryption_keys` (removed)

Created in the initial schema to hold per-sub-card UMBRAL proxy re-encryption keys in plaintext. Dropped when `message_routing.md` v0.4 replaced wallet-side re-encryption with sender-side per-sub-card encryption — the wallet service no longer holds any re-encryption key material, and this table no longer exists.

---

## 6. Authentication

### 6.1 Account key signature

Holder signs a server-issued challenge (or, for cancellation, the `recovery_id`'s own bytes) with their ML-DSA-44 account key. Verified against `primary_pubkey` (account creation, signed actions) or `cancellation_pubkey` (recovery cancellation — currently always the account key; a backup factor cancels with a WebAuthn assertion instead, §7.12).

**Signed action bytes (pinned 2026-12-13, step 1.10).** Every multi-device call authorized by the account key is a *signed action*. The client takes a fresh challenge from `POST /accounts/{wallet_id}/keyring/challenge` (purpose `keyring_rotation`, single use, 5 minutes, bound to the `wallet_id`) and signs the UTF-8 bytes of the RFC 8785 canonical JSON

```
canonicalize({ purpose, challenge, payload })
```

with ML-DSA-44 (FIPS 204, empty context). `challenge` is the base64url string exactly as issued. `purpose` names the call, so a signature for one call is never valid for another: `transfer-window`, `device-add`, `device-register`, `device-removal`, `security-action-cancel`, `notification-channels-change`, `backup-removal`, `keyring-update`, `backup-add`, `recovery-device-register` (2026-12-14). `payload` is the call's object (for example `DeviceRemoval`). For `keyring-update` and `backup-add`, `payload` is the **whole request body** without its `challenge` and `signature` members, so no body field can be changed after signing. The request carries `{ challenge, signature }` (`signature` base64url) beside the payload. Recovery approval (Process 2d) signs `canonicalize({ purpose: "recovery-approval", payload: approval })` with no challenge.

Used by: `POST /accounts`, `PUT /accounts/{wallet_id}/keyring`, `POST /accounts/{wallet_id}/backups` (after first setup), `POST /recovery/{recovery_id}/cancel`, `POST /recovery/{recovery_id}/approve`, and the §7.12 calls.

### 6.2 Session token

HMAC-SHA256 over `{ wallet_id, issued_at, expires_at, device_id?, setup? }`, 15-minute TTL, format `base64url(payload).base64url(hmac)`. Issued directly in the response to `POST /accounts` (new wallet), `POST /auth/passkey/login` (existing wallet), `POST /accounts/{wallet_id}/devices` (a device just added) or a rotating `PUT /accounts/{wallet_id}/keyring` (the recovered device, §7.3) — no separate login step needed after any of them. `device_id` names the device the session belongs to. `setup: true` appears only in the token `POST /accounts` issues; it marks the session of the wallet's first setup (§7.4).

Revocation: single-token revoke (keyed by `sessionTokenId` = `sha256(token)`, never the raw token) and a per-`wallet_id` bulk cutoff (`sessionMinIssuedAt`) used by keyring rotation to invalidate every session issued before the rotation without enumerating them.

Used by: `GET /accounts/{wallet_id}/service-secret`, `POST /accounts/{wallet_id}/backups`, `GET /accounts/{wallet_id}/backups/{backup_id}`, `PUT /accounts/{wallet_id}/keyring` with a `device` and `rotate_service_secret: false`, and the §7.12 calls that name one.

### 6.3 WebAuthn passkey login

Verifies a WebAuthn authentication assertion against the credential registered at account creation. Enforces a monotonically increasing sign count (one exception: a stored counter of exactly 0 is treated as "never incremented," not a replay). Used only for the existing-wallet path — new-wallet creation registers the passkey credential in the same call as account creation (§7.2), never verifies one.

Used by: `POST /auth/passkey/login`.

### 6.4 Sub-card signed envelope (registration and deregistration)

> **Changed 2026-12-31:** registration and deregistration follow design §1.4-§1.7: three signatures, hash-only entry, permanent deregistration. Gas and chain fields are removed.

> **Legacy (superseded 2026-12-31):** this describes the pre-private-card-format model (address `keccak256(pubkey)`, content key from the public key, chain registry). Authoritative: `private_card_format.md` (card id from the DID identifier; the public key only verifies).

Proves control of a sub-card's private key without authenticating device identity. The wallet service resolves the sub-card's public key via the on-chain registry (`getSubCardEntry`) → IPFS fetch (`sub_card_doc_cid` → `SubCardDocument.recipient_pubkey`) — `specs/subcards.md §Step 5` — confirms `keccak256(pubkey) == subcard_hash`, then verifies an ML-DSA-44 signature over `canonicalize(payload)`. Deliberately does **not** check `SubCardEntry.active`: on-chain revocation (`subcard_creation_policy.md`'s 8xx/9xx flow) and this service's local UUID-pool bookkeeping are independent by design, so a merely-deregistered (e.g., reinstalled-app) sub-card can always resume receiving messages by re-registering, without being conflated with a genuinely revoked one.

Additional replay protection layered on top (checked in the route logic, not the signature-verification functions themselves): a ±5-minute timestamp window, a nonce scoped to `(subcard_hash, action)`, and a path/payload param match (the envelope's `card_hash`/`subcard_hash` must match the URL).

Used by: `POST /cards/{card_hash}/subcards/{subcard_hash}/uuids`, `DELETE /cards/{card_hash}/subcards/{subcard_hash}`.

### 6.5 Peer wallet-service and cardholder signatures

A peer's `wallet_service_id` is `keccak256(peer_public_key)`. Verification confirms both that the claimed public key hashes to the claimed id and that the message is validly ML-DSA-44-signed by that key. Two independent verification functions implement this pattern for two different message types: `verifyAnnouncementEnvelope` (`src/federation/binding.ts`) for binding announcements, and `verifySignedKeyringMessage` (`src/federation/keyring-sync.ts`) for keyring blob replication/delete messages.

A `card_migration`-type `CardBindingAnnouncement` (`process_specs/card_migration.md §3/§5`) carries two signatures, not one: alongside the peer wallet-service signature above, `verifyAnnouncementEnvelope` also verifies a `cardholder`-role signer over the same canonical RFC 8785 JSON payload. This second signature is mandatory for `card_migration` announcements — an envelope with a valid `wallet_service` signature but a missing or invalid `cardholder` signature is rejected. Verification requires the `cardholder` entry's `public_key` to resolve directly to the payload's `card_hash` (`keccak256(public_key) == card_hash`); there is no sub-card-chain path for this signer — migration is a primary-card-key-only operation. `card_registration`-type announcements carry only the `wallet_service` signature.

Used by: `POST /bindings/announce`, `POST /federation/keyrings`, `POST /federation/keyrings/delete`.

### 6.6 Admin bearer token

A single operator-configured `ADMIN_API_KEY`, compared using a timing-safe comparison. Gates all `/admin/*` endpoints only — not used by any holder- or peer-facing endpoint.

---

## 7. Endpoints

Unless noted, request/response bodies are JSON.

### 7.1 Health

**`GET /health`** — No auth. Checks Postgres reachability and exercises a full encrypt/decrypt round-trip against the configured `SecretsBackend`. Returns `{ status: "ok" | "degraded", postgres: "ok" | "error", secrets: "ok" | "error" }`; `503` if either check fails.

### 7.2 Account Creation and Login

> **Legacy (superseded 2026-12-31):** this describes the pre-private-card-format model (address `keccak256(pubkey)`, content key from the public key, chain registry). Authoritative: `private_card_format.md` (card id from the DID identifier; the public key only verifies).

> **Changed 2026-12-31:** the account is keyed by a random 32-byte `wallet_id` bound to a replaceable `account_pubkey`; it is not a card, never a holder and never registered. This replaces the statement that the account equals the card id. Endpoint parameters written `{wallet_id}` identify a card in card-scoped calls only; account-scoped calls take `wallet_id` (``plans/private-card-format/design-subcards-open-offers.md` §1.2, §1.8`). `wallet_id` is a hash of the DID identifier, not `keccak256(card_pubkey)`.

**`POST /accounts/challenge`** — No auth. Rate limit: 5 per hashed IP per hour (configuration `ACCOUNT_CREATION_RATE_LIMIT`, default 5; production keeps the default, and only the integration test stack raises it, because there every client reaches the service from the same address). Issues a random challenge for account creation. Response: `{ challenge, expires_at }`.

**`POST /accounts`** — Authenticated by the freshly generated account key signing the challenge from the call above (proves control of the key being registered — there is no separate registration token; the wallet service is the sole driver of the new-wallet acceptance flow, per `open_offer_acceptance_new_wallet.md`). Shares the same rate limit bucket as the challenge call.

Request: `{ challenge, signature, wallet_id, primary_pubkey, webauthn_credential_id, webauthn_public_key, encrypted_keyring_blob }`. Registers the WebAuthn credential in the same call (no separate registration endpoint). Generates a 256-bit `service_secret`, envelope-encrypts it, computes `keyring_id = keccak256(encrypted_keyring_blob)`, stores the blob, and broadcasts it to the federation.

Response: `{ service_secret, account_id, keyring_id, session_token, expires_at }`. `409` if an account or credential already exists for this `wallet_id`.

**`POST /auth/passkey/challenge`** — No auth. Rate limit: 20 per `wallet_id` per hour. Response: `{ challenge, credential_id, expires_at }`. `404` if no account/credential exists for the `wallet_id`. Also reachable through oblivious transport (§7.9).

**`POST /auth/passkey/login`** — Verifies a WebAuthn assertion against the registered credential (§6.3). Request: `{ wallet_id, challenge, assertion }`. Response: `{ session_token, expires_at, keyring_id }`. `keyring_id` is the account's current keyring, which a following keyring `PUT` names as `expected_keyring_id` (§7.3). Also reachable through oblivious transport (§7.9).

### 7.3 Keyring and Service Secret

> **Changed 2026-12-31:** the keyring and its backup hold each card's content key, DID and recovery material, and the sub-card list (`private_card_format.md §5`; design §1.8).

**`GET /accounts/{wallet_id}/service-secret`** — Session token, must match the path's `wallet_id` (`403` otherwise). Rate limit: 10 calls per session token lifetime. Also reachable through oblivious transport (§7.9), sharing the same per-token counter. Decrypts and returns `service_secret`. Response: `{ service_secret, keyring_id }` (plus the session device's `device_wrapper`, §7.12). `keyring_id` is the account's current keyring.

**`POST /accounts/{wallet_id}/keyring/challenge`** — No auth (the account must exist). Response: `{ challenge, expires_at }`.

**`PUT /accounts/{wallet_id}/keyring`** — A signed action, purpose `keyring-update`, over the whole request body (§6.1). Replaces the keyring blob under a new `keyring_id`, broadcasts it to the federation alongside a delete instruction for the superseded `keyring_id`.

Request: `{ challenge, signature, new_encrypted_keyring_blob, expected_keyring_id, rotate_service_secret?, recovery_id?, device? }`. `rotate_service_secret` defaults to `true`. `device` is `{ webauthn_credential_id, webauthn_public_key?, device_wrapper }` (§7.12).

*`expected_keyring_id` (required, 2026-12-13, spec change 1.10).* The `keyring_id` this update replaces. It is inside the signed body, so it cannot be changed after signing. A missing or malformed value is `400`. The service locks the account row (`SELECT … FOR UPDATE`) in the same transaction that writes the keyring, and answers `409` with a message starting `stale_keyring:` if `expected_keyring_id` is not the account's current `keyring_id`. Nothing changes then: no keyring, device, session or `service_secret` is touched, and a named recovery stays unspent. Of two concurrent PUTs naming the same keyring, exactly one succeeds. This stops an interrupted flow resumed later (for example an old recovery finished after a newer one completed on another device) from overwriting a newer keyring. A client gets the current id from `POST /auth/passkey/login`, `GET /accounts/{wallet_id}/service-secret` or, during recovery, `GET /recovery/{recovery_id}/release`.

- `rotate_service_secret: true` (default): re-registration after a recovery. Accepted only with `recovery_id` naming a recovery of this account that is `released` after its full 72 hours, was **not approved early**, and has not been spent (`recovery_windows.rotation_used_at`); otherwise `400` without a `recovery_id`, `403` with one that does not qualify. A recovery approved early (Process 2d, `approved_at` set) is refused with `403`, message prefix `recovery_approved_early`, and nothing changes, before or after its 72 hours: it can only add its recovering device (§7.12). *(2026-12-14, fourth review. Before, an approved recovery could rotate, so a thief holding the setup phone, which also holds the synced passkey, could start a recovery, approve it from the same phone and evict every other device at once.)* A rotation must name the `device` it keeps (`400` without one, 2026-12-13, second review), and that device must be the one that started the recovery: its `webauthn_credential_id` must equal the recovery's `recovering_credential_id`, and its public key (the `webauthn_public_key` sent, or the existing device row's) must equal `recovering_public_key`. Otherwise `403`, and nothing changes. The `recovery_id` is the cancellation code in every recovery notification and release needs no authentication, so without this binding a thief holding the account key could spend the holder's released recovery on his own device. In one transaction the service spends the recovery, stores the blob, mints a new `service_secret`, cancels every pending security action of the account, whatever its kind (`device_add`, `device_removal_final`, `backup_add`, `backup_removal`, `notification_channels_change`; `cancelled_by: service_secret_rotation`), together with any open, authorized or released transfer session and its mailbox, keeps only the named `device` (registering it if new, with the recorded public key) and marks every other device `removed`. It also cancels every other pending recovery window of the account (running, approved early but not yet spent, or past its 72 hours and never released) and notifies every channel of each (`recovery_cancelled`), so no other recovery stays open after the holder recovers (2026-12-13, third review). A `device` whose credential belongs to a `removed` device is refused with `409` and nothing changes: a removed device is never revived. It then invalidates every session token previously issued for this `wallet_id`, notifies every channel (`service_secret_rotated`, which says that every other device was removed and every pending security change cancelled), and returns a session token for the kept device, from which the client sends the final `rotate_service_secret: false` call. A rotation that fails leaves the recovery unspent; two concurrent rotations naming one recovery cannot both succeed. The cancellation covers actions already due but not yet executed: a holder who wants one of them re-does it from the recovered device.
- `rotate_service_secret: false`: replaces the keyring blob and `keyring_id` but leaves the existing `service_secret` untouched and echoes it back unchanged, without invalidating sessions. This exists because a client that has already encrypted `new_encrypted_keyring_blob` under the account's *current* `service_secret` needs a way to install that exact blob without a second, uninvited rotation displacing the secret it was encrypted under from underneath it. Both the initial finalize call right after `POST /accounts` and the second call in a recovery re-registration sequence (after a first, provisional `PUT` that does rotate) use `rotate_service_secret: false`. `recovery_id` is refused here (`400`). It always needs a session token (`Authorization: Bearer`) of an active device of this account (`401` without one or with a suspended device's; 2026-12-13, second review). With a `device`, the session must be that same device's (`403` from another device's session): a device installs only its own wrapper. Without a `device` (a keyring-only update) any active device's session will do, and the service notifies every channel (`keyring_replaced`, naming the device). Device wrappers are kept either way: a keyring-only update re-encrypts under the same `decryption_key`, which the wrappers still open. *(Before 2026-12-13 this line said a keyring-only update cleared every wrapper; the code never did, and it needed only the account key, with no session and no notification.)*

*Superseded keyrings.* After a successful PUT the service tells its federation peers to delete the superseded keyrings (`§7.5`), except any `keyring_id` that a live backup registration (`removed_at` unset) or a pending `backup_add` still references: recovery through that backup fetches exactly that keyring, so it is kept (2026-12-13, second review).

Response: `{ service_secret, keyring_id }`, plus `{ session_token, expires_at }` after a rotation. The service fills its copy of `service_secret` with zeros once the response is built.

### 7.4 Backup Registration and Recovery

**`POST /accounts/{wallet_id}/backups`** — Session token, matching `wallet_id`. Request: `{ type: "synced_passkey" | "yubikey" | "paper", backup_id?, wrapped_blob, keyring_id, notification_channels, cancellation_pubkey }`, plus `cancel_credential` (`{ webauthn_credential_id, webauthn_public_key }`, §7.12) for `synced_passkey` and `yubikey`, and `paper_verifier` (32 bytes, base64url: an Ed25519 public key, `wallet_backup_and_recovery.md` Process 1 step 14b; `400` unless it is a valid point of large order) for `paper`. *`backup_id` (optional, 2026-12-14, fourth review)* is chosen by the client, a lowercase UUID (`400` otherwise), so it can be written into the synced passkey's user handle and onto the paper sheet before registration (`wallet_backup_and_recovery.md §Recovery Ids`). `409` if a registration, or a pending `backup_add`, already has it. Without it the service picks one. *Retries (2026-12-14, fifth review, code-only).* The same body sent again under its chosen `backup_id` (a client retrying after a lost response) gets the original success, not `409`: `{ backup_id, status: "active" }` if this account's live registration has that id and the identical registration, or the original `{ backup_id, status: "pending", security_action_id, execute_at }` if this account's pending `backup_add` holds it with the identical registration. The retry is answered before the signature is checked, since its challenge was spent by the first request; it still needs the session. Any other body, another account's id, or an id whose add was cancelled or whose registration was removed is `409`. Concurrent requests for one id are serialized under a lock, and at most one live (not cancelled) `backup_add` can hold an id (a partial unique index), so two can never both be queued. *Cancel credential uniqueness (2026-12-14, seventh review).* A `cancel_credential` whose `webauthn_credential_id` is already the `cancel_credential` of a live backup registration of this account, or of its pending `backup_add`, is `409` (message prefix `cancel_credential_taken`), on both the immediate and the delayed path, and nothing is registered or queued. The check runs after the retry answer above (an identical retry still gets its original success), and again under a lock per (account, credential) together with the insert; partial unique indexes back it up (one live registration, and one pending `backup_add`, per account and credential). Another account may register the same credential; a removed registration's, or a cancelled add's, credential is free again. When a `backup_add` falls due and its credential is by then a live registration's of the account, it is marked `failed` (`failure_reason` prefix `cancel_credential_taken`) and registers nothing. *(2026-12-13, third review.)* The backup proves itself with these when it starts a recovery, so a `synced_passkey` or `yubikey` registration without `cancel_credential`, a `paper` one without a well-formed `paper_verifier` or with a `cancel_credential`, and a `paper_verifier` on any other type are `400`. At least one notification channel required. The wallet service never attempts to decrypt `wrapped_blob`.

*Initial setup versus later (2026-12-13, step 1.10).* A registration made from the session `POST /accounts` issued (`setup: true`, §6.2) while the account has only ever had one device is immediate: response `{ backup_id, status: "active" }`. Any other registration (after a recovery, a v0.4 migration, from a second device, or a later YubiKey) is a delayed security action: the body must also be a signed action, purpose `backup-add`, over the whole body (§6.1); the service creates a `backup_add` row in `pending_security_actions` executing at +72h, notifies the account's *existing* channels (the new registration's own channels are not told until it exists), and answers `{ backup_id, status: "pending", security_action_id, execute_at }`. Until the action executes the registration does not exist: it cannot start or cancel a recovery, its `cancel_credential` is not offered by `security-challenge`, and its channels get nothing. On execution it is inserted with the promised `backup_id`. It can be cancelled like a device add (`POST /security-actions/{id}/cancel`, §7.12).

**`GET /accounts/{wallet_id}/backups/{backup_id}`** — Session token, matching `wallet_id`. Returns every field except `wrapped_blob` (only ever released to the holder at registration time, and to the recovering device at key release).

**`POST /accounts/{wallet_id}/recovery`** — No session (the point of recovery is that the holder may not have their device); the backup factor's proof is the authorization. Also reachable through oblivious transport (§7.9). Used for all three backup types: synced passkey, YubiKey and paper (Processes 2a–2c). Request:

```
{ backup_id, webauthn_credential_id, webauthn_public_key, challenge,
  assertion      // synced_passkey, yubikey
  | paper_proof } // paper
```

`webauthn_credential_id` and `webauthn_public_key` are the recovering device's new device-bound passkey (credential ID and COSE public key, base64url; `400` if missing, second review). `challenge` comes from `POST /accounts/{wallet_id}/security-challenge` with `{ kind: "recovery", target_id: backup_id, webauthn_credential_id }` (§7.12), so a proof is bound to this card, this backup and this recovering device, and is single use.

*Proof of the backup factor (2026-12-13, third review).* The service checks the challenge (MAC, binding, expiry), spends it, then checks the proof:
- `synced_passkey`, `yubikey`: `assertion` is a WebAuthn `AuthenticationResponseJSON` over `challenge` by the backup's own registered credential (`cancel_credential`, the same credential that cancels and reverses, §7.12). It is verified against the stored public key, with the RP ID and origin, user verification, and the signature counter (`cancel_sign_count`, advanced on success).
- `paper`: `paper_proof` is an Ed25519 signature (64 bytes, base64url) by `paper_signing_key` over `canonicalize({ purpose: "paper-recovery", wallet_id, backup_id, webauthn_credential_id, challenge })`, verified against the registered `paper_verifier` with RFC 8032 strict rules (`wallet_backup_and_recovery.md §Byte Formats`, Recovery proof). The service never sees the paper secret, the signing key or the wrap key, and its database holds nothing that can make a proof (2026-12-14, fourth review; before, `paper_verifier` was the HMAC key itself). A paper backup flagged `needs_reregistration` is refused (`401`).

No proof, a bad proof, or a challenge that is spent, expired, or issued for another card, backup or credential: `401`, message prefix `backup_proof_rejected`, and no window. An unknown account or backup: `404`.

*Rate limits (third review; per backup since 2026-12-14).* Only calls with a valid proof count toward the limit of 3 per (`wallet_id`, `backup_id`) per 24 hours (`429` after), so someone who holds one factor cannot use up the holder's recoveries through the others. A repeat call from the device whose recovery of that backup is running gets that recovery back (below) without using a slot. Failed calls (`401`, `404`) are counted separately, 20 per `wallet_id` per hour; once over, a failure gets `429` instead. A valid proof is always checked first and never refused by that count, so someone who knows only a `wallet_id` cannot use up the holder's recoveries.

*The window.* The service records the recovering credential on the window; the rotation that spends the recovery must keep exactly that device (§7.3). A credential that belongs to another account, to a removed device, or to an existing device with a different key is refused with `409`, message prefix `recovering_credential_conflict`. On success it creates a 72-hour `recovery_window` and immediately fans out notifications to every channel of the backup. Response: `{ recovery_id, expires_at, notified_channels, replaced_recovery_ids? }`.

*One window per backup (third review).* A window past its 72 hours that was never released counts as ended for every check (this route, device adds, backup removal); it can still be released (`GET /recovery/{recovery_id}/release`) until it is replaced or a rotation cancels it. A repeat call from the same device (the same credential and public key) while that backup's window is running returns `200` with the same `recovery_id`/`expires_at` and sends no new notification (a client retrying after a lost response; it still needs a fresh proof). Any other call with a valid proof **replaces** every pending window of the backup, running or past its 72 hours: they are cancelled, a new window bound to this device opens with a fresh 72 hours, `replaced_recovery_ids` lists them, and every channel of the account is told (`recovery_replaced`) besides the usual `recovery_initiated`. Initiations of one backup are serialized (row lock on the registration), so at most one window per backup is ever pending. This is safe because only someone holding the backup factor can do it; it means a recovering phone that died never blocks the holder, and a window bound to another device can't be used to stall them.

*Withdrawn (third review): `POST /recovery/passkey/challenge`, `POST /recovery/passkey`, `POST /recovery/paper`.* Specified 2026-12-06 (D19, D20) ahead of the code and never implemented. They found the account from the passkey's account locator or the paper code's `account_tag`, and the paper route sent `initiation_proof` itself in the clear. Recovery now always names `wallet_id` and `backup_id` and proves the factor as above. Since 2026-12-14 the synced passkey's user handle and the paper sheet carry both (OQ-WALLET-9).

**`GET /accounts/{wallet_id}/recoveries`** — *(2026-12-14, fifth review.)* Session token of an active device of the account (`401` otherwise; `403` for a token of another card). Lists the account's **open** recoveries: every window that can still do something, that is `pending` (running, approved early, or past its 72 hours and never released) or `released` and not yet spent (`rotation_used_at` unset). Cancelled and spent windows are left out. Response: `{ recoveries: [{ recovery_id, backup_id, backup_type, initiated_at, releases_at, status, approved }] }`, oldest first, where `backup_type` is the type of the backup that started it (`synced_passkey` | `yubikey` | `paper`), `releases_at` is when it is or was releasable (`approved_at` if approved early, else `expires_at`), `status` is `pending` or `released`, and `approved` is whether it was approved early (Process 2d). Nothing secret: no wrapped blob and no recovering credential. The wallet app shows these so the holder can cancel or approve one, or remove the backup that started it (`wallet_backup_and_recovery.md` Process 2c security notes, Process 3 §After a theft). Also reachable through oblivious transport (§7.9).

**`POST /recovery/{recovery_id}/cancel`** — Request: `{ challenge, signature }`, where `challenge` is the `recovery_id`'s own bytes and `signature` is an ML-DSA-44 signature over them, verified against the backup registration's `cancellation_pubkey`. Idempotent (a second cancellation of an already-cancelled window returns `200`). *Proposed (v0.5):* also accepts a WebAuthn assertion against the `cancel_credential` of a backup registration other than the one the recovery was initiated with. `403` if the account key tries to cancel a recovery started with a YubiKey: only another backup registration's `cancel_credential` can cancel one (`wallet_backup_and_recovery.md` Process 2b step 3, OQ-DEVICE-2, 2026-12-13), and never the synced passkey's (`403`, 2026-12-14, fourth review: the synced passkey is on the devices a thief would hold). A backup's own credential can't cancel the recovery it started (`403`). `410` if the window is no longer cancellable (already released, or past the window).

**`GET /recovery/{recovery_id}/release`** — No auth (the recovery window itself, once past its 72-hour mark with no cancellation, is the authorization). `425 Too Early` with a `Retry-After` header before the window closes; `410` if the window was cancelled. Once released, returns `{ wrapped_blob, keyring_id, current_keyring_id, approved_early }` and is idempotent on repeat calls. `approved_early` (2026-12-14) is `true` for a recovery approved early (Process 2d): the client then adds its device (§7.12) instead of rotating (§7.3). `keyring_id` is the keyring the backup was registered with. `current_keyring_id` is the account's keyring now, which the re-registration's first keyring `PUT` names as `expected_keyring_id` (§7.3, 2026-12-13). The holder's client then fetches the keyring blob itself by `keyring_id` from any reachable wallet service in the federation (§7.5) — the original primary service need not still be reachable. No `service_secret` is released here; a new one is issued during re-registration (`PUT /accounts/{wallet_id}/keyring`, §7.3).

**`POST /recovery/{recovery_id}/approve`** — *Proposed, not implemented* (`wallet_backup_and_recovery.md §Process 2d`). Request: `{ approval: { recovery_id, wallet_id, transfer_window_id, approved_at }, signature }`, `signature` an ML-DSA-44 signature over the canonical `approval`, verified against the backup registration's `cancellation_pubkey`. Requires `transfer_window_id` to name an open, unconsumed transfer window for this account (§7.12), which it consumes. On success, marks the recovery releasable immediately (`GET /recovery/{recovery_id}/release` stops returning `425`), records `approved_at`, and enqueues an "approved early from an existing device" notification to every configured channel. An approved recovery adds its recovering device and nothing else (§7.12); it never authorizes a rotation (§7.3, 2026-12-14). `410` if the window was already cancelled or released; an approved window can no longer be cancelled (`410` on a later `/cancel`). Idempotent on repeat approval.

### 7.5 Federation and Routing

**`POST /bindings/announce`** — Peer wallet-service signature (§6.5); for `card_migration`-type announcements, also the cardholder signature (§6.5). Receives a `CardBindingAnnouncement` envelope, verifies signatures, checks the nonce hasn't been replayed, applies `message_routing.md §Binding Conflict Resolution`, and updates the local routing table if accepted. Rate limit: 100 per verified peer per minute, applied only after signature verification succeeds (so an unverified claimed identity can't be used to rate-limit a victim peer). Response: `{ applied: boolean }`.

**`GET /bindings`** — No auth (federation peers need this for startup sync by design). Returns the full routing table as a list of signed `CardBindingAnnouncement` envelopes.

**`POST /federation/keyrings`** — Peer wallet-service signature. Receives `{ payload: { keyring_id, card_hash, encrypted_blob }, ... }`, stores the replica. Idempotent (`ON CONFLICT DO NOTHING`).

**`POST /federation/keyrings/delete`** — Peer wallet-service signature. Receives `{ payload: { keyring_id }, ... }`, deletes the local replica. Idempotent (deleting an absent row succeeds).

**`GET /keyrings/{keyring_id}`** — No auth. Holder-facing replica lookup, called during recovery. Serves any `keyring_id` this instance holds a replica of, regardless of whether the requesting holder's primary service is this instance — that is the entire point of federation-wide replication. `404` if not held locally.

### 7.6 Message Routing

**`POST /messages`** — No auth (peer-to-peer wallet-service traffic; the routing envelope's authenticity is not independently checked at this layer — see §9 for the resulting open question). Request: `{ to, subcard_hash, payload }`, where `payload` is already encrypted to the target sub-card's key by the sender (`message_routing.md v0.4 §Sender-Side Fan-out`) and is opaque to this service. If `to` is unknown, `404`. If `to` has migrated to a peer, returns `410` with `{ error: "card_migrated", wallet_service_id, endpoint }` instead of accepting. Otherwise enqueues the message and attempts delivery to the relay synchronously within the request (§7.7), returning `202`.

*Held notices (David, 2027-01-01).* The request may carry `delay_class: "notice"` (any other value is `400`). The service then holds the message for a uniformly random time between `NOTICE_DELAY_MIN_SECONDS` (default 300) and `NOTICE_DELAY_MAX_SECONDS` (default 21600), and only then hands it to the relay like any other message, so the content-free push (`{ uuid }`, no card id) cannot be matched by time to the event that caused it, for example a sub-card registration notice from a press. The receiving device also polls the card's mailbox at its next wakeup. The service sees only ciphertext, a `to`, a route id and that the message is a notice; the delay is quantised to the 5-minute sweep. The relay still groups all UUIDs of one install by push token (`relay.md`), so a relay and wallet service run by one party can tie the cards of a device together; that is a stated alpha risk (§4.1 item 7).


**`DELETE /messages/{uuid}`** — No auth (called by the relay after confirmed device pickup, 0–6 hours staggered). Looks up the message queue row by `delivery_uuid` and marks it cleared. `200` on success, `404` if the UUID is unknown or the message was already cleared. The wallet service never clears a message based solely on a successful relay delivery response — only this explicit call does.

### 7.7 Sub-card and UUID Lifecycle

> **Changed 2026-12-31:** one device binding per (device, card), created on first use, each countersigned by that card's key; the service holds the delivery manifest behind a token derived from the card's content key (design §1.8, §1.12). `subcard_hash` becomes `route_id`.

**`POST /cards/{card_hash}/subcards/{subcard_hash}/uuids`** — Sub-card signed envelope (§6.4). Request: `{ payload: { card_hash, subcard_hash, uuids: [1-100 UUID v4s], timestamp, nonce }, signature }`. On success, stores the UUIDs in the sub-card's pool and immediately redelivers any uncleared messages queued for that sub-card to the newly registered UUIDs (no re-encryption needed — the payload was never transformed at the wallet in the first place). Returns `204`.

Delivery (used both here on retransmission and from `POST /messages` on fresh arrival): claims the next UUID from the sub-card's pool and calls the relay's `POST /deliver/{uuid}` with the payload unchanged. On a `404`/`410` (unknown or already-consumed UUID) or a `5xx`/network error, advances to the next UUID in the pool rather than retrying the same one — bounded at 5 attempts per message per delivery pass. A relay outage beyond that is handled by the message staying queued and being retransmitted whenever the sub-card next registers UUIDs, not by retry loops against a single UUID.

**`DELETE /cards/{card_hash}/subcards/{subcard_hash}`** — Sub-card signed envelope, same verification pipeline as registration minus the `uuids` field. Marks every UUID currently registered for the sub-card consumed. `404` if this sub-card was never registered at all. This is purely local bookkeeping for this wallet-service instance — it never reads or sets the on-chain `SubCardEntry.active` flag, and a sub-card deregistered this way can immediately re-register UUIDs and resume normal delivery.

### 7.8 Admin

All three endpoints require the admin bearer token (§6.6); `401` without it or with a wrong key.

**`GET /admin/message-counts`** — `{ message_counts: [{ card_hash, count }] }` — uncleared message count per card. No `subcard_hash`, no payload.

**`GET /admin/recovery-windows`** — `{ recovery_windows: [{ recovery_id, initiated_at, expires_at, seconds_remaining }] }` — every pending window. No `card_hash` (not joined in).

**`GET /admin/uuid-pool-sizes`** — Available (unconsumed, unexpired) UUID count per `(card_hash, subcard_hash)`.

`GET /bindings` (§7.5) also serves as the routing-table view referenced by the strategic plan's operational-transparency goal — it is intentionally unauthenticated (peers need it) rather than gated behind the admin token.

### 7.9 Oblivious Transport (OHTTP)

**`GET /ohttp/key-config`** — No auth. Returns this wallet service's current HPKE public key and suite identifiers, per `oblivious_transport.md`. A device's SDK configuration names a single preferred wallet-service base URL, so there is exactly one such configuration to fetch and cache (on a TTL), unlike a press's key configuration, which is fetched per press base URL.

*Browser access (2026-12-15).* A web wallet fetches this route directly from the page, never through the relay, so it is the one wallet-service route with CORS. `OHTTP_CORS_ORIGINS` lists exact origins (comma-separated; empty by default, meaning no CORS headers). `Access-Control-Allow-Origin` is the request's `Origin` only on an exact match; `Vary: Origin` is always set; never `*`, never credentials. `OPTIONS /ohttp/key-config` from an allowed origin asking for `GET` returns 204 with `Access-Control-Allow-Methods: GET` and `Access-Control-Max-Age: 600`; otherwise 403 with no CORS headers. Every other call from a browser goes through the relay (`relay.md §7.9`).

**`POST /ohttp/gateway`** — No auth (the HPKE envelope is the trust boundary). Request: `{ enc, ciphertext }` — an HPKE-encapsulated inner request. Decapsulates the envelope, dispatches in-process to the same logic module the corresponding plaintext route would call (`accounts-challenge`, `accounts-create`, `keyrings-get`, `messages-create`, and the sub-card registration/deregistration handlers all support this dual entry point), and encapsulates the response back through the same HPKE context. The relay forwards to this endpoint as a stateless oblivious forwarder (`POST /ohttp/{target_id}` on the relay side); it never decrypts the request and sees only the relay's IP as the connecting peer, not the device's.

**`GET /fetch`** (gateway-only) (2026-12-15, approved by David; plans/wallet-site/spec-change-oblivious-fetch.md) — Oblivious fetch (`oblivious_transport.md §Oblivious Fetch`). Reached **only** as a sealed request to `POST /ohttp/gateway`; there is no plaintext route (`404`). Request: `{ method: "GET", path: "/fetch", body: { url } }`; no session, and no header or other field of the envelope is used. The service fetches `url` and answers `{ status, content_type, body }` (`body` is the response bytes, base64url) with `Cache-Control: no-store`, or a refusal `{ error: <code> }`. Rules:

- `url` is `https:`, port 443, no userinfo, a DNS name with at least two labels and no empty label (no IP literal), at most 2,048 bytes. One trailing dot is dropped (the same name for the limits, DNS and SNI).
- The service resolves the name itself, asking for A and AAAA records with a DNS client whose queries it can cancel (not the system's `getaddrinfo`, which can't be cancelled), and cancels them at the 5 s deadline. No records in either family, or a DNS error, is `FETCH_UPSTREAM_ERROR`. It refuses if **any** address is not public unicast: `0/8`, `10/8`, `100.64/10`, `127/8`, `169.254/16` (including `169.254.169.254`), `172.16/12`, `192.0.0/24`, `192.0.2/24`, `192.88.99/24`, `192.168/16`, `198.18/15`, `198.51.100/24`, `203.0.113/24`, `224/4`, `240/4` (including broadcast); for IPv6 anything outside `2000::/3` (so `::`, `::1`, IPv4-mapped and -compatible, NAT64 `64:ff9b::/96`, `fc00::/7`, `fe80::/10`, `ff00::/8`), and `2001::/23` (Teredo), `2001:db8::/32`, `2002::/16` (6to4), `3fff::/20`.
- It connects only to addresses it checked (never resolving again, so DNS rebinding can't switch targets), with TLS verified against the hostname; if a connection fails it tries the next checked address, at most three, within the same 5 s. On Cloudflare Workers this pin is not possible; the rules for that deployment are below.
- No redirects (any non-2xx is `FETCH_UPSTREAM_STATUS`), no cookies, no credentials, fixed headers only (`Accept: application/json`, `User-Agent: membership-card-fetch/1`).
- 5 s total; the body is read as a stream and cut at 256 KiB; the content type must be `application/json` or `application/*+json`.
- Limits, per instance and in memory: `FETCH_RATE_LIMIT_PER_HOST` per destination host per minute (default 60) and `FETCH_RATE_LIMIT_GLOBAL` per minute (default 600). The per-host limit is checked first, and a fetch counts against either only if both allow it. A fetch refused before any outbound connection (a refused address, a DNS failure or a DNS timeout) is moved from the global budget to a separate one, `FETCH_RATE_LIMIT_FAILURES` per minute (default 600), so junk requests can't use up the budget holders' real fetches need; once that one is used up, such fetches count against the global budget again. At most `FETCH_MAX_CONCURRENT` fetches run at once (default 32); more are refused at once with `FETCH_BUSY`. The per-host counters are keyed by an HMAC of the host, deleted when they expire, and capped in number. Nothing is stored or cached.
- The URL and host are never logged (a `request_uri` is a capability); only counts and codes.
- *On Cloudflare Workers (2026-12-15, approved by David: Workers deployment).* workerd's `fetch()` resolves the name itself, so the address check there is **best-effort, not pinned**. Before fetching, the service **MUST** ask DNS-over-HTTPS (`FETCH_DOH_URL`, an `https` JSON endpoint; default `https://cloudflare-dns.com/dns-query`) for the name's A and AAAA records, within the same 5 s deadline, and refuse with `FETCH_REFUSED_ADDRESS` if any A or AAAA record in either answer (for a CNAME chain, the final records) is refused by the rules above. NXDOMAIN, any other DNS error, or no A or AAAA record is `FETCH_UPSTREAM_ERROR`. It then makes one request by hostname with `redirect: manual` (a 3xx is `FETCH_UPSTREAM_STATUS`), no cookies, the fixed headers and nothing cached; the 256 KiB cap counts the decoded bytes read. It **MUST** refuse, before any DNS query or fetch, a host equal to or under one of the deployment's own domains (`FETCH_BLOCKED_DOMAINS`, default `membershipcard.io`, plus the hosts of the service's own base URLs; case-insensitive, trailing dot ignored) with `FETCH_REFUSED_HOST`. Every other rule above (URL rules, limits, codes, logging) is the same.
- *Residual on Workers.* A host can answer DNS differently at fetch time than it did to the pre-check. On Workers that can only reach public destinations, because the deployment has no private network, VPC, tunnel or metadata service. A deployment that adds such bindings to the Worker **MUST NOT** use the Workers fetch path (it uses the pinned Node deployment instead).
- A runtime that is neither Node nor Workers fails closed with `FETCH_UNAVAILABLE`.
- `FETCH_ALLOW_PRIVATE_FOR_TESTS=1` lifts the address rule for a local test site. The service refuses to start with it unless `NODE_ENV=test` or `WALLET_SERVICE_INSECURE_DEV=1`.

| Code | Status | Meaning |
|---|---|---|
| `FETCH_BAD_REQUEST` | 400 | No `url`, or not a URL |
| `FETCH_REFUSED_SCHEME` | 400 | Not `https:` |
| `FETCH_REFUSED_URL` | 400 | Port, userinfo, IP literal, single-label name, or over 2,048 bytes |
| `FETCH_REFUSED_ADDRESS` | 403 | A resolved address is not public |
| `FETCH_REFUSED_HOST` | 403 | The host is one of the deployment's own domains (Workers only) |
| `FETCH_RATE_LIMITED` | 429 | Per-host or global limit (`Retry-After`) |
| `FETCH_BUSY` | 503 | `FETCH_MAX_CONCURRENT` fetches already in flight (`Retry-After: 1`) |
| `FETCH_UPSTREAM_STATUS` | 502 | The site answered non-2xx (`upstream_status` included) |
| `FETCH_REFUSED_CONTENT_TYPE` | 502 | Not a JSON content type |
| `FETCH_TOO_LARGE` | 502 | Over 256 KiB |
| `FETCH_UPSTREAM_ERROR` | 502 | DNS, connection or TLS failure |
| `FETCH_TIMEOUT` | 504 | Over 5 s |
| `FETCH_UNAVAILABLE` | 503 | This runtime has no fetch transport (neither Node nor Workers) |

*Residual limits (security review fixes, 2026-12-15).* `GET /fetch` is a general GET proxy for public `https` JSON, limited only by the rules above: it does not check that the URL is a `request_uri` or a `/.well-known/membership-login` (the wallet SDK only ever asks for those, and asks for exactly `/.well-known/membership-login` in discovery). Anyone who can reach the gateway can use it to read public JSON without showing their IP to the site, at the rates above. The limits are per instance and keyed by destination host, not by client (the gateway can't tell clients apart), so a single client can still use up a given site's per-host budget on an instance and keep holders from fetching that site there for up to a minute at a time.

*Client IP for rate limits (2026-12-13, second review).* Per-IP limits use the connecting peer's address. `X-Forwarded-For` is honoured only when that peer is listed in the `TRUSTED_RELAY_IPS` configuration (comma-separated; empty by default), and then only its rightmost entry, the address that trusted peer saw. From any other peer the header is ignored, so a client cannot pick its own rate-limit bucket. Under oblivious transport every request arrives from the relay, so a per-IP limit there counts the relay: no limit that a stranger can use up is allowed to block a holder's own security calls (§7.12).

### 7.10 Matrix

Endpoints supporting the Matrix room subsystem (`specs/object_specs/matrix_room.md`, `specs/process_specs/room_discovery.md`). This service provisions shadow Matrix accounts, authors room predicate documents, and hosts a public room index; it never evaluates a predicate or authorizes a Matrix join or post — that is the Synapse policy module's job (`specs/object_specs/matrix_synapse_module.md`), and it never queries this service to do it (`specs/object_specs/matrix_encryption.md §3`).

**`POST /matrix/rooms`** — Existing session-token auth (§6.2), authenticated card holder. Request: `{ card_hash, policy_id, name?, topic? }`, where `card_hash` is the creating card's registry address (must belong to the authenticated session), `policy_id` is the CID of an existing room predicate document (`matrix_room.md §The Room Predicate Document`; parsed only, not validated for well-formedness — the Synapse module is the authority on evaluation), and `name`/`topic` are optional, passed through to Matrix's own `m.room.name`/`m.room.topic` state events. Creates the room (setting initial `m.room.join_rules` — explicitly overridden to `"public"`, **load-bearing for card-gating to function at all**, not a cosmetic default; see below — plus `m.room.encryption` and `m.room.power_levels` state per `matrix_room.md §Room Creation`), provisions/auto-joins the creating card's shadow Matrix account via the Application Service bridge, and appends an entry to the room index (§7.10 `GET /matrix/room-index`). **On the `m.room.join_rules` override (added 2026-07-16):** room creation uses Synapse's `private_chat` preset, which otherwise defaults `join_rules` to `"invite"`-only; without this explicit override, Synapse's core event-authorization rejects any non-invited user's join with a `403` before `matrix_synapse_module.md`'s policy-module callbacks ever run — silently defeating the entire card-gating mechanism this endpoint exists to support, regardless of attestation validity. This is code-and-test-confirmed already-shipped behavior; only this documentation was missing it. Response: `{ room_id, matrix_alias? }` — `matrix_alias` present only if the deployment assigns human-readable aliases.

**`GET /matrix/room-index`** — No auth (deliberately anonymous and identical for every requester; publicly cacheable). Response: `{ rooms: [{ room_id, policy_id, created_at }, ...], updated_at }`. Written by `POST /matrix/rooms` at room-creation time; no separate write path.

**`POST /matrix/discover-rooms`** — Existing session-token auth (§6.2). Request: `{ envelope }`, a `SignedMessageEnvelope` built and signed locally by the client attesting to its own `card_hash` (not a bare `card_hash` field — see `room_discovery.md`'s 2026-07-12 correction). The server verifies the envelope's signature and confirms the recovered signer matches the authenticated session's own `card_hash` before trusting its chain data, then runs the same chain-walk + predicate-evaluation algorithm the client-side discovery path runs, against the same room index. Response: `{ room_ids: [...] }`. This is a secondary, server-hosted path — client SDKs should attempt local discovery first and fall back here only when local RPC/IPFS access isn't available; per `room_discovery.md`, no persistent per-query log is kept beyond abuse rate-limiting.

**`POST /matrix/token`** — Existing session-token auth (§6.2). Added 2026-07-16 (Phase 3 Tier 1 item 9) — already-implemented, previously undocumented. Request: none beyond the session token. Mints (or returns a still-cached, still-valid) Matrix access token scoped to the caller's own shadow Matrix account — always `deriveMatrixUserId(session.card_hash, ...)`, derived entirely from the caller's own verified session, never a request-body parameter, so a caller can never mint a token for any shadow account but their own. First provisions the shadow account if it doesn't already exist (`src/matrix/provisioning.ts`), then mints/caches the token (`src/matrix/token-minting.ts`). Never returns the Application Service token itself, only a token scoped to that one shadow account. Client SDKs use this to talk to Synapse directly (`sync`/`send`) once they hold a token. Response: `{ matrix_access_token, matrix_user_id }`.

**`PUT /matrix/transactions/{txnId}`** — Added 2026-07-16 (Phase 3 Tier 1 item 9) — already-implemented, previously undocumented. This is the wallet service's Matrix Application Service transaction-push endpoint: the `url` the AS registration file points Synapse at, so Synapse `PUT`s every event relevant to this AS's namespaces here. Bearer-`hs_token`-authenticated per the Matrix AS spec (Synapse authenticates itself with a bearer token equal to this AS's own `hs_token`, as either an `Authorization: Bearer <token>` header or an `access_token` query param); rejects with `401` on mismatch. Full event-driven bridge logic (parsing/acting on the pushed transaction body) is explicitly out of scope for the current implementation — clients talk to Synapse directly for `sync`/`send` once they hold a token from `POST /matrix/token` above. This handler only acknowledges receipt (`{}`, `200`) so Synapse doesn't retry the same transaction.

### 7.11 Holder Details

*Specified 2026-12-11, not yet implemented.* Supports `specs/holder_details.md` §1 (photos) and §2 (backup and sync).

**`PUT /accounts/{wallet_id}/details`** — Session token, matching `wallet_id`. Request: `{ encrypted_details_blob }`, encrypted client-side under the keyring's `decryption_key`. Replaces the current `details_blobs` row under a new `details_blob_id`, broadcasts it to the federation, and instructs peers to delete the superseded one. Response: `{ details_blob_id }`.

**`GET /details/{wallet_id}`** — No auth, mirroring `GET /keyrings/{keyring_id}`. Returns `{ details_blob_id, encrypted_blob }` for the current blob held locally for that account, or `404`. Called by the holder's other devices to sync, and during recovery after the keyring is decrypted. Served by any federation member holding a replica. Also dispatchable through the OHTTP gateway (§7.9).

**`POST /federation/details`** / **`POST /federation/details/delete`** — Peer wallet-service signature (§6.5). Same shapes and idempotency as `/federation/keyrings` and `/federation/keyrings/delete`, with `details_blob_id` in place of `keyring_id`.

**`POST /accounts/{wallet_id}/photos`** — Session token, matching `wallet_id`. Request: `{ encrypted_blob }` (≤ 256 KB). Stores a `photo_blobs` row under a fresh random `blob_id`. Response: `{ blob_id, url }`, where `url` is `https://<this service>/photos/{blob_id}`. The service never receives the photo key.

**`GET /photos/{blob_id}`** — No auth. Returns the ciphertext with `Cache-Control: private` and no logging of the requester. Also dispatchable through the OHTTP gateway (§7.9), which is how conforming clients fetch it. `404` if deleted.

**`DELETE /accounts/{wallet_id}/photos/{blob_id}`** — Session token, matching `wallet_id` and the blob's owner. Deletes the blob. The holder's wallet calls this when a photo is replaced or removed. Photos are also deleted with the account. Recipients that already decrypted a photo keep their copy.

### 7.12 Devices and Transfer (Proposed)

*Proposed, not implemented.* Implements `wallet_backup_and_recovery.md` v0.5 §Keyring Key and Device Wrappers, Processes 4 and 5, and §The Device-Add Delay and the Transfer Window. All calls go through oblivious transport (§7.9).

**Proposed data model changes:**

- **`holder_devices`** (new) replaces `holder_accounts`' single `webauthn_*` columns: `id` (PK), `holder_id` (FK), `webauthn_credential_id` (unique), `webauthn_public_key`, `webauthn_sign_count`, `device_wrapper` (opaque ciphertext, §Keyring Key and Device Wrappers), `description`, `status` (`active` | `suspended` | `removed`), `suspended_until` (nullable), `added_via_transfer_id` (nullable), `added_via_recovery_id` (nullable, FK → `recovery_windows`; the early-approved recovery that added the device, 2026-12-14), `added_at`, `last_unlocked_at`. `POST /auth/passkey/login` accepts any `active` credential for the `wallet_id`; `GET /accounts/{wallet_id}/service-secret` also returns the session's own `device_wrapper`.
- **`transfer_sessions`** (new): `transfer_id` (PK, random 128-bit), `wallet_id` (nullable until authorized), `target_entry` (opaque, MACed by the client), `authorization` (jsonb, nullable), `mailbox_blob` (nullable), `mailbox_read_key` (nullable, base64url, 32 bytes; migration `1772401500000_mailbox-read-proof`), `releases_at` (nullable), `status` (`open` | `authorized` | `released` | `completed` | `cancelled` | `expired`), `expires_at`, `created_at`. `mailbox_read_key` is `HKDF(transfer_secret)` (`wallet_backup_and_recovery.md §Byte Formats`, Mailbox read proof): it checks read proofs and cannot recover `transfer_secret`. `mailbox_blob` and `mailbox_read_key` are deleted when the target registers (`completed`), or the session is cancelled or expires; a read does not delete them (2026-12-13, spec change 1.10). Rows are deleted 24 hours after a terminal status.
- **`transfer_windows`** (new): `id`, `holder_id`, `opened_at`, `expires_at` (≤ 15 minutes after `opened_at`), `consumed_by` (nullable: a `transfer_id` or `recovery_id`).
- **`pending_security_actions`** (new): `id`, `holder_id`, `kind` (`device_add` | `device_removal_final` | `notification_channels_change` | `backup_removal` | `backup_add`), `ref` (the transfer, device or backup affected; for `backup_add` the `backup_id` the registration will get), `payload` (jsonb; for `backup_add` the whole registration, whose `wrapped_blob` stays opaque; at most one pending `backup_add` per account carries a given `cancel_credential`, partial unique index `pending_security_actions_backup_add_cancel_credential_key`, seventh review), `execute_at`, `status` (`pending` | `executed` | `cancelled` | `failed`), `cancelled_by` (nullable), `failed_at` and `failure_reason` (nullable). One row per delayed action, so cancellation has a single endpoint. *(`backup_add` added 2026-12-13, step 1.10.)* *`failed` (2026-12-14, fifth review, code-only; migration `1772402100000_backup-id-unique-and-action-failures`):* due actions are applied each under its own savepoint, in the transaction that claims them. An action whose effect raises (for example a `backup_add` whose `backup_id` is already a registration) is rolled back to its savepoint alone and marked `failed`, with `failed_at` and a short `failure_reason` (the SQLSTATE and message, never a payload), and logged (`security_action_failed`). It never took effect, is not retried, and can no longer be cancelled (`410`). The holder's other due actions, every other holder's in the scheduled sweep, and the handlers that run due actions first are not affected. A partial unique index allows one live (not cancelled) `backup_add` per `ref`.
- **`backup_registrations.cancel_credential`** (new, jsonb): `{ webauthn_credential_id, webauthn_public_key }` for the backup factor. Unique per account among live registrations and pending `backup_add`s (2026-12-14, seventh review, §7.4).

**`POST /accounts/{wallet_id}/transfer-window`** — Primary card key signs a keyring challenge (§7.3) and `TransferWindow { wallet_id, opened_at, expires_at }`. Requires a session token issued within the last 5 minutes (the client-side card-use check, `wallet_backup_and_recovery.md §The Device-Add Delay and the Transfer Window`, is a fresh passkey login). Rejects `expires_at` more than 15 minutes out. Creates the window and notifies every channel. Response: `{ transfer_window_id, expires_at }`.

**`POST /transfer`** — No auth (the target does not yet know which card it is joining). Rate limit: 5 per hashed IP per hour. Request: `{ target_entry }`. Creates an `open` session that expires in 10 minutes unless authorized. Response: `{ transfer_id, expires_at }`.

**`GET /transfer/{transfer_id}/target`** — No auth (possession of `transfer_id` from the QR code is the capability; the client trusts only the MAC inside `target_entry`). `410` once expired or cancelled.

**`POST /accounts/{wallet_id}/transfer`** — Primary card key signs a keyring challenge and `DeviceAddAuthorization` (`wallet_id`, `transfer_id`, `target_kem_pk_hash`, `target_webauthn_credential_id`, `transfer_window_id?`, `authorized_at`). Requires a session token issued within the last 5 minutes. `409` if a recovery window is pending for `wallet_id`. If `transfer_window_id` names an open, unconsumed window for this account, sets `releases_at = now` and consumes the window; otherwise sets `releases_at = now + 72h` and creates a `device_add` row in `pending_security_actions`. Notifies every channel either way. Response: `{ releases_at, security_action_id? }`.

**`PUT /transfer/{transfer_id}/payload`** — Session token for the authorizing `wallet_id`. Request: `{ mailbox_blob, mailbox_read_key }` (`mailbox_blob` ≤ 64 KiB; `mailbox_read_key` exactly 32 bytes, base64url, `400` otherwise). Requires `status: authorized`. A retried upload with the same blob and key succeeds; anything else is `409`.

**`GET /transfer/{transfer_id}/payload`** — Requires `Authorization: TransferRead <issued_at>.<mac>`, a proof of knowing `transfer_secret` checked against `mailbox_read_key` (`wallet_backup_and_recovery.md §Byte Formats`, Mailbox read proof; `issued_at` within ±5 minutes). The service never sees `transfer_secret`. In order:
- `404` unknown transfer; `410` cancelled, expired or `completed` (the device registered, the mailbox is gone).
- `425` with `Retry-After` while the session is `open` or no payload has been uploaded. No proof is checked: there is nothing to protect.
- `401` if the proof is missing, malformed, outside the time window or wrong. When the proof is refused only for its `issued_at` (too old or from the future), the body also carries `server_time` (the service clock, milliseconds since the epoch) so the client can tell a wrong device clock from a wrong secret. Each failed proof counts against the client's hashed IP (20 per hour) and the transfer (20 per hour); once either is over its limit, a failed proof gets `429` with `Retry-After` instead of `401`. A valid proof is checked first and is never refused by these counters, so a stranger cannot lock the holder out. Under oblivious transport the IP is the relay's.
- `425` with `Retry-After` before `releases_at`.
- Otherwise returns `{ mailbox_blob }` and sets `status: released`. The blob stays: the target can read it again (for example after a crash) until it registers.

The read proof stops anyone who knows only `transfer_id` (2026-12-13, spec change 1.10; before this a single unauthenticated read returned and deleted it). Someone who photographed the QR code or the 24 words also has `transfer_secret` and can make read proofs, but what they read is ciphertext only the target device's ML-KEM key opens, and no read deletes the mailbox (2026-12-13, second review: this paragraph used to say a QR photographer could not read it).

**`POST /accounts/{wallet_id}/devices`** — Primary card key signs a keyring challenge. Request: `{ transfer_id, webauthn_credential_id, webauthn_public_key, device_wrapper, description }`. Requires a `released` transfer session for `wallet_id` whose authorized `target_webauthn_credential_id` matches. Inserts an `active` `holder_devices` row, sets the session `completed`, deletes `mailbox_blob` and `mailbox_read_key`, and returns a session token. Does not touch `service_secret`, the keyring or backups.

*With `recovery_id` instead of `transfer_id` (2026-12-14, fourth review; `wallet_backup_and_recovery.md` Process 2d step 6).* Request: `{ recovery_id, webauthn_credential_id, webauthn_public_key, description, challenge, signature }`, a signed action, purpose `recovery-device-register`, over `{ wallet_id, recovery_id, webauthn_credential_id, webauthn_public_key, description }` (§6.1). No `device_wrapper` (`400`; giving both ids is `400` too). `404` for an unknown account or a recovery of another account; `410` if it was cancelled; `403` if it was not approved early (it completes with the rotation, §7.3) or if the credential or public key is not the recovering device's; `409` if it was already spent or the credential is already a device. In one transaction the service spends the recovery (`rotation_used_at`, status `released`), inserts the device `active` with no wrapper and `added_via_recovery_id`, then notifies every channel (`device_added`, with the 7-day reversal deadline) and returns a session token. The device then installs its own wrapper from that session with `PUT /accounts/{wallet_id}/keyring`, `rotate_service_secret: false`, its `device`, and the current keyring blob unchanged (§7.3). `service_secret`, the keyring, other devices, backups and pending actions are untouched. A device added this way can be reversed with a backup factor within 7 days, as a transfer-added one can.

**`GET /accounts/{wallet_id}/devices`** — Session token. Lists devices (`id`, `description`, `status`, `added_at`, `last_unlocked_at`), never wrappers.

**`DELETE /accounts/{wallet_id}/devices/{device_id}`** — Either (a) account key over `DeviceRemoval` plus a session token, or (b) `{ action, challenge, assertion }`: a WebAuthn assertion against any backup registration's `cancel_credential` over a challenge from `POST /accounts/{wallet_id}/security-challenge` issued for this same `action` and `device_id`. `action` is `reverse` or `restore` (required, `400` otherwise); a challenge issued for one action and device is refused for any other. Behavior by case:
- (a), removing the session's own device: `removed` immediately (retire).
- (a), removing another device: `suspended` immediately (its logins and wrapper fetches are refused), with a `device_removal_final` action executing at +72h. Notifies every channel.
- (b) `reverse`: a device added through a transfer, or by an early-approved recovery, within the last 7 days, `active` or `suspended`, becomes `removed` immediately and any pending `device_removal_final` for it is cancelled. Notifies every channel (`device_add_reversed`). Any other device: `403`. The synced passkey can't reverse a device that a YubiKey restored (`403`, 2026-12-14), nor a device that a recovery started with a YubiKey added (`added_via_recovery_id`; `403`, 2026-12-14, fifth review): a device a recovery added is weighed as that recovery's backup, the same rule as cancelling the recovery, whether or not that backup is still registered.
- (b) `restore`: a `suspended` device returns to `active`, its pending removal is cancelled, and the device that removed it is suspended in turn (OQ-DEVICE-4; the issuer's suspension records the restoring backup, `caused_by_backup_id`). Any other device: `403`. The synced passkey can't restore a device whose suspension a YubiKey restore caused (`403`, 2026-12-14): the synced passkey never overrides a YubiKey, since it is on the devices a thief would hold.

**`POST /accounts/{wallet_id}/security-challenge`** — No auth, no rate limit (2026-12-13, second review). Request: `{ kind: "device" | "security_action" | "recovery", target_id, action?, webauthn_credential_id? }`; `action` (`reverse` | `restore`) is required with `kind: "device"` and refused otherwise; `webauthn_credential_id` (the recovering device's credential, base64url) is required with `kind: "recovery"` and refused otherwise (third review). `404` for an unknown account. The challenge is bound to `device:<action>:<target_id>`, `security_action:<target_id>` or `recovery:<backup_id>:<webauthn_credential_id>`. For `recovery`, `allowed_credentials` lists only that backup's own credential (empty for a paper backup). It is stateless: `0x01 ‖ expires_at (u64, ms) ‖ 16-byte nonce ‖ HMAC-SHA-256(key, those bytes ‖ 0x00 ‖ wallet_id ‖ 0x00 ‖ binding)`, base64url, where `key` is derived by HKDF-SHA-256 from the service's session-token secret (info `wallet-service-security-challenge-v1`). It expires 5 minutes after issue and is spent, once, when an assertion over it is checked (`spent_security_challenges`, §5), whether that assertion succeeds or not. Issuing stores nothing, so there is nothing to rate-limit and nothing a stranger can use up. Response: `{ challenge, allowed_credentials, expires_at }`.

*Failed backup-factor assertions (2026-12-13, second review).* `DELETE /accounts/{wallet_id}/devices/{device_id}` (b) and `POST /security-actions/{id}/cancel` with a backup factor check the challenge's MAC, binding and expiry, spend it, then verify the assertion. Every failure counts against the `wallet_id`: 20 per hour. Once over the limit a failure gets `429` with `Retry-After` instead of `401`/`403`. A valid assertion is always checked and never refused by this counter, so someone who only knows a `wallet_id` cannot block the holder's reverse, restore or cancel. *(Before this, `security-challenge` itself was limited per client IP, which under oblivious transport is the relay's: ten calls an hour from anyone blocked every holder.)*

**`POST /security-actions/{id}/cancel`** — Either a account key signature over `{ security_action_id }` together with `Authorization: Bearer` carrying the session of an **active device** of the account, or a backup-factor WebAuthn assertion (no session). *(2026-12-14, fifth review: before, the account key alone was enough. A recovery does not change it, so a thief keeps it; the rotation removes his devices, and with them this power.)* Without such a session the primary-key path is `401` (`403` for a token of another card), checked before the signature, so the refused call spends no challenge. **A `backup_removal` is cancelled only by the account key together with an active device's session** (2026-12-14, seventh review). Any backup-factor assertion on a `backup_removal`, whichever backup it names (its own or another's) and whatever its type, is `403` (message prefix `backup_removal_needs_primary_key`), checked right after the assertion is verified and before the action's status is answered (so a cancelled removal is `403` to it too, never `200`). *(The fifth review refused only the asserting backup's own removal, so two synced passkeys a thief held could each cancel the other's. A `paper` backup has no `cancel_credential` and never asserts.)* Cancelling the `device_removal_final` of a device a YubiKey restore suspended restores it, so the synced passkey is refused there with `403` (2026-12-14). Cancels a `pending` action; for `device_add`, also deletes the mailbox blob and read key and sets the transfer `cancelled`; a cancelled `backup_add` never creates its registration. Notifies every channel. Idempotent; `410` once executed or `failed`.

**`PUT /accounts/{wallet_id}/backups/{backup_id}/notification-channels`** and **`DELETE /accounts/{wallet_id}/backups/{backup_id}`** — Session token plus account key signature. Create `notification_channels_change` / `backup_removal` actions executing at +72h, notifying the *existing* channels. Not affected by transfer windows. A **`yubikey`** backup that started a recovery that is still `pending` cannot be removed until that recovery ends (2026-12-13, step 1.10; YubiKey only since 2026-12-14, fifth review): the `DELETE` is refused with `409`, and a `backup_removal` that falls due while such a recovery is pending waits until an hour after the recovery's window closes, then is checked again. A recovery whose window has passed without being released counts as ended (2026-12-13, second review), so an abandoned recovery no longer blocks the removal. A `synced_passkey` or `paper` backup is removed whatever its recoveries, and the removal cancels its pending recovery windows: the account key can cancel such a recovery anyway (§7.4), so the block protected nothing, and it let a thief holding the old synced passkey keep the holder from removing it by starting recoveries.

---

## 8. Error Codes

The wallet service does not use a single uniform `{ error: CODE }` shape the way the relay does (`relay.md §10`) — most endpoints throw an H3 error with a `statusMessage` string. Status codes in use, by condition:

| Status | Meaning | Representative endpoints |
|---|---|---|
| 200 | Success | Most `GET`/`POST` endpoints |
| 202 | Accepted, queued for delivery | `POST /messages` |
| 204 | Success, no body | `POST /cards/.../uuids`, `DELETE /cards/.../subcards/{subwallet_id}` |
| 400 | Missing/malformed required field, or invalid format (e.g., `subwallet_id` not 0x-prefixed 32-byte hex) | Most endpoints with a request body |
| 401 | Invalid or expired challenge/signature/assertion/credential; missing or wrong admin key; missing or wrong mailbox read proof; missing or bad backup-factor proof (`backup_proof_rejected`) | Any signed-envelope or session-authenticated endpoint, `GET /transfer/{transfer_id}/payload`, `POST /accounts/{wallet_id}/recovery` |
| 403 | Session token or envelope payload doesn't authorize the requested `wallet_id`/`subwallet_id`; a rotation's `device` is not the device that started the recovery; a backup factor's cancel of a `backup_removal` (`backup_removal_needs_primary_key`) | `GET /accounts/{wallet_id}/service-secret`, sub-card lifecycle endpoints, `PUT /accounts/{wallet_id}/keyring` |
| 404 | Unknown `wallet_id`, `backup_id`, `recovery_id`, `keyring_id`, or UUID; sub-card never registered | Most lookup endpoints |
| 409 | Account/credential already exists; recovering credential belongs elsewhere (`recovering_credential_conflict`); `stale_keyring` (`expected_keyring_id` is not current); a backup's `cancel_credential` is already another live backup's or pending add's of the account (`cancel_credential_taken`) | `POST /accounts`, `POST /accounts/{wallet_id}/recovery`, `PUT /accounts/{wallet_id}/keyring` |
| 410 | Card migrated (with redirect hint); recovery window cancelled or no longer cancellable; UUID already consumed | `POST /messages`, `POST /recovery/{recovery_id}/cancel`, delivery-path UUID handling |
| 425 | Recovery window's 72 hours has not yet elapsed (`Retry-After` header present) | `GET /recovery/{recovery_id}/release` |
| 429 | Rate limit exceeded (`Retry-After` header present) | `POST /accounts/challenge`, `POST /accounts`, `POST /accounts/{wallet_id}/recovery` (valid proofs over the daily limit, or failed attempts over the hourly limit), `GET /accounts/{wallet_id}/service-secret`, `POST /bindings/announce`, `GET /transfer/{transfer_id}/payload` (failed read proofs), `DELETE /accounts/{wallet_id}/devices/{device_id}` and `POST /security-actions/{id}/cancel` (failed backup-factor assertions) |
| 503 | Dependency (Postgres or `SecretsBackend`) unhealthy | `GET /health` |

---

## 9. Open Questions

**OQ-WALLET-1: `POST /messages` has no sender authentication.** The endpoint accepts routing envelopes from "peer wallet services" by convention, but nothing in the route logic verifies the caller is actually a known peer (contrast with `POST /bindings/announce` and `POST /federation/keyrings*`, which both require a peer wallet-service signature). Worth confirming whether this is an intentional trust boundary (any HTTPS caller can enqueue a message addressed to a card this instance holds, relying on E2E encryption to make an unauthenticated message harmless beyond queue-filling) or a gap to close alongside the other federation endpoints' auth model.

**OQ-WALLET-2: Old backup registrations are not revoked on keyring rotation.** `wallet_backup_and_recovery.md` Process 3 Step 13 calls for revoking old backup registrations after post-recovery re-registration; this is not implemented (confirmed against `wallet-service/docs/operations.md`'s known-gaps section). Mitigated in practice — the old `keyring_id` is deleted from every federation member on rotation, so even an unrevoked old backup registration's release would hand back a `keyring_id` no instance can serve — but the registration itself remains queryable and its notification channels remain live. Not a currently-exploitable gap, but a real divergence from the spec worth closing.

**OQ-WALLET-3: No automated keyring-blob reconciliation.** A federation member that misses a delete broadcast (e.g., was down at the time) retains a stale `keyring_id` replica indefinitely; no reconciliation sweep exists to catch this.

**OQ-WALLET-4: Audit-log test coverage gap.** See §4 — `test/audit-log-schema.test.ts`'s scan roots (`server/routes/messages`, `server/routes/cards`) no longer include the files where device-IO logging actually happens post-refactor (`src/routes/*.ts`). Content is currently compliant on manual review; the automated guarantee is narrower than it was designed to be.

**OQ-WALLET-5: `SECRETS_BACKEND=kms` deployments depend on an out-of-repo AWS KMS key policy.** The application-level access pattern is reviewed (`docs/security-review-cp3.md`); the actual IAM restriction to only this service's identity is an operator responsibility this spec cannot verify.

**OQ-WALLET-6: Open-offer hosting and claim-link serving.** *Closed 2026-12-06 (wallet v1 D18):* the press named in an offer hosts it (`press.md §5.2`, `POST /open-offer` and `GET /open-offer/:offer_id`), and hosted claim links go through the login router's `/offer` route to the recipient's wallet (`login_router.md §3a`). The wallet service hosts nothing for open offers; a link's optional `w` parameter names the wallet service a new wallet is set up with. Inbound targeted-offer delivery and SCIP/audit-record delivery remain ordinary encrypted messages over `POST /messages` (§7.6).

**OQ-WALLET-8: Multi-device and transfer (§7.12) are proposed only.** `POST /recovery/{recovery_id}/approve` and the §7.12 endpoints describe `wallet_backup_and_recovery.md` v0.5 and have no implementation yet. Moving from `holder_accounts`' single credential to `holder_devices` needs a schema migration and a client-side keyring re-key (that spec's §Keyring Key and Device Wrappers, OQ-DEVICE-5). Other open design points are OQ-DEVICE-1 to 4 in that spec.

**OQ-WALLET-9: Finding an account from the backup factor alone (third 1.10 review, 2026-12-13; resolved 2026-12-14, fourth review).** *Resolved without a lookup route:* the synced passkey's user handle and the paper sheet (QR and account words) carry `card_hash` and `backup_id` (`wallet_backup_and_recovery.md §Recovery Ids`), and `POST /accounts/{card_hash}/backups` takes a client-chosen `backup_id` so they can be written before registration. The original question follows. D19 and D20 let a wallet app on a fresh device find the account from the synced passkey's account locator or the paper code's `account_tag`, with no `card_hash` or `backup_id`. Neither was built, and the third review moved every recovery onto `POST /accounts/{card_hash}/recovery` with a proof bound to `card_hash` and `backup_id`, so the app must keep those two (they are not secret) outside the keyring. A lookup route can be added later, as long as it ends in the same bound proof and never takes the paper secret's `initiation_proof` in the clear.

**OQ-WALLET-7: `card_migration.md` §6's "old wallet service" behavior is not confirmed as implemented.** That section requires the old wallet service, on receiving a valid migration announcement, to (a) forward any queued, undelivered messages for the migrated card to the new wallet service by re-posting each routing envelope, and (b) remove the card from its local store. `POST /bindings/announce`'s implementation (§7.5) updates the routing table on acceptance but contains no message-forwarding step, and this service has no per-card "local store" concept distinct from `message_queue`/`uuid_pools` rows keyed by `card_hash` to remove. Worth confirming whether this is a genuine gap against `card_migration.md` §6 or whether the old-wallet-service side of migration was deliberately deferred.
