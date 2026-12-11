# Wallet Backup and Recovery — Process Spec

**Version:** 0.5 (draft)  
**Date:** 2026-12-11  
**Status:** Draft  

> **Terminology note.** This spec now uses "card" as the canonical term per the Naming Convention.

**Changelog (spec-consistency Phase 2):** Fix #2 — reworded §Keyring Storage and Replication to say keyring broadcast reuses the same peer list (not the same channel/endpoint) as `CardBindingAnnouncement` fanout, citing `wallet.md §7.5`'s actual separate `/federation/keyrings*` endpoints; Fix #56 — added a UUID registration step to Process 3 for newly-registered device sub-cards (`notification_relay.md §Process 1`); Fix #60 — updated Process 1 Steps 3-6 and Process 3 Step 10 to describe the real two-call service_secret/keyring bootstrap sequence (`wallet.md §7.2-7.3`; `wallet_sdk.md §5.3/§5.6`); Fix #61 — reworded the Error Paths "attacker completed recovery" row to reflect the default issuer-only 9xx authorization model; Fix #62 — corrected Process 3 Step 12's sub-card revocation code selection (811 vs. 810) per `subcard_creation_policy.md`/`wallet_sdk.md §6.4`. See `plans/spec-consistency/inconsistencies/phase-2-consolidated-fixes.md`.

**Changes from v0.4:** Added Process 4 (device-to-device wallet transfer), which moves the wallet from a device that can still unlock the master key to a new phone or desktop with no 72-hour wait, and Process 2c (early approval of a pending recovery from such a device). Added §Device Transfer Security Trade-offs. The old device's role in Processes 2a/2b is unchanged: it can still only cancel a recovery, and approving one early is a separate, explicit action (Process 2c).

**Changes from v0.3:** Corrected the backup-registration wire format (Process 1, Steps 13-14) to match the implemented field names (`wrapped_blob`, `cancellation_pubkey`), and named the master card key as the cancellation credential.

**Changes from v0.2:** The keyring blob no longer lives on IPFS (see `ARCHITECTURE.md` ADR-009-AMEND). It is stored in traditional, deletable storage and replicated across every wallet service in the federation, identified by `keyring_id` (a content hash) instead of an IPFS CID. Rotation now triggers a synchronized delete of the superseded version across the federation, rather than relying on IPFS unpinning.

---

## Overview

A card holder's wallet contains the private keys for every card they control. Loss of the wallet means loss of access to all cards and any services authenticated with them. This spec covers six processes: initial wallet setup with backup registration, synced passkey recovery (default), YubiKey recovery (opt-in upgrade), early approval of a pending recovery from an existing device, post-recovery re-registration, and device-to-device transfer when the old device is still available.

**Which process applies.** Processes 2a/2b are for a holder who has *lost* the device that can unlock the master key; they wait 72 hours because nothing present can prove the holder is who they claim to be. Process 4 is for a holder who still has that device (switching phones, or moving the wallet from a phone to a desktop): the old device proves control of the master key directly, so no waiting period applies. Process 2c covers the overlap, where a holder started 2a/2b on a new device and then found the old one.

The security model: the wallet is encrypted with a key that requires both a passkey (device-bound) and a service secret (held by the primary service). Neither alone is sufficient to decrypt. The encrypted keyring is replicated across every wallet service in the federation (see "Keyring Storage and Replication" below), so recovery does not depend on any single operator remaining available. Recovery is enabled by a wrapped copy of the decryption key held at the backup service, unwrappable by a second credential the holder registers at setup.

---

## Keyring Storage and Replication

The keyring blob (the append-only encrypted store of the holder's master card private keys, ADR-009) is stored using ordinary, deletable storage — not IPFS — at **every wallet service in the federation**:

- The blob is identified by `keyring_id = keccak256(encrypted_blob)`, a content hash used as a lookup key and integrity check, not an IPFS CID.
- Whenever a holder's primary service creates or updates the keyring (initial setup, or re-encryption after rotation/recovery), it stores the blob locally and broadcasts it — alongside its `keyring_id` — to every other wallet service in the federation. This broadcast reuses the same **peer list** already maintained for `CardBindingAnnouncement` fanout (`specs/process_specs/message_routing.md §Wallet Service Registry`), but is structurally separate from that fanout: it is sent via its own dedicated endpoints, `POST /federation/keyrings` (replicate) and `POST /federation/keyrings/delete` (delete the superseded version), each authenticated by the same peer-wallet-service signature scheme (`wallet.md §6.5`) and documented as distinct message shapes/verification functions in `wallet.md §7.5`. Each receiving operator stores its own copy, keyed by `keyring_id` and associated with the holder's `card_hash`.
- When the keyring is replaced (re-encrypted under a new `decryption_key`, e.g. during post-recovery re-registration), the broadcast also instructs every federation member to **delete its copy of the previous `keyring_id`**. Unlike the prior IPFS-based design, this deletion is a deliberate, synchronized operation across the whole federation, not a best-effort unpin that other parties may have already cached around.
- At recovery time, the holder's client may fetch the keyring blob by `keyring_id` from **any** reachable wallet service holding a replica — not necessarily the original primary service. This is what preserves the "recovery is independent of the primary service" property without using IPFS.

**Recovery tiers:**

| Tier | Mechanism | Security | Setup friction | Recovery friction |
|---|---|---|---|---|
| Default | Synced passkey (iCloud / Google) | Medium | None — automatic | Low — any device on same account |
| Upgrade | YubiKey | High | Hardware required | Low — present YubiKey + PIN |

Both tiers use the same 72-hour cancellation window and notification flow. They can be registered simultaneously; either suffices to recover. A holder who still has a device that can unlock the master key does not need either tier: see Process 4 (direct transfer) and Process 2c (early approval).

---

## Actors

| Actor | Role |
|---|---|
| **Holder** | The card owner setting up or recovering their wallet |
| **Primary service** | Holds `service_secret`; never sees the wallet's plaintext or decryption key |
| **Backup service** | Holds wrapped decryption key blob(s); manages the 72-hour cancellation window |
| **Synced passkey** | A WebAuthn platform credential backed up to iCloud Keychain or Google Password Manager; syncs to any device on the same account; requires biometric auth to use |
| **YubiKey** | Hardware token held by the holder; opt-in upgrade over synced passkey |
| **Source device** | (Process 2c, 4) A device that can currently unlock the keyring with its device-bound passkey and the primary service's `service_secret`, and therefore reconstruct the master card key |
| **Target device** | (Process 4) The phone or desktop the wallet is moving to |

---

## Process 1: Initial Wallet Setup

This flow runs when a new holder creates their first wallet, or when an existing holder sets up wallet infrastructure on a new primary service.

### Steps

**Wallet creation:**

1. The client generates a **master card keypair** (ML-DSA-44):
   - Private key is held in memory only during this step.
   - The keypair will serve as the holder's root identity.

2. The user creates a **device-bound passkey** via the device authenticator (WebAuthn platform authenticator — Face ID, Touch ID, Windows Hello, etc.). This passkey is bound to this device and this application origin; it is used for daily operations and is not backed up.

3. The client calls `POST /accounts/challenge` to obtain a challenge, then signs it with the freshly generated master card key and calls `POST /accounts` — the first call of a required **two-call bootstrap sequence** (`wallet.md §7.2-7.3`). This call registers the account and WebAuthn credential and submits a provisional `encrypted_keyring_blob` (necessarily provisional — see Step 4 — since the real `decryption_key` cannot be computed until this call returns). The primary service generates a `service_secret` — a random 256-bit value stored server-side, associated with the holder's account — and returns it, along with `keyring_id` and a session token, in the response. The service never sees any key material.

4. The **keyring decryption key** is derived:
   ```
   decryption_key = KDF(device_passkey_output, service_secret)
   ```
   Neither `device_passkey_output` alone nor `service_secret` alone can reconstruct `decryption_key`. This is the real `decryption_key`; it cannot be computed until Step 3's `service_secret` is known, which is why Step 3's submitted blob was provisional.

5. The keyring is finalized as an append-only encrypted blob:
   - The blob contains the master card private key, keyed by card address.
   - The blob is re-encrypted with the real `decryption_key` from Step 4 (AES-GCM).
   - The client makes the **second** bootstrap call, `PUT /accounts/{card_hash}/keyring`, with the re-encrypted blob and `rotate_service_secret: false` — installing the final blob under a new `keyring_id` without triggering a second, uninvited `service_secret` rotation (`wallet.md §7.3`). The primary service stores the blob and broadcasts it to every other wallet service in the federation (see "Keyring Storage and Replication" above).
   - `keyring_id` is stored by the primary service, associated with the holder's account.

6. The master card private key is cleared from memory after the keyring is posted.

**Device sub-card setup:**

7. The client generates a **device sub-card keypair** in secure device storage:
   - Apple devices: Secure Enclave.
   - Other devices: TPM-backed Keystore.
   - The private key is scoped to this application and cannot be exported.

8. The master card key is accessed from the keyring (decrypted using `decryption_key`):
   - The master key signs a sub-card registration binding the device sub-card to the master.
   - The master key is cleared from memory after signing.

9. The sub-card registration is posted on Arbitrum One, linking the sub-card's registry address to the master card's registry address.

10. Routine operations (signing messages, accepting cards) now use the device sub-card key. The master key remains in the encrypted keyring and is accessed only for high-stakes operations (creating new sub-cards, key rotation).

**Synced passkey backup registration (default — automatic):**

11. The client automatically creates a **synced passkey** against the same application origin. Unlike the device-bound passkey in Step 2, this passkey is stored in iCloud Keychain (Apple) or Google Password Manager (Android) and syncs to any device logged into the same account. Biometric auth is required to use it on any device.

12. The client wraps `decryption_key` with the synced passkey output:
    ```
    wrapped_decryption_key_cloud = AES-GCM.Encrypt(synced_passkey_output, decryption_key)
    ```

13. The client sends the encrypted blob to the backup service:
    ```
    { type: "synced_passkey", wrapped_blob, keyring_id, notification_channels, cancellation_pubkey }
    ```
    `cancellation_pubkey` is the holder's master card key (ML-DSA-44 public key) — the credential used to authorize cancellation in Process 2a/2b below. The backup service stores the blob and returns a **backup registration confirmation**. The backup service never sees `decryption_key` in plaintext.

**YubiKey backup registration (opt-in upgrade):**

14. The holder may optionally register a YubiKey for higher-security recovery. Steps:
    - The holder inserts their YubiKey.
    - The client derives a wrapping key from the YubiKey (PIN required): the YubiKey computes a device-scoped derivation; the result is used as a wrapping key.
    - The client wraps `decryption_key`: `wrapped_decryption_key_yubikey = AES-GCM.Encrypt(yubikey_derived_key, decryption_key)`.
    - The client sends the encrypted blob to the backup service:
      ```
      { type: "yubikey", wrapped_blob, keyring_id, notification_channels, cancellation_pubkey }
      ```
    - The backup service stores this blob alongside (or instead of) the synced passkey blob.

15. The holder stores the YubiKey in a safe, separate location from their primary device.

Both blobs may be registered simultaneously. Either suffices for recovery independently.

---

## Process 2a: Synced Passkey Recovery (Default)

This flow runs when the holder has lost their primary device and has a synced passkey registered. It is available to all holders by default.

### Preconditions

- The holder has a synced passkey registered (automatic for all wallets created under this spec).
- The holder's Apple or Google account is accessible on the new device.
- The backup service is reachable.
- At least one notification channel is configured.

### Steps

**Initiation:**

1. On the new device, the holder signs into their Apple or Google account. The synced passkey replicates automatically via iCloud Keychain or Google Password Manager.

2. The holder opens the wallet app and initiates recovery. The app contacts the backup service and identifies the account.

3. The backup service simultaneously sends recovery initiation notifications to all configured channels:
   - Email.
   - SMS.
   - HTTPS webhook (if configured).
   - Secondary contacts (if configured).

   Notifications include: timestamp, backup service identity, recovery method used ("synced passkey"), and a cancellation link/code.

**Cancellation window:**

4. The backup service waits **72 hours** for a valid cancellation. A cancellation is valid if it is signed by the registered cancellation credential — the holder's master card key (`cancellation_pubkey`, registered at backup time, Process 1 Step 13).

5. If a cancellation is received:
   - The backup service aborts the recovery and notifies the holder via all channels.
   - The holder should treat their Apple/Google account as potentially compromised and rotate their account credentials.
   - The holder should also rotate any sub-cards registered under the wallet.

**Key release (after 72-hour window):**

6. If no cancellation is received after 72 hours, the backup service releases:
   - The `keyring_id` of the encrypted keyring blob.
   - The `wrapped_decryption_key_cloud` blob.

**Decryption:**

7. The holder's client fetches the encrypted keyring blob by `keyring_id` from any reachable wallet service in the federation — the original primary service is not required, since the blob is replicated across all federation members (see "Keyring Storage and Replication").

8. The app requests the synced passkey. The device prompts biometric auth (Face ID, Touch ID, fingerprint). On success, the synced passkey output unwraps `decryption_key`:
   ```
   decryption_key = AES-GCM.Decrypt(synced_passkey_output, wrapped_decryption_key_cloud)
   ```
   The synced passkey private key never leaves the device.

9. The client decrypts the keyring blob using `decryption_key`. The full wallet — master card private keys and all associated card private keys — is now accessible.

10. Recovery is complete. Proceed to Process 3 (post-recovery re-registration).

### Security notes

- An attacker who compromises the holder's Apple/Google account can initiate this recovery flow. The 72-hour window and multi-channel notification give the holder time to cancel.
- After account entry, biometric auth is enforced on the attacker's device (their biometrics), so the synced passkey is usable — account compromise is a meaningful threat.
- The `service_secret` from the primary service is still required to re-derive `decryption_key` for the new daily-use passkey during re-registration (Process 3), providing a second factor an account attacker must also compromise.
- Holders with high-security needs should register a YubiKey (Process 2b) and optionally disable the synced passkey recovery path.

---

## Process 2b: YubiKey Recovery (Opt-In Upgrade)

This flow runs when the holder has a YubiKey registered and prefers the higher-security recovery path, or when their synced passkey is unavailable (e.g., they have switched Apple/Google accounts).

### Preconditions

- The holder has a registered YubiKey and knows its PIN.
- The backup service is reachable.
- At least one notification channel is configured.

### Steps

**Initiation:**

1. The holder presents their YubiKey to the backup service (via the wallet client or a recovery web interface).

2. The backup service simultaneously sends recovery initiation notifications to all configured channels:
   - Email.
   - SMS.
   - HTTPS webhook (if configured).
   - Secondary contacts (if configured).

   Notifications include: timestamp, backup service identity, recovery method used ("YubiKey"), and a cancellation link/code.

**Cancellation window:**

3. The backup service waits **72 hours** for a valid cancellation. A cancellation is valid if it is signed by the registered cancellation credential — the holder's master card key (`cancellation_pubkey`, registered at backup time, Process 1 Step 14).

4. If a cancellation is received:
   - The backup service aborts the recovery and notifies the holder via all channels.
   - The holder must treat the old YubiKey as potentially compromised and register a new one.
   - The holder should also rotate any sub-cards registered under the wallet.

**Key release (after 72-hour window):**

5. If no cancellation is received after 72 hours, the backup service releases:
   - The `keyring_id` of the encrypted keyring blob.
   - The `wrapped_decryption_key_yubikey` blob.

**Decryption:**

6. The holder's client fetches the encrypted keyring blob by `keyring_id` from any reachable wallet service in the federation — the original primary service is not required.

7. The holder presents the YubiKey (PIN required). The client sends the `wrapped_decryption_key_yubikey` to the YubiKey. The YubiKey decapsulates it locally and returns the `decryption_key`. The private key of the YubiKey never leaves the device.

8. The client decrypts the keyring blob using `decryption_key`. The full wallet is now accessible.

9. Recovery is complete. Proceed to Process 3 (post-recovery re-registration).

---

## Process 2c: Early Approval of a Pending Recovery from an Existing Device

This flow runs when a recovery (Process 2a or 2b) is pending and the holder finds, or regains access to, a device that can still unlock the master key. It ends the 72-hour wait early. Where the holder has the old device *before* starting recovery, Process 4 is preferred: it does not depend on the synced passkey or YubiKey being usable on the new device, and it never opens a recovery window that an attacker could race.

### Preconditions

- A recovery window is pending (Process 2a Step 3 or 2b Step 2 has run) and has not been cancelled or released.
- The holder has a source device that can unlock the keyring (device-bound passkey user verification + a fresh `service_secret` fetch from the primary service).

### Steps

1. The recovering (new) device displays the pending `recovery_id` and its `expires_at`, as a QR code and as a short human-readable code. The recovery notifications sent in Process 2a Step 3 / 2b Step 2 also carry the `recovery_id`.

2. On the source device, the holder chooses "Approve recovery" and scans or enters the code. The source device fetches the window's details from the backup service (recovery method, initiation time, and the coarse location and device description supplied at initiation, if any) and shows them to the holder alongside a warning that approving gives the recovering device full control of the wallet.

3. The holder confirms with **fresh user verification** on the source device (device-bound passkey assertion; native clients SHOULD require biometrics rather than allowing a device-passcode fallback for this step). The source device unlocks the keyring, reconstructs the master card key, and signs an approval:
   ```
   RecoveryApproval = { recovery_id, card_hash, approved_at }
   signature = ML-DSA-44.Sign(master_sk, canonical(RecoveryApproval))
   ```
   The master key is cleared from memory immediately after signing.

4. The source device sends `{ approval, signature }` to the backup service (`POST /recovery/{recovery_id}/approve`, `wallet.md §7.4`). The backup service verifies the signature against the backup registration's `cancellation_pubkey` (the same credential that authorizes cancellation), marks the window releasable now, and notifies every configured channel that the recovery was approved early from an existing device.

5. The recovering device's next `GET /recovery/{recovery_id}/release` returns the wrapped blob immediately. Recovery continues at Process 2a Step 7 / 2b Step 6, then Process 3.

### Security notes

- Approval uses exactly the credential that can already cancel, so it grants no authority the master key does not already have: anyone who can produce this signature could equally run Process 4 or rotate the master key.
- Approval and cancellation are both one-shot. Once a window is approved it can no longer be cancelled, and once cancelled it can no longer be approved.
- In Process 3 Step 12, because the source device is still in the holder's hands, its sub-card SHOULD be revoked with **811** (or kept, see Process 4 Step 13), not 810.

---

## Process 3: Post-Recovery Re-registration

After either recovery path, the holder re-establishes their wallet on a new primary service to restore the dual-factor encryption model.

### Steps

10. The holder registers with a **new primary service**, via the same two-call bootstrap sequence used in Process 1 Steps 3–5 (`wallet.md §7.2-7.3`; `wallet_sdk.md §5.3/§5.6`):
    - Creates a new device-bound passkey on the new device.
    - First call: registers/re-registers with the new service, which mints a new `service_secret` (`rotate_service_secret: true`, the default), invalidating every session token previously issued for this `card_hash`.
    - A new `decryption_key` is derived from the new passkey and the new `service_secret`.
    - The keyring blob is re-encrypted under the new `decryption_key`. Second call: `PUT /accounts/{card_hash}/keyring` with `rotate_service_secret: false` installs this re-encrypted blob under a new `keyring_id` without triggering a further, uninvited rotation of the `service_secret` it was just encrypted under. This second call also broadcasts the new blob to every wallet service in the federation and instructs all federation members to delete their copy of the previous `keyring_id`.

11. The holder registers new **device sub-cards** for their new device(s):
    - Generate a new device sub-card keypair in the new device's secure storage.
    - Access the master key from the recovered keyring.
    - Sign a new sub-card registration and post it on Arbitrum One.
    - Clear the master key from memory.
    - For each newly-registered sub-card, run UUID pool registration against the new wallet service (`notification_relay.md §Process 1`, `POST /cards/{card_hash}/subcards/{subcard_hash}/uuids`). Without this step, the new sub-card is active on-chain but has no UUID pool at any wallet service and cannot receive messages.

12. **Deregister potentially-compromised sub-cards:**
    - For each device sub-card that was active on the lost device: submit a revocation intent via the card update flow (see `card_updates.md`), selecting the code based on the scenario (`subcard_creation_policy.md`; `wallet_sdk.md §6.4`) — code **811** ("app installation lost or uninstalled") if there is no reason to suspect the sub-card's signing key was extracted before the device was lost, or code **810** ("sub-card's signing key compromised") if key compromise is suspected. A lost-or-stolen device more often warrants 810 than 811, since the device leaving the holder's control is itself grounds for suspecting key exposure; the holder should default to 810 unless they have specific reason for confidence the key was never at risk.

13. **Update backup registrations:**
    - Register a new synced passkey blob under the new `decryption_key` (Process 1, Steps 11–13).
    - If a YubiKey is registered, re-wrap under the new `decryption_key` (Process 1, Steps 14–15).
    - Revoke the old backup registrations at the backup service.

---

## Postconditions (Processes 2a–3)

- The holder's wallet is accessible from the new device.
- All compromised device sub-cards are revoked.
- The wallet is protected again by the dual-factor encryption model (new passkey + new service secret).
- Backup registration(s) are updated under the new decryption key.

---

## Process 4: Device-to-Device Transfer (Old Device Available)

This flow moves the wallet from a source device that can still unlock the master key to a target device, with no waiting period. It covers phone to phone, phone to desktop, desktop to phone and desktop to desktop: the protocol is the same in every direction, and only the platform providers differ (see "Desktop targets" below).

The result is a **move of master-key custody**: after the transfer, the target device is the only device whose passkey can unlock the keyring. The holder may keep using the source device for routine operations through its existing device sub-card (Step 13), since routine operations never need the master key. Holding the master key on two devices at once is out of scope for this version (see Open Questions).

### Preconditions

- The source device can unlock the keyring: its device-bound passkey is registered with the primary service and the primary service is reachable.
- Both devices are online. They do not need to be on the same network; all traffic goes through the primary service's transfer mailbox over oblivious transport (ADR-007).
- The target device has a platform authenticator that supports the WebAuthn PRF extension for the new device-bound passkey, or the holder uses a roaming authenticator (security key) as the target's device passkey.
- No recovery window is pending for this `card_hash`. If one is, the source device is offered a choice: cancel it (it was not the holder) or approve it (Process 2c), before a transfer can start.

### Steps

**Pairing (target displays, source scans):**

1. On the target device, the holder installs or opens the wallet app and chooses "Move my wallet from another device". The target device:
   - generates an ephemeral **ML-KEM-768** keypair (`target_kem_pk`, `target_kem_sk`), held in memory only;
   - generates a random 128-bit `transfer_secret`;
   - opens a transfer mailbox at the primary service it is pointed at (`POST /transfer`, `wallet.md §7.11`), receiving a `transfer_id` that expires in **10 minutes**;
   - uploads `target_kem_pk`, a short device description (e.g. "Chrome on Windows", "iPhone") and its capabilities (PRF-capable device passkey available, hardware-backed key storage available) to the mailbox, MACed under `transfer_secret` so the source can detect substitution;
   - displays a QR code containing `{ v: 1, transfer_id, service_url, transfer_secret }`.

   The QR code carries no key material that unlocks anything by itself: `transfer_secret` only authenticates the target's public key and derives the confirmation code.

2. On the source device, the holder chooses "Move wallet to a new device" and scans the QR code. Scanning a desktop screen with a phone covers the phone-to-desktop case directly. If the source device has no camera (moving from a desktop), the target displays the same payload as a **12-word code** (`transfer_id` and `transfer_secret` encoded in a word list) that the holder types into the source.

3. The source device fetches `target_kem_pk` and the device description from the mailbox and verifies the MAC under `transfer_secret`. A mismatch aborts the transfer.

**Confirmation:**

4. Both devices derive and display a 6-digit **confirmation code**:
   ```
   confirmation_code = truncate6(HKDF-SHA3-256(ikm=transfer_secret, salt=transfer_id, info="card-protocol-transfer-confirm-v1" || target_kem_pk))
   ```
   The source device shows the confirmation code, the target's device description, and a plain warning: "This will move your whole wallet to this new device. This phone will no longer be able to approve new apps or recover your wallet. Only continue if you are holding both devices." The holder confirms the codes match, and chooses whether to keep this device's wallet sub-card for routine use or retire it (Step 13).

5. The holder authorizes with **fresh user verification** on the source device: a new device-bound passkey assertion (`POST /auth/passkey/login`), even if the app is already unlocked. Native clients SHOULD require biometrics for this step, not a device-passcode fallback, where the platform allows it.

**Handoff:**

6. The source device fetches `service_secret` (`GET /accounts/{card_hash}/service-secret`), derives `decryption_key`, fetches and decrypts the keyring, and reconstructs the master card key.

7. The source device signs a transfer authorization with the master key and submits it to the primary service (`POST /accounts/{card_hash}/transfer`, `wallet.md §7.11`):
   ```
   TransferAuthorization = {
     card_hash, transfer_id,
     target_kem_pk_hash = keccak256(target_kem_pk),
     source_subcard_hash,           // the source device's own wallet sub-card
     keep_source_subcard: bool,     // Step 13
     authorized_at, expires_at      // expires_at ≤ authorized_at + 10 minutes
   }
   ```
   The primary service verifies the signature against `master_pubkey`, checks that the mailbox is open and that `target_kem_pk_hash` matches the key the target uploaded, binds the authorization to the mailbox, and **immediately notifies every channel configured on the holder's backup registrations**: time, target device description, and how to respond if the holder did not do this (Error Paths).

8. The source device encrypts the handoff payload to the target:
   ```
   (kem_ct, shared) = ML-KEM-768.Encaps(target_kem_pk)
   k = HKDF-SHA3-256(ikm=shared, salt=transfer_secret, info="card-protocol-transfer-v1")
   payload = { card_hash, keyring_plaintext, keyring_id, backup_registrations_meta, source_subcard_hash, keep_source_subcard }
   mailbox_blob = kem_ct || AES-256-GCM.Encrypt(k, payload, aad=transfer_id)
   ```
   `keyring_plaintext` is the decrypted keyring (master card private keys keyed by card address). `backup_registrations_meta` is the list of existing backup registrations' `backup_id`, `type` and `notification_channels`, without any `wrapped_blob`. The source device uploads `mailbox_blob` to the mailbox, then clears the master key, `decryption_key` and `keyring_plaintext` from memory.

   The primary service sees only ciphertext. An attacker who reads the QR code but not `target_kem_sk` cannot decrypt the payload; an attacker who substitutes their own `target_kem_pk` fails the MAC check in Step 3 and produces a different confirmation code in Step 4.

**Target re-registration:**

9. The target device downloads `mailbox_blob` (the mailbox deletes it on first successful read), decapsulates with `target_kem_sk`, decrypts, and destroys `target_kem_sk`.

10. The target device creates its own **device-bound passkey** (with the PRF extension) and installs it, in the same provisional/final two-call shape Process 1 and Process 3 use:
    - First call: `PUT /accounts/{card_hash}/credential` (`wallet.md §7.11`), signed by the master key over a fresh keyring challenge, with the new `webauthn_credential_id`/`webauthn_public_key` and `transfer_id`. The primary service replaces the account's WebAuthn credential, mints a new `service_secret`, and **invalidates every session token for this `card_hash`**, including the source device's. It returns the new `service_secret` and a session token for the target.
    - The target derives `decryption_key' = KDF(new_device_passkey_output, new_service_secret)` and encrypts `keyring_plaintext` under it.
    - Second call: `PUT /accounts/{card_hash}/keyring` with `rotate_service_secret: false`, installing the re-encrypted blob under a new `keyring_id`. As in Process 3, this broadcasts the new blob to the federation and deletes the superseded `keyring_id` everywhere.

    From this point the source device's passkey can no longer derive a working `decryption_key`: the credential it is registered as has been replaced and the `service_secret` it pairs with no longer exists. The primary service closes the transfer mailbox.

11. The target device registers its own **device sub-card** exactly as in Process 3 Step 11 (keypair in the target's secure storage, master-key-signed registration on Arbitrum One, UUID pool registration with the wallet service).

12. The target device re-registers **backups** under `decryption_key'` (Process 1 Steps 11–14) and revokes the old backup registrations:
    - Notification channels carry over unchanged from `backup_registrations_meta`. The transfer flow MUST NOT change notification channels; a holder who wants different channels changes them afterwards through the normal settings flow, which notifies the old channels first.
    - A synced passkey is created with whatever synced passkey provider the target platform offers (see "Desktop targets"). If the target has none, the client MUST NOT finish the transfer until the holder registers a YubiKey backup instead, or uses a phone's synced passkey through the platform's cross-device (hybrid) passkey flow where that flow supports PRF.
    - The superseded `keyring_id` was deleted in Step 10, so the old backup registrations can no longer recover anything. Until Step 12 completes, the holder has no working recovery backup; the client keeps the master key unlocked only for as long as this step takes, and retries on failure rather than abandoning it (see Error Paths).

13. **Source device sub-card.** According to `keep_source_subcard` (chosen by the holder on the source in Step 4):
    - **Keep** (e.g. moving the wallet to a desktop but still messaging from the phone): the source device's sub-card stays active. The source device continues routine signing and message receipt but can no longer reach the master key, so it can no longer approve new apps, create sub-cards, rotate keys, or cancel a recovery.
    - **Retire** (default when moving to a replacement phone): the target device, holding the master key, submits a revocation intent for `source_subcard_hash` with code **811** (installation key lost or uninstalled, `subcards.md §Sub-Card Revocation`), not 810: the source was in the holder's hands throughout, so there is no reason to suspect the sub-card key was extracted. The source device also deregisters its UUID pool (`DELETE /cards/{card_hash}/subcards/{subcard_hash}`, signed with its own sub-card key) and deletes its local keyring cache and wallet state.
    - Sub-cards that *other apps* on the source device hold are not affected by the wallet transfer. Those apps re-request sub-cards on the target the usual way if the holder installs them there (`key_rotation.md §1.5`), and their old sub-cards are revoked with 811 only when the holder retires the source device.

14. The target device clears the master key from memory. The transfer is complete.

### Desktop targets

The protocol is the same for a desktop target. The platform-specific parts are the target's providers:

| Concern | Phone target | Desktop target |
|---|---|---|
| Device-bound passkey (PRF) | Platform authenticator (Face ID / Touch ID, Android biometrics) | Windows Hello, or Touch ID in a native macOS app. A Linux desktop, or any desktop without a PRF-capable platform authenticator, uses a roaming security key as its device passkey. |
| Synced passkey backup | iCloud Keychain / Google Password Manager | iCloud Keychain (macOS), Google Password Manager (Chrome on Windows, macOS, Linux), or a third-party passkey provider that supports PRF. Windows Hello passkeys are device-bound and cannot serve as the synced backup. |
| Device sub-card key storage | Secure Enclave / StrongBox or TEE Keystore | Secure Enclave (native macOS app), TPM via the platform crypto provider (Windows). A browser-only wallet has no non-exportable key storage and MUST NOT act as a transfer target. |
| Sub-card attestation | T2 where the platform supports it | Often T1 only. A policy that does not accept T1 will reject the desktop's sub-card request; the transfer itself still completes, and the client tells the holder which cards cannot be used from the desktop. |
| Pairing | Scan target's QR with source camera | Phone source scans the desktop's QR; a desktop source with no camera uses the 12-word code |

PRF support differs by browser, OS version and passkey provider and changes often, so clients MUST feature-detect it (a real assertion returning PRF output) before Step 10 rather than relying on a platform list.

### Postconditions

- The target device holds the only device-bound passkey that, with the new `service_secret`, can unlock the keyring.
- Every session token issued before the transfer is invalid; the source device cannot fetch the new `service_secret`.
- The superseded keyring blob is deleted across the federation, and backups are re-registered under the new `decryption_key` with unchanged notification channels.
- The source device's wallet sub-card is either still active for routine use (keep) or revoked with code 811 (retire).
- Every configured notification channel has been told that a transfer took place.

---

## Device Transfer Security Trade-offs

Processes 2c and 4 remove the 72-hour delay whenever the master key can be reconstructed on an existing device. That changes what an attacker gains from that device.

**1. Stolen, unlocked source device.** An attacker who holds the source device and can pass its user verification (the holder's biometrics, or the device passcode where the platform falls back to it) can move the whole wallet to their own device in minutes, with no window for the holder to cancel. This is not new authority: such an attacker can already reconstruct the master key on the device today and use it directly. What transfer adds is convenience for the attacker, and lock-out for the holder: after Step 10 the holder's own device can no longer unlock the keyring, and because the master key is also the recovery *cancellation* credential, the attacker can cancel every recovery the holder starts afterwards. Mitigations in this spec: fresh user verification at Step 5, a biometrics-only requirement where the platform allows it, immediate notification on every channel (Step 7), and channels that the transfer cannot change (Step 12). The holder's remaining recourse is the existing full-compromise path: ask each card's issuer for a 910 revocation and successor cards (Error Paths), plus issuer-initiated recovery rotation (`key_rotation.md §2.6`). See Open Questions for an optional delay and a backup-factor-only cancellation credential, either of which would close the lock-out.

**2. Phishing with a QR code.** An attacker can show the holder a QR code ("scan to verify your membership") that is actually a transfer target they control. The confirmation code does not help here, because the attacker's own device displays the matching code. Mitigations: the source flow is reached only from an explicit "Move wallet to a new device" screen (the wallet's general QR scanner MUST NOT accept transfer payloads), the warning in Step 4 says the holder must be holding both devices, and the device description from the target is shown before confirmation.

**3. Interception.** An attacker who photographs the QR code (`transfer_secret`) but does not control the target cannot read the payload, which is encrypted to `target_kem_sk`. An attacker who substitutes their own public key in the mailbox fails the MAC check (Step 3) and produces a different confirmation code (Step 4). The primary service and relay see only ciphertext and timing.

**4. Window with no working backup.** Between Step 10 (the old keyring is deleted federation-wide) and Step 12 (new backups registered), the only copy of the decryption path is on the target. If the target is lost in that window, the wallet is unrecoverable. Process 3 has the same window today. Clients finish Step 12 before showing the transfer as complete, and a federation implementation MAY defer the delete broadcast until a new backup registration references the new `keyring_id` (see Open Questions).

**5. Early approval (Process 2c).** Approval uses the same signature that already cancels, so it adds no authority. It does let a thief holding the old device approve a recovery the thief started from a compromised Apple or Google account, but that thief could equally run Process 4 directly.

---

## Open Questions

- **OQ-TRANSFER-1: Optional transfer delay.** Should a holder be able to opt into a waiting period for transfers (for example 24 hours, cancellable from any backup factor), trading instant transfer for protection against a stolen unlocked device?
- **OQ-TRANSFER-2: Cancellation credential.** Recovery cancellation is signed by the master key, which an attacker who completes a transfer also holds. Should a backup factor (YubiKey, or the synced passkey) also be able to cancel, or to reverse a transfer within a short window?
- **OQ-TRANSFER-3: Master key on more than one device.** `holder_accounts` stores one WebAuthn credential, and `decryption_key` is derived from one device passkey, so only one device can hold master-key access at a time. Supporting several would mean a random `decryption_key` wrapped once per device passkey, a multi-credential account model in `wallet.md`, and a per-device revocation story. Until then, "keep" in Step 13 is the way to use two devices.
- **OQ-TRANSFER-4: Deferred keyring delete.** Should `PUT /accounts/{card_hash}/keyring` defer the federation delete of the superseded `keyring_id` until a backup registration references the new one (Trade-off 4)? This would also close the same window in Process 3.

---

## Key Security Properties

| Property | Mechanism |
|---|---|
| Primary service cannot read the wallet | `decryption_key = KDF(passkey_output, service_secret)`; service holds only `service_secret` |
| Backup service cannot read the wallet | Backup service holds wrapped blobs only; unwrapping requires the holder's synced passkey or YubiKey |
| Synced passkey theft requires Apple/Google account access | Account compromise is needed to access the synced passkey; biometric auth is then enforced on the attacker's device |
| YubiKey theft cannot immediately compromise wallet | 72-hour cancellation window; multi-channel notification allows the holder to abort |
| Account compromise alone does not decrypt the wallet | `service_secret` from the primary service is still required during re-registration |
| Lost synced passkey + lost device | Holder must switch recovery to YubiKey path, or re-enroll after regaining Apple/Google account access |
| Lost YubiKey + lost device (no synced passkey) | No recovery path; synced passkey default prevents this for most users |
| Transfer requires the master key, not just possession of the source device | The source device must pass fresh user verification and reconstruct the master key to sign `TransferAuthorization` (Process 4 Steps 5–7) |
| Transfer payload is readable only by the target | ML-KEM-768 encapsulation to an ephemeral key the target never uploads anywhere except the MACed mailbox entry; the primary service sees only ciphertext |
| Transfer cannot redirect alerts | Notification channels carry over unchanged; every channel is notified at authorization time (Process 4 Steps 7, 12) |
| Master key is cold during routine operations | All routine signing uses device sub-card keys; master key accessed only for sub-card creation and rotation |

---

## Error Paths

| Condition | Resolution |
|---|---|
| Passkey creation fails | Use a different device or browser; passkey is device- and origin-bound |
| Primary service unavailable during setup | Cannot complete wallet setup without a service secret; choose an available primary service |
| Synced passkey unavailable (e.g., account switched) | Use YubiKey recovery path if registered; otherwise recover Apple/Google account first |
| YubiKey PIN forgotten | YubiKey recovery is blocked; use synced passkey recovery path instead |
| Keyring blob unavailable from any federation member | Retry against other wallet services in the federation holding a replica; if no federation member has it (last resort), the keyring blob must be re-derived from any surviving private key material (manual recovery) |
| Cancellation window expires and holder did not intend recovery | Holder must immediately rotate all card sub-cards that may have been exposed; treat master keys as compromised; issue successor cards as needed |
| Transfer notification received and the holder did not start it | Treat as full wallet compromise: request 910 revocations from each card's issuer (row below) and issuer-initiated recovery rotation (`key_rotation.md §2.6`). If the transfer is still before Process 4 Step 10, the holder can stop it by signing in on the source device, which shows the pending transfer with a Cancel action that closes the mailbox. |
| Transfer mailbox expires (10 minutes) before the target reads the payload | No state has changed at the primary service except the closed mailbox; start again from Step 1 |
| Target fails between Process 4 Step 10's two calls | Retry the second call with the same re-encrypted blob; the target still holds `keyring_plaintext` in memory. If the target app was killed, the wallet is in the same state as a lost device: recover through Process 2a/2b (the old backups still point at the old `keyring_id`, which is not deleted until the second call succeeds) |
| Target has no PRF-capable authenticator | The source refuses to send the payload (the target reports its capabilities in the mailbox entry); use a security key as the target's device passkey |
| Recovery completed by attacker before holder notices | Under the default authorization model (`card_updates.md §Phase 3 Step 7`: 9xx by issuer only, absent a policy override), the holder cannot unilaterally post a 910 revocation. The holder must request a 910 (full wallet compromise suspected) revocation from each affected card's policy issuer and work with them to obtain successor cards; this may differ if a specific policy's `revocation_permissions` grants broader 9xx authority. |

---

## Related Specs

- `open_offer_acceptance_new_wallet.md` — wallet creation as part of first card acceptance
- `open_offer_acceptance_existing_wallet.md` — keyring update flow for existing holders, including recovery-triggered keyring updates
- `card_updates.md` — submitting sub-card revocation intents post-recovery
- `card_protocol_spec.md §3` — full feature spec for keychain setup and backup
- `specs/object_specs/wallet.md` — wallet service wire protocol (challenge/response, session tokens, keyring/recovery endpoints) implementing this spec's processes; §7.4 `POST /recovery/{recovery_id}/approve` and §7.11 transfer endpoints (proposed) implement Processes 2c and 4
- `specs/object_specs/wallet_sdk.md` — §5.8 (proposed) client functions for Processes 2c and 4
- `specs/key_rotation.md §1.5, §3` — sub-card replacement on a new device; keyring re-encryption
- `specs/subcards.md §Sub-Card Revocation` — code 811 for a retired source device's sub-card
