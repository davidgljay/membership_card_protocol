# Wallet Backup and Recovery — Process Spec

**Version:** 0.5 (draft)  
**Date:** 2026-12-11  
**Status:** Draft  

> **Terminology note.** This spec now uses "card" as the canonical term per the Naming Convention.

**Changelog (spec-consistency Phase 2):** Fix #2 — reworded §Keyring Storage and Replication to say keyring broadcast reuses the same peer list (not the same channel/endpoint) as `CardBindingAnnouncement` fanout, citing `wallet.md §7.5`'s actual separate `/federation/keyrings*` endpoints; Fix #56 — added a UUID registration step to Process 3 for newly-registered device sub-cards (`notification_relay.md §Process 1`); Fix #60 — updated Process 1 Steps 3-6 and Process 3 Step 10 to describe the real two-call service_secret/keyring bootstrap sequence (`wallet.md §7.2-7.3`; `wallet_sdk.md §5.3/§5.6`); Fix #61 — reworded the Error Paths "attacker completed recovery" row to reflect the default issuer-only 9xx authorization model; Fix #62 — corrected Process 3 Step 12's sub-card revocation code selection (811 vs. 810) per `subcard_creation_policy.md`/`wallet_sdk.md §6.4`. See `plans/spec-consistency/inconsistencies/phase-2-consolidated-fixes.md`.

**Changes from v0.4:** Several devices can now hold the wallet at once. The keyring is encrypted under a random `decryption_key`, wrapped separately for each device (§Keyring Key and Device Wrappers). Added Process 4 (add a device from an existing one, phone or desktop), Process 5 (remove a device) and Process 2c (early approval of a pending recovery). Adding a device waits 72 hours by default, cancellable from any device or any backup factor; **Settings → Transfer to a new device** opens a short window in which an add completes immediately (§The Device-Add Delay and the Transfer Window). Backup factors can now cancel and reverse device adds. Added §Device Security Trade-offs and open questions.

**Changes from v0.3:** Corrected the backup-registration wire format (Process 1, Steps 13-14) to match the implemented field names (`wrapped_blob`, `cancellation_pubkey`), and named the primary card key as the cancellation credential.

**Changes from v0.2:** The keyring blob no longer lives on IPFS (see `ARCHITECTURE.md` ADR-009-AMEND). It is stored in traditional, deletable storage and replicated across every wallet service in the federation, identified by `keyring_id` (a content hash) instead of an IPFS CID. Rotation now triggers a synchronized delete of the superseded version across the federation, rather than relying on IPFS unpinning.

---

## Overview

A card holder's wallet contains the private keys for every card they control. Loss of the wallet means loss of access to all cards and any services authenticated with them. This spec covers initial wallet setup with backup registration, synced passkey recovery (default), YubiKey recovery (opt-in upgrade), early approval of a pending recovery from an existing device, post-recovery re-registration, adding a device from an existing one, and removing a device.

**Which process applies.** Processes 2a/2b are for a holder who has *lost* every device that can unlock the wallet; they wait 72 hours because nothing present can prove the holder is who they claim to be. Process 4 is for a holder who still has such a device (a new phone, or adding a desktop): the existing device proves control of the primary card key directly. It also waits 72 hours by default, unless the holder starts it from **Settings → Transfer to a new device**. Process 5 removes a device that is retired, lost or not the holder's. Process 2c covers the overlap, where a holder started 2a/2b on a new device and then found an old one.

The security model: the wallet is encrypted with a key that each device can unlock only with both its own passkey (device-bound) and a service secret (held by the primary service). Neither alone is sufficient to decrypt. The encrypted keyring is replicated across every wallet service in the federation (see "Keyring Storage and Replication" below), so recovery does not depend on any single operator remaining available. Recovery is enabled by a wrapped copy of the decryption key held at the backup service, unwrappable by a second credential the holder registers at setup.

---

## Keyring Storage and Replication

The keyring blob (the append-only encrypted store of the holder's primary card private keys, ADR-009) is stored using ordinary, deletable storage — not IPFS — at **every wallet service in the federation**:

- The blob is identified by `keyring_id = keccak256(encrypted_blob)`, a content hash used as a lookup key and integrity check, not an IPFS CID.
- Whenever a holder's primary service creates or updates the keyring (initial setup, or re-encryption after rotation/recovery), it stores the blob locally and broadcasts it — alongside its `keyring_id` — to every other wallet service in the federation. This broadcast reuses the same **peer list** already maintained for `CardBindingAnnouncement` fanout (`specs/process_specs/message_routing.md §Wallet Service Registry`), but is structurally separate from that fanout: it is sent via its own dedicated endpoints, `POST /federation/keyrings` (replicate) and `POST /federation/keyrings/delete` (delete the superseded version), each authenticated by the same peer-wallet-service signature scheme (`wallet.md §6.5`) and documented as distinct message shapes/verification functions in `wallet.md §7.5`. Each receiving operator stores its own copy, keyed by `keyring_id` and associated with the holder's `card_hash`.
- When the keyring is replaced (re-encrypted under a new `decryption_key`, e.g. during post-recovery re-registration), the broadcast also instructs every federation member to **delete its copy of the previous `keyring_id`**. Unlike the prior IPFS-based design, this deletion is a deliberate, synchronized operation across the whole federation, not a best-effort unpin that other parties may have already cached around.
- At recovery time, the holder's client may fetch the keyring blob by `keyring_id` from **any** reachable wallet service holding a replica — not necessarily the original primary service. This is what preserves the "recovery is independent of the primary service" property without using IPFS.

**Recovery tiers:**

| Tier | Mechanism | Security | Setup friction | Recovery friction |
|---|---|---|---|---|
| Default | Synced passkey (iCloud / Google) | Medium | None — automatic | Low — any device on same account |
| Upgrade | YubiKey | High | Hardware required | Low — present YubiKey + PIN |

Both tiers use the same 72-hour cancellation window and notification flow. They can be registered simultaneously; either suffices to recover. A holder who still has a device that can unlock the primary card key does not need either tier: see Process 4 (direct transfer) and Process 2c (early approval).

## Keyring Key and Device Wrappers

*New in v0.5.* So that more than one device can unlock the wallet, `decryption_key` is a random 256-bit key rather than being derived from a single passkey. Each device holds a wrapped copy at the primary service:

```
decryption_key          = random 256 bits, generated at wallet setup (Process 1 Step 4)
device_wrap_key_i       = KDF(device_passkey_output_i, service_secret)
device_wrapper_i        = AES-256-GCM.Encrypt(device_wrap_key_i, decryption_key)
```

- The primary service stores each device's `webauthn_credential_id`, public key and `device_wrapper_i` (`wallet.md §5 holder_devices`). After passkey login with credential *i*, it returns `service_secret` and `device_wrapper_i`; the device derives `device_wrap_key_i` and unwraps `decryption_key`.
- The two-factor property holds per device: the primary service has `service_secret` and every wrapper but no passkey output; a device has its passkey output but not `service_secret`.
- Devices never persist `decryption_key` or the primary card key. Removing a device's credential and wrapper (Process 5) is therefore enough to stop it unlocking the wallet.
- Backup registrations wrap `decryption_key` itself (Process 1 Steps 12–14), so adding or removing a device does not touch backups or the keyring blob.
- Rotating `service_secret` (Process 3) invalidates every device wrapper. After recovery the account has one device, the recovering one; others are added again through Process 4.

**Migration from v0.4.** A v0.4 account has one credential and `decryption_key = KDF(passkey_output, service_secret)`. On first unlock after upgrading, the client generates a random `decryption_key`, re-encrypts the keyring under it (`PUT /accounts/{card_hash}/keyring`, `rotate_service_secret: false`), stores its own wrapper, and re-registers backups under the new key. See OQ-DEVICE-5.

---

## Actors

| Actor | Role |
|---|---|
| **Holder** | The card owner setting up or recovering their wallet |
| **Primary service** | Holds `service_secret`; never sees the wallet's plaintext or decryption key |
| **Backup service** | Holds wrapped decryption key blob(s); manages the 72-hour cancellation window |
| **Synced passkey** | A WebAuthn platform credential backed up to iCloud Keychain or Google Password Manager; syncs to any device on the same account; requires biometric auth to use |
| **YubiKey** | Hardware token held by the holder; opt-in upgrade over synced passkey |
| **Active device** | A device registered on the account with its own passkey and device wrapper; it can unlock the keyring and reconstruct the primary card key |
| **Source device** | (Process 2c, 4) The active device used to approve a recovery or add a device |
| **Target device** | (Process 4) The phone or desktop being added |

---

## Process 1: Initial Wallet Setup

This flow runs when a new holder creates their first wallet, or when an existing holder sets up wallet infrastructure on a new primary service.

### Steps

**Wallet creation:**

1. The client generates a **primary card keypair** (ML-DSA-44):
   - Private key is held in memory only during this step.
   - The keypair will serve as the holder's root identity.

2. The user creates a **device-bound passkey** via the device authenticator (WebAuthn platform authenticator — Face ID, Touch ID, Windows Hello, etc.). This passkey is bound to this device and this application origin; it is used for daily operations and is not backed up.

3. The client calls `POST /accounts/challenge` to obtain a challenge, then signs it with the freshly generated primary card key and calls `POST /accounts` — the first call of a required **two-call bootstrap sequence** (`wallet.md §7.2-7.3`). This call registers the account and WebAuthn credential and submits a provisional `encrypted_keyring_blob` (necessarily provisional — see Step 4 — since the real `decryption_key` cannot be computed until this call returns). The primary service generates a `service_secret` — a random 256-bit value stored server-side, associated with the holder's account — and returns it, along with `keyring_id` and a session token, in the response. The service never sees any key material.

4. The **keyring decryption key** is generated and wrapped for this device (see "Keyring Key and Device Wrappers"):
   ```
   decryption_key   = random 256 bits
   device_wrap_key  = KDF(device_passkey_output, service_secret)
   device_wrapper   = AES-256-GCM.Encrypt(device_wrap_key, decryption_key)
   ```
   Neither `device_passkey_output` alone nor `service_secret` alone can unwrap `decryption_key`. The wrapper cannot be computed until Step 3's `service_secret` is known, which is why Step 3's submitted blob was provisional. The client stores `device_wrapper` at the primary service in Step 5's call.

5. The keyring is finalized as an append-only encrypted blob:
   - The blob contains the primary card private key, keyed by card address.
   - The blob is re-encrypted with the real `decryption_key` from Step 4 (AES-GCM).
   - The client makes the **second** bootstrap call, `PUT /accounts/{card_hash}/keyring`, with the re-encrypted blob, this device's `device_wrapper`, and `rotate_service_secret: false` — installing the final blob under a new `keyring_id` without triggering a second, uninvited `service_secret` rotation (`wallet.md §7.3`). The primary service stores the blob and broadcasts it to every other wallet service in the federation (see "Keyring Storage and Replication" above).
   - `keyring_id` is stored by the primary service, associated with the holder's account.

6. The primary card private key is cleared from memory after the keyring is posted.

**Device sub-card setup:**

7. The client generates a **device sub-card keypair** in secure device storage:
   - Apple devices: Secure Enclave.
   - Other devices: TPM-backed Keystore.
   - The private key is scoped to this application and cannot be exported.

8. The primary card key is accessed from the keyring (decrypted using `decryption_key`):
   - The primary card key signs a sub-card registration binding the device sub-card to the primary card.
   - The primary card key is cleared from memory after signing.

9. The sub-card registration is posted on Arbitrum One, linking the sub-card's registry address to the primary card's registry address.

10. Routine operations (signing messages, accepting cards) now use the device sub-card key. The primary card key remains in the encrypted keyring and is accessed only for high-stakes operations (creating new sub-cards, key rotation).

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
    `cancellation_pubkey` is the holder's primary card key (ML-DSA-44 public key) — the credential used to authorize cancellation in Process 2a/2b below. *(v0.5)* The request also carries `cancel_credential`, the synced passkey's WebAuthn credential ID and public key, which lets this backup factor cancel and reverse device adds (see "The Device-Add Delay and the Transfer Window"). The backup service stores the blob and returns a **backup registration confirmation**. The backup service never sees `decryption_key` in plaintext.

**YubiKey backup registration (opt-in upgrade):**

14. The holder may optionally register a YubiKey for higher-security recovery. Steps:
    - The holder inserts their YubiKey.
    - The client derives a wrapping key from the YubiKey (PIN required): the YubiKey computes a device-scoped derivation; the result is used as a wrapping key.
    - The client wraps `decryption_key`: `wrapped_decryption_key_yubikey = AES-GCM.Encrypt(yubikey_derived_key, decryption_key)`.
    - The client sends the encrypted blob to the backup service:
      ```
      { type: "yubikey", wrapped_blob, keyring_id, notification_channels, cancellation_pubkey, cancel_credential }
      ```
      *(v0.5)* `cancel_credential` is a FIDO2 credential on the YubiKey, used the same way as the synced passkey's.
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

4. The backup service waits **72 hours** for a valid cancellation. A cancellation is valid if it is signed by the registered cancellation credential — the holder's primary card key (`cancellation_pubkey`, registered at backup time, Process 1 Step 13). *(v0.5)* A WebAuthn assertion against a `cancel_credential` of a **different** backup registration (for example, the YubiKey cancelling a recovery started with the synced passkey) is also a valid cancellation.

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

9. The client decrypts the keyring blob using `decryption_key`. The full wallet — primary card private keys and all associated card private keys — is now accessible.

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

3. The backup service waits **72 hours** for a valid cancellation. A cancellation is valid if it is signed by the registered cancellation credential — the holder's primary card key (`cancellation_pubkey`, registered at backup time, Process 1 Step 14). *(v0.5)* A WebAuthn assertion against a `cancel_credential` of a **different** backup registration (for example, the YubiKey cancelling a recovery started with the synced passkey) is also a valid cancellation.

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

This flow runs when a recovery (Process 2a or 2b) is pending and the holder finds, or regains access to, a device that can still unlock the primary card key. It ends the 72-hour wait early. Because approving a recovery is equivalent to adding a device immediately, it is available only inside a transfer window opened from **Settings → Transfer to a new device** (see "The Device-Add Delay and the Transfer Window"). Where the holder has the old device *before* starting recovery, Process 4 is preferred: it does not depend on the synced passkey or YubiKey being usable on the new device, and it keeps the old device working.

### Preconditions

- A recovery window is pending (Process 2a Step 3 or 2b Step 2 has run) and has not been cancelled or released.
- The holder has a source device that can unlock the keyring (device-bound passkey user verification + a fresh `service_secret` fetch from the primary service).

### Steps

1. The recovering (new) device displays the pending `recovery_id` and its `expires_at`, as a QR code and as a short human-readable code. The recovery notifications sent in Process 2a Step 3 / 2b Step 2 also carry the `recovery_id`.

2. On the source device, the holder opens **Settings → Transfer to a new device** (which opens a transfer window, Process 4 Step 1), chooses "Approve a recovery", and scans or enters the code. The source device fetches the window's details from the backup service (recovery method, initiation time, and the coarse location and device description supplied at initiation, if any) and shows them to the holder alongside a warning that approving gives the recovering device full control of the wallet.

3. The holder confirms with **fresh user verification** on the source device (device-bound passkey assertion; native clients SHOULD require biometrics rather than allowing a device-passcode fallback for this step). The source device unlocks the keyring, reconstructs the primary card key, and signs an approval:
   ```
   RecoveryApproval = { recovery_id, card_hash, transfer_window_id, approved_at }
   signature = ML-DSA-44.Sign(master_sk, canonical(RecoveryApproval))
   ```
   The primary card key is cleared from memory immediately after signing.

4. The source device sends `{ approval, signature }` to the backup service (`POST /recovery/{recovery_id}/approve`, `wallet.md §7.4`). The backup service verifies the signature against the backup registration's `cancellation_pubkey` (the same credential that authorizes cancellation), checks that `transfer_window_id` names an open transfer window for this account (and closes it), marks the recovery releasable now, and notifies every configured channel that the recovery was approved early from an existing device.

5. The recovering device's next `GET /recovery/{recovery_id}/release` returns the wrapped blob immediately. Recovery continues at Process 2a Step 7 / 2b Step 6, then Process 3.

### Security notes

- Approval needs the primary card key and an open transfer window, the same conditions as an immediate device add (Process 4), so it grants nothing an immediate add does not.
- Approval and cancellation are both one-shot. Once a window is approved it can no longer be cancelled, and once cancelled it can no longer be approved.
- In Process 3 Step 12, because the source device is still in the holder's hands, its sub-card SHOULD be revoked with **811**, not 810. Recovery rotates `service_secret`, so the source device must be added again through Process 4 if the holder wants to keep using it.

---

## Process 3: Post-Recovery Re-registration

After either recovery path, the holder re-establishes their wallet on a new primary service to restore the dual-factor encryption model.

### Steps

10. The holder registers with a **new primary service**, via the same two-call bootstrap sequence used in Process 1 Steps 3–5 (`wallet.md §7.2-7.3`; `wallet_sdk.md §5.3/§5.6`):
    - Creates a new device-bound passkey on the new device.
    - First call: registers/re-registers with the new service, which mints a new `service_secret` (`rotate_service_secret: true`, the default), invalidating every session token previously issued for this `card_hash`.
    - A new random `decryption_key` is generated and wrapped for the new device under its passkey and the new `service_secret` ("Keyring Key and Device Wrappers"). Rotating `service_secret` invalidates every other device's wrapper, so the account now has exactly one device; the primary service deletes the others' credentials. The holder adds further devices again through Process 4.
    - The keyring blob is re-encrypted under the new `decryption_key`. Second call: `PUT /accounts/{card_hash}/keyring` with `rotate_service_secret: false` installs this re-encrypted blob under a new `keyring_id` without triggering a further, uninvited rotation of the `service_secret` it was just encrypted under. This second call also broadcasts the new blob to every wallet service in the federation and instructs all federation members to delete their copy of the previous `keyring_id`.

11. The holder registers new **device sub-cards** for their new device(s):
    - Generate a new device sub-card keypair in the new device's secure storage.
    - Access the primary card key from the recovered keyring.
    - Sign a new sub-card registration and post it on Arbitrum One.
    - Clear the primary card key from memory.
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

## Process 4: Add a Device (Transfer from an Existing Device)

This flow puts the wallet on a new phone or desktop using a device that already holds it. The new device becomes an additional holder of the primary card key: it gets its own device wrapper (see "Keyring Key and Device Wrappers"), and the source device keeps working. A holder who is replacing a device runs this process and then removes the old device (Process 5).

The protocol is the same in every direction (phone to phone, phone to desktop, desktop to phone, desktop to desktop); only the platform providers differ (see "Desktop targets" below).

**Delay by default.** A new device does not receive the wallet until **72 hours** after the source authorizes it, unless the holder started the transfer from **Settings → Transfer to a new device**, which opens a short transfer window in which the add completes immediately. See "The Device-Add Delay and the Transfer Window" below.

### Preconditions

- The source device is an active device on the account (its passkey and device wrapper are registered) and the primary service is reachable.
- Both devices are online. They do not need to be on the same network; all traffic goes through the primary service's transfer mailbox over oblivious transport (ADR-007).
- The target device has a platform authenticator that supports the WebAuthn PRF extension, or the holder uses a roaming authenticator (security key) as the target's device passkey.
- No recovery window is pending for this `card_hash`. If one is, the source device is offered a choice first: cancel it (it was not the holder) or approve it (Process 2c).

### Steps

**Choosing the path (source device):**

1. On the source device, the holder either:
   - opens **Settings → Transfer to a new device** (the immediate path), or
   - chooses "Add a device" anywhere else in the app, or reaches the flow from the target's prompt (the delayed path).

   The immediate path asks for the **card-use check** (the same user verification as signing with a card; see "The Device-Add Delay and the Transfer Window"), so Step 6 below happens here, up front, and opens a **transfer window** at the primary service: the source signs `TransferWindow = { card_hash, opened_at, expires_at }` with the primary card key, with `expires_at` at most **15 minutes** later, and sends it to the primary service (`POST /accounts/{card_hash}/transfer-window`, `wallet.md §7.11`). The primary service notifies every configured channel that a transfer window was opened. The window closes when one device has been added through it or when it expires, whichever comes first.

**Pairing (target displays, source scans):**

2. On the target device, the holder opens the wallet app and chooses "Set up from another device". The target device:
   - creates its **device-bound passkey** now, with the PRF extension, and checks that PRF output is actually returned (a target without PRF stops here; see Error Paths);
   - generates an ephemeral **ML-KEM-768** keypair (`target_kem_pk`, `target_kem_sk`) and a random 128-bit `transfer_secret`;
   - stores `target_kem_sk` encrypted under a key derived from its new passkey's PRF output, so it survives the app being closed during a delayed add;
   - opens a transfer mailbox at the primary service (`POST /transfer`, `wallet.md §7.11`), receiving a `transfer_id`;
   - uploads `target_kem_pk`, the new passkey's `webauthn_credential_id` and public key, a short device description (e.g. "Chrome on Windows", "iPhone") and its capabilities (PRF available, hardware-backed key storage available), all MACed under `transfer_secret` so the source can detect substitution;
   - displays a QR code containing `{ v: 1, transfer_id, service_url, transfer_secret }`.

   The QR code carries nothing that unlocks the wallet: `transfer_secret` only authenticates the target's entry and derives the confirmation code. The mailbox must be paired within **10 minutes**.

3. The source device scans the QR code. Scanning a desktop screen with a phone covers phone-to-desktop directly. If the source has no camera (moving from a desktop), the target shows the same payload as a **12-word code** that the holder types into the source. The wallet's general-purpose QR scanner MUST NOT accept transfer payloads; only the add-device screens do.

4. The source fetches the target's entry and verifies the MAC under `transfer_secret`. A mismatch aborts the transfer.

**Confirmation:**

5. Both devices derive and show a 6-digit **confirmation code**:
   ```
   confirmation_code = truncate6(HKDF-SHA3-256(ikm=transfer_secret, salt=transfer_id, info="card-protocol-transfer-confirm-v1" || target_kem_pk))
   ```
   The source shows the code, the target's device description, whether the add will be immediate or delayed (with the date and time it will complete), and a plain warning: "This device will be able to use and control your whole wallet. Only continue if you are holding both devices." The holder confirms the codes match.

6. The holder authorizes with **fresh user verification** on the source (a new device-bound passkey assertion, even if the app is already unlocked). Native clients SHOULD require biometrics for this step rather than allowing a device-passcode fallback, where the platform allows it. On the immediate path this already happened in Step 1 and is not repeated if the window is still open.

**Handoff:**

7. The source unlocks the keyring (fetches `service_secret` and its device wrapper, unwraps `decryption_key`, decrypts the keyring) and signs a device-add authorization with the primary card key:
   ```
   DeviceAddAuthorization = {
     card_hash, transfer_id,
     target_kem_pk_hash = keccak256(target_kem_pk),
     target_webauthn_credential_id,
     transfer_window_id,          // present only on the immediate path
     authorized_at
   }
   ```
   It submits this to the primary service (`POST /accounts/{card_hash}/transfer`, `wallet.md §7.11`). The primary service verifies the signature against `master_pubkey`, checks the mailbox entry matches, and sets the add's `releases_at`:
   - **immediate path:** `releases_at = now`, if `transfer_window_id` names an open window for this account (the window is then closed);
   - **delayed path:** `releases_at = now + 72 hours`.

   It then notifies every configured channel: time, target device description, `releases_at`, and how to cancel.

8. The source encrypts the handoff payload to the target and uploads it to the mailbox:
   ```
   (kem_ct, shared) = ML-KEM-768.Encaps(target_kem_pk)
   k = HKDF-SHA3-256(ikm=shared, salt=transfer_secret, info="card-protocol-transfer-v1")
   payload = { card_hash, decryption_key, service_secret, keyring_id }
   mailbox_blob = kem_ct || AES-256-GCM.Encrypt(k, payload, aad=transfer_id)
   ```
   The source then clears the primary card key, `decryption_key`, `service_secret` and the keyring plaintext from memory. If `service_secret` is rotated before the target registers (a recovery completes in the meantime), Step 11 fails and the add must be started again. The primary service holds `mailbox_blob` and **does not release it before `releases_at`**. The primary service sees only ciphertext.

**Waiting period (delayed path only):**

9. Until `releases_at`, the pending add can be cancelled (`POST /security-actions/{id}/cancel`, `wallet.md §7.11`) by:
   - any active device on the account (primary card key signature), or
   - any backup factor: the synced passkey or the YubiKey, by a WebAuthn assertion against the `cancel_credential` registered with the backup (Process 1 Steps 13–14).

   Cancelling deletes `mailbox_blob` and notifies every channel. The target shows the pending state and the time remaining. If the target app is closed, it resumes at Step 10 the next time it opens after `releases_at`.

**Target registration:**

10. After `releases_at`, the target unlocks `target_kem_sk` with its passkey (biometric prompt), downloads `mailbox_blob` (deleted on first successful read), decapsulates and decrypts it, and destroys `target_kem_sk`.

11. The target registers itself as a device (`POST /accounts/{card_hash}/devices`, `wallet.md §7.11`):
    - It fetches `keyring_id`'s blob from any federation member, decrypts it with `decryption_key`, and reconstructs the primary card key.
    - Using `service_secret` from the payload, it computes its own wrapper `device_wrapper_target = AES-256-GCM.Encrypt(KDF(target_passkey_output, service_secret), decryption_key)`, and submits `{ transfer_id, webauthn_credential_id, webauthn_public_key, device_wrapper, device_description }` signed by the primary card key. The credential must match the one the source authorized in Step 7.
    - The keyring blob, `keyring_id`, `decryption_key` and every backup registration are **unchanged**. Nothing about the source device changes.

12. The target registers its own **device sub-card** exactly as in Process 3 Step 11 (keypair in the target's secure storage, primary-card-key-signed registration on Arbitrum One, UUID pool registration with the wallet service).

13. The target clears the primary card key and `decryption_key` from memory. From now on it unlocks like any other device: passkey login → `service_secret` + its own wrapper → `decryption_key`.

**Reversal (after completion):**

14. For **7 days** after an add completes, any backup factor can remove the added device immediately (Process 5, reversal path), and every channel's notification for the add includes that option. Reversal stops the device from unlocking the wallet from then on. It cannot take back what the device may already have done with the primary card key, so a holder reversing an add they did not make should also follow the "Device added that the holder did not add" row in Error Paths.

### Desktop targets

The protocol is the same for a desktop target. The platform-specific parts are the target's providers:

| Concern | Phone target | Desktop target |
|---|---|---|
| Device-bound passkey (PRF) | Platform authenticator (Face ID / Touch ID, Android biometrics) | Windows Hello, or Touch ID in a native macOS app. A Linux desktop, or any desktop without a PRF-capable platform authenticator, uses a roaming security key as its device passkey. |
| Device sub-card key storage | Secure Enclave / StrongBox or TEE Keystore | Secure Enclave (native macOS app), TPM via the platform crypto provider (Windows). A browser-only wallet has no non-exportable key storage and MUST NOT act as a target. |
| Sub-card attestation | T2 where the platform supports it | Often T1 only. A policy that does not accept T1 will reject the desktop's sub-card request; the add itself still completes, and the client tells the holder which cards cannot be used from the desktop. |
| Pairing | Source camera scans target's QR | Phone source scans the desktop's QR; a desktop source with no camera uses the 12-word code |

Because adding a device no longer touches backups, a desktop without a synced passkey provider can still be added; the holder's existing synced passkey and YubiKey backups keep working. PRF support differs by browser, OS version and passkey provider and changes often, so clients MUST feature-detect it (a real assertion returning PRF output) in Step 2 rather than relying on a platform list.

### Postconditions

- The target is an additional active device that can unlock the keyring with its own passkey and the shared `service_secret`.
- The source and every other device are unaffected; the keyring, `keyring_id`, `decryption_key` and backups are unchanged.
- Every configured channel was told when the add was authorized and, on the delayed path, given the chance to cancel it.

---

## Process 5: Remove a Device

This flow stops a device from unlocking the wallet: a device being retired after Process 4, a lost or stolen device, or a device added without the holder's consent.

### Paths

| Path | Who signs | Effect |
|---|---|---|
| **Retire** (removing *this* device, from itself) | Primary card key, on the device being removed | Immediate and final |
| **Remove another device** | Primary card key, on any other active device | The removed device is **suspended immediately** (it can no longer fetch its wrapper or `service_secret`). The removal becomes final after 72 hours. Until then, any backup factor can restore it, and every channel is notified. |
| **Reversal** (within 7 days of the device being added, Process 4 Step 14) | Any backup factor (WebAuthn assertion against a `cancel_credential`) | Immediate and final |

Suspending at once protects against a thief who holds a lost device and can pass its user verification. The 72-hour restore window protects against the opposite case: a thief who holds one of the holder's devices removing all the others.

### Steps

1. The holder opens **Settings → Devices**, which lists every device on the account (description, when it was added, when it last unlocked), and chooses Remove.
2. The acting device or backup factor signs `DeviceRemoval = { card_hash, device_id, reason: "retired" | "lost" | "not_mine", signed_at }` and submits it (`DELETE /accounts/{card_hash}/devices/{device_id}`, `wallet.md §7.11`). The primary service deletes (or suspends) the device's credential and wrapper and notifies every channel.
3. **Sub-card.** The device's wallet sub-card is revoked through the card update flow, signed by the primary card key from an active device:
   - **retired**: code **811** (installation key lost or uninstalled); the retiring device also deregisters its UUID pool (`DELETE /cards/{card_hash}/subcards/{subcard_hash}`) and deletes its local wallet state;
   - **lost**: 811 if there is no reason to think the key was extracted, otherwise **810**, as in Process 3 Step 12;
   - **not_mine**: 810.

   Sub-cards that *other apps* on the removed device hold follow `key_rotation.md §1.5` and are revoked with 811 when the device is retired or lost.
4. **When to rotate the keyring key.** A device never stores `decryption_key` or the primary card key, so removing its wrapper is enough when the device was simply retired or lost. If the device may have been compromised while it was active (malware, or reason "not_mine"), the primary card key itself may have been copied: the holder rotates `decryption_key` (new random key, re-encrypted keyring, re-registered backups, and every other device re-added through Process 4) and follows the primary card key compromise response (`key_rotation.md §2.5`, §4).

---

## The Device-Add Delay and the Transfer Window

Adding a device gives that device full control of the wallet. By default the protocol makes that slow and visible, and gives the holder a deliberate way to make it fast.

**Default: 72-hour delay.** Every device add (Process 4) waits 72 hours between authorization and release, the same period as recovery. During that time every channel is notified and the add can be cancelled from any active device or with any backup factor.

**Settings → Transfer to a new device.** This settings option is how the holder skips the delay when they are setting up a new device themselves. Choosing it:

- requires the **card-use check** on an active device: the same fresh user verification the wallet requires before signing with a card (`card_login.md` Step 19), that is, a new device-bound passkey assertion with user verification, using biometrics where the platform offers them. Decided 2026-12-10: no additional backup-factor check is required;
- opens a **transfer window** of at most 15 minutes, signed by the primary card key and recorded at the primary service;
- notifies every channel that the window was opened;
- lets exactly **one** device add complete immediately, then closes. An add that is not bound to an open window takes the delayed path, even if it was started on the same device a minute later.

The same window also allows early approval of a pending recovery (Process 2c), since approving a recovery is equivalent to adding a device immediately.

**Backup factors can cancel and reverse.** At backup registration (Process 1 Steps 13–14), the client also registers the backup factor's WebAuthn public key as a `cancel_credential` (for the synced passkey, the passkey's own public key; for a YubiKey, a FIDO2 credential on it). A WebAuthn assertion against a `cancel_credential` can cancel a pending device add, restore a device removed in the last 72 hours, reverse a device add from the last 7 days (Process 5), and cancel a pending recovery started with a *different* backup registration. It cannot add a device, open a transfer window, or read anything.

**Other changes that use the same delay.** Changing notification channels or removing a backup registration also waits 72 hours, notifies the existing channels, and can be cancelled the same way, so that a device holder cannot first silence the alerts and then add a device unnoticed. These are not affected by the transfer window.

---

## Device Security Trade-offs

**1. Stolen, unlocked device.** Someone who holds one of the holder's devices and can pass its user verification (the holder's biometrics, or the device passcode where the platform falls back to it) can reconstruct the primary card key on that device, as they could before this version. What changes:
   - *Cloning the wallet to the thief's own device* takes 72 hours and notifies every channel, and the holder can cancel it with any other device or backup factor, unless the thief uses **Settings → Transfer to a new device**. That option is protected by the card-use check, the same check that already lets whoever passes it sign with the holder's cards, so **against a thief who can unlock the device, the transfer window removes the delay**. This was accepted deliberately (OQ-DEVICE-1, resolved). It still notifies every channel, and the holder can reverse the add with a backup factor for 7 days.
   - *Locking the holder out* is harder: removing another device only suspends it for 72 hours and a backup factor can restore it, and silencing the notification channels is itself delayed.
   - *Cancelling the holder's recovery* is still possible with the primary card key. A backup factor can now cancel a recovery too, but nothing stops the thief from cancelling the holder's recovery attempts. See OQ-DEVICE-2.

**2. Phishing with a QR code.** An attacker can show the holder a QR code ("scan to verify your membership") that is a target they control. The confirmation code does not help, because the attacker's device shows the matching code. Mitigations: only the add-device screens accept transfer payloads, the warning in Step 5 says the holder must be holding both devices, the target's description is shown, and **an add started outside Settings → Transfer to a new device waits 72 hours**, during which the holder is notified and can cancel. This is the main case the default delay protects against.

**3. Interception.** An attacker who photographs the QR code but does not control the target cannot read the payload, which is encrypted to `target_kem_sk`. Substituting their own key fails the MAC check (Step 4) and changes the confirmation code (Step 5). The primary service and relay see only ciphertext and timing.

**4. More devices, more exposure.** Each additional device that can unlock the primary card key is another device that can be stolen. Settings → Devices shows every device and when it last unlocked, so the holder can prune ones they no longer use.

**5. Backup factors as cancel credentials.** Someone who takes over the holder's Apple or Google account gets the synced passkey, and can cancel or reverse the holder's own device adds and restore removed devices. That is a nuisance, not a takeover: a backup factor can never add a device or read the wallet. A holder who sees this can remove the synced passkey backup (which itself waits 72 hours) and rely on a YubiKey.

**6. Early approval (Process 2c).** Approval needs the primary card key and an open transfer window, the same conditions as an immediate device add, so it grants nothing an immediate add does not.

---

## Open Questions

- **OQ-DEVICE-1 (resolved 2026-12-10): Should opening a transfer window require a backup factor?** No. Opening the window requires the card-use check, the same user verification as signing with a card, and nothing more. The consequence (a thief who can pass that check can skip the delay) is recorded in Device Security Trade-offs item 1.
- **OQ-DEVICE-2: Recovery cancellation by a thief.** The primary card key can cancel any recovery, so a thief holding an unlocked device can block every recovery attempt. Should a recovery started with a YubiKey be cancellable only by a backup factor (or not by the primary card key alone)?
- **OQ-DEVICE-3: Delay length.** 72 hours matches recovery. Should holders be able to choose a different delay (for example 24 hours or 7 days)?
- **OQ-DEVICE-4: Suspend/restore loops.** A thief holding one device can suspend a holder's other device; the holder restores it with a backup factor; the thief suspends it again. Should a backup-factor restore also suspend the device that issued the removal?
- **OQ-DEVICE-5: Migrating existing accounts.** See "Keyring Key and Device Wrappers": the one-time migration from v0.4 accounts re-encrypts the keyring and re-registers backups. Should the wallet service support both models during a transition period, and for how long?

---

## Key Security Properties

| Property | Mechanism |
|---|---|
| Primary service cannot read the wallet | Each device's wrapper needs `KDF(passkey_output, service_secret)`; the service holds `service_secret` and the wrappers but no passkey output |
| Backup service cannot read the wallet | Backup service holds wrapped blobs only; unwrapping requires the holder's synced passkey or YubiKey |
| Synced passkey theft requires Apple/Google account access | Account compromise is needed to access the synced passkey; biometric auth is then enforced on the attacker's device |
| YubiKey theft cannot immediately compromise wallet | 72-hour cancellation window; multi-channel notification allows the holder to abort |
| Account compromise alone does not decrypt the wallet | `service_secret` from the primary service is still required during re-registration |
| Lost synced passkey + lost device | Holder must switch recovery to YubiKey path, or re-enroll after regaining Apple/Google account access |
| Lost YubiKey + lost device (no synced passkey) | No recovery path; synced passkey default prevents this for most users |
| Adding a device requires the primary card key, not just possession of a device | The source must pass fresh user verification and reconstruct the primary card key to sign `DeviceAddAuthorization` (Process 4 Steps 6–7) |
| Adding a device is slow and visible by default | 72-hour delay with notifications, cancellable from any device or backup factor, unless the holder opened a transfer window in settings (§The Device-Add Delay and the Transfer Window) |
| Transfer payload is readable only by the target | ML-KEM-768 encapsulation to an ephemeral key bound by MAC to the QR code; the primary service sees only ciphertext |
| Removing a device takes effect at once | The device never stores `decryption_key`; deleting or suspending its wrapper stops it unlocking (Process 5) |
| Alerts cannot be silenced quickly | Changing notification channels or removing a backup waits 72 hours and notifies the existing channels |
| Primary card key is cold during routine operations | All routine signing uses device sub-card keys; primary card key accessed only for sub-card creation and rotation |

---

## Error Paths

| Condition | Resolution |
|---|---|
| Passkey creation fails | Use a different device or browser; passkey is device- and origin-bound |
| Primary service unavailable during setup | Cannot complete wallet setup without a service secret; choose an available primary service |
| Synced passkey unavailable (e.g., account switched) | Use YubiKey recovery path if registered; otherwise recover Apple/Google account first |
| YubiKey PIN forgotten | YubiKey recovery is blocked; use synced passkey recovery path instead |
| Keyring blob unavailable from any federation member | Retry against other wallet services in the federation holding a replica; if no federation member has it (last resort), the keyring blob must be re-derived from any surviving private key material (manual recovery) |
| Cancellation window expires and holder did not intend recovery | Holder must immediately rotate all card sub-cards that may have been exposed; treat primary card keys as compromised; issue successor cards as needed |
| Device-add notification received and the holder did not start it | During the 72-hour delay: cancel it from any device or with a backup factor (Process 4 Step 9). If it was immediate (transfer window) or has completed: reverse it with a backup factor within 7 days (Process 5) and treat the wallet as fully compromised, since that device may have copied the primary card key: request 910 revocations from each card's issuer (row below) and issuer-initiated recovery rotation (`key_rotation.md §2.6`). |
| Transfer-window notification received and the holder did not open it | Same as above; the window lasts at most 15 minutes and allows one add. |
| Transfer mailbox expires (10 minutes) before pairing | Nothing has changed at the primary service except the closed mailbox; start again from Step 2 |
| Target app closed during the delay | The target resumes at Process 4 Step 10 when reopened after `releases_at`; `target_kem_sk` is kept encrypted under its passkey |
| Target has no PRF-capable authenticator | The target stops at Process 4 Step 2; use a security key as the target's device passkey |
| Recovery completed by attacker before holder notices | Under the default authorization model (`card_updates.md §Phase 3 Step 7`: 9xx by issuer only, absent a policy override), the holder cannot unilaterally post a 910 revocation. The holder must request a 910 (full wallet compromise suspected) revocation from each affected card's policy issuer and work with them to obtain successor cards; this may differ if a specific policy's `revocation_permissions` grants broader 9xx authority. |

---

## Related Specs

- `open_offer_acceptance_new_wallet.md` — wallet creation as part of first card acceptance
- `open_offer_acceptance_existing_wallet.md` — keyring update flow for existing holders, including recovery-triggered keyring updates
- `card_updates.md` — submitting sub-card revocation intents post-recovery
- `card_protocol_spec.md §3` — full feature spec for keychain setup and backup
- `specs/object_specs/wallet.md` — wallet service wire protocol (challenge/response, session tokens, keyring/recovery endpoints) implementing this spec's processes; §7.4 `POST /recovery/{recovery_id}/approve` and §7.11 device and transfer endpoints (proposed) implement Processes 2c, 4 and 5
- `specs/object_specs/wallet_sdk.md` — §5.8 (proposed) client functions for Processes 2c, 4 and 5
- `specs/key_rotation.md §1.5, §3` — sub-card replacement on a new device; keyring re-encryption
- `specs/subcards.md §Sub-Card Revocation` — code 811 for a retired device's sub-card
