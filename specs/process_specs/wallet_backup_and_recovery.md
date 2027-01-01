# Wallet Backup and Recovery — Process Spec

> **Changed 2026-12-31 (design §1.8; `private_card_format.md §3.5`, §5):** the wallet account is keyed by a random `wallet_id` bound to a replaceable `account_pubkey`; it is not a card. Each approval, cancellation and recovery rule here is restated for the account key and kept separate from card keys (the earlier text used the account key and `wallet_id` as the account id). The keyring and its backup also hold each card's content key, DID and recovery material and the sub-card list. A card's offline recovery key (YubiKey or paper, never in the keyring) is separate from the wallet recovery factors. Wire parameters named `wallet_id` are renamed in Phase 6.2.

**Version:** 0.6 (draft)  
**Date:** 2026-12-16 (amended 2026-12-31)  
**Status:** Draft  

> **Revised 2026-12-31 (Phase 4.1, version 0.6; was 0.5).** Account approvals and recovery now apply to the account key and `wallet_id`, separate from card keys (design §1.8); keyring backup holds each card's content key and DID; offline recovery key for policy, root and issuing cards (`private_card_format.md §3.5`).

> **Terminology note.** This spec now uses "card" as the canonical term per the Naming Convention.

**Changelog (2026-12-16, card key backup, approved by David 2026-12-16, `plans/wallet-site/spec-change-card-key-backup.md`):** A card accepted after setup was written only to the device's local keyring, so the service-side keyring, and every backup, held the account key alone. §Keyring Storage and Replication: the keyring holds every card private key (the account key plus one per accepted card); cards accepted after setup are added by keyring-only updates under the same `decryption_key`, uploaded and confirmed before the new card key signs anything, with a merge on `409 stale_keyring`. Processes 2a (steps 7, 9), 2b (steps 6, 8) and 2c (step 4): recovery fetches both the backup's keyring and the account's current keyring and merges them, the backup's keyring being the floor; a current keyring that can't be fetched intact stops recovery before Process 3, and one that doesn't decrypt is skipped only on the holder's confirmation. Process 4 step 13: on unlock a device picks up cards another device added. §After a theft: cards accepted during a theft window are treated as compromised.

**Changelog (2026-12-14, 1.10 seventh security review, approved by David):** A reviewer showed that two synced passkeys a thief holds could each cancel the other's removal: only a backup's *own* credential was refused, and nothing kept one credential off two backups of an account. §The Device-Add Delay and the Transfer Window: a pending backup removal is cancelled **only** by the account key together with the session of an active device of the account; no backup factor (synced passkey, YubiKey or paper) cancels any backup's removal. Process 1 (steps 13–14, §Backups added later): a backup's `cancel_credential` must be its own; one already on a live backup registration of the account, or on its pending backup add, is refused (`409`), and a delayed add whose credential became live meanwhile fails when due. §After a theft, Device Security Trade-offs, Key Security Properties and Error Paths follow. Implemented in `wallet-service/` (migration `1772402300000_cancel-credential-unique`) and `wallet-sdk/`.

**Changelog (2026-12-14, 1.10 fifth security review, approved by David as drafted):** The fifth review found that a recovery does not take everything back from a thief: the account key does not change, and the thief keeps the old synced passkey, so he could cancel the holder's removal of that passkey and keep starting recoveries with it; and that a holder left with only a YubiKey could not find the account (`plans/wallet-site/spec-change-1.10-review5.md`). §The Device-Add Delay and the Transfer Window: cancelling a delayed security action with the account key also needs the session of an active device, so the rotation that removes the thief's devices takes that power away; a backup factor never cancels its own removal; a pending recovery holds back the removal of its backup only for a YubiKey (removing a synced passkey or paper backup cancels its recovery). Process 5, OQ-DEVICE-2: reversing a device that a recovery added follows the rule for that recovery's backup, so the synced passkey can't reverse a device a YubiKey recovery added. Process 3 §After a theft, Trade-off 1: a recovery never changes the account key; after one that ran its full 72 hours the wallet app prompts the holder to migrate the card (`card_migration.md`), the only way to retire a key a thief has seen. Process 2c security notes: the holder's devices list the account's open recoveries (`wallet.md §7.4`). Process 1 step 14, Process 2b step 1, §Recovery Ids, §Byte Formats: the YubiKey's credential is discoverable and its user handle is `0x02 || wallet_id || backup_id`, like the synced passkey's, so a new device reads the ids from the YubiKey alone; it takes one of the key's resident-credential slots. Also documented (code-only, review 5): a delayed security action whose effect fails is marked `failed`, and an identical retry of a registration under a chosen `backup_id` gets the original answer (`wallet.md §7.4`, §7.12).

**Changelog (2026-12-14, 1.10 fourth security review, approved by David as drafted):** The synced passkey lives in iCloud Keychain or Google Password Manager on the setup phone, the phone most likely to be stolen, so a thief who can unlock that phone holds a backup factor too. He could start a recovery with it, approve it early from the same phone (Process 2d) and evict every other device, then cancel the holder's YubiKey recovery with the synced passkey (`plans/wallet-site/spec-change-1.10-review4.md`). Process 2d and Device Security Trade-off 6: an early-approved recovery only **adds** the recovering device, like an immediate device add; it never rotates `service_secret`, removes a device or cancels anything, and only a recovery that ran its full 72 hours without approval can authorize the rotation of Process 3. Processes 2a–2b, 5, §The Device-Add Delay and the Transfer Window, Trade-offs 1 and 5, OQ-DEVICE-2: the synced passkey is assumed present on every holder device a thief might hold, so it can't cancel a recovery started with a YubiKey, restore a device whose suspension a YubiKey restore caused, or reverse a device a YubiKey restored. The 3-a-day recovery limit counts per backup, and a same-device retry uses no slot. Process 1 steps 11a and 14b, §Recovery Ids (replaces §Account Locator), §Recovery Code: the synced passkey's user handle and the paper sheet (words and QR) carry `wallet_id` and `backup_id`, so a holder on a new device finds the account with no server lookup; the client chooses the synced passkey's `backup_id`. Process 2c, §Recovery Code, §Byte Formats: `paper_verifier` is an Ed25519 public key derived from the paper secret and the proof is a signature, so the service's database holds nothing that can forge a paper proof; existing paper backups are flagged for re-registration. New pinned test vectors in §Byte Formats.

**Changelog (2026-12-13, 1.10 third security review, approved by David as drafted):** A third review showed that the service never checked that a recovering device holds the backup factor: a thief holding one unlocked phone (account key and a session) could start a "recovery" of the holder's YubiKey backup, approve it from a transfer window (Process 2d) or wait 72 hours, and rotate, evicting the holder for good (`plans/wallet-site/spec-change-1.10-review3.md`). Processes 2a–2c: starting a recovery now needs proof of the backup factor, bound to the card, the backup and the recovering device through a security challenge: a WebAuthn assertion by the synced passkey's or YubiKey's own registered credential, or for paper a MAC under `recovery_mac_key`, derived from the recovery code (§Recovery Code; exact bytes in §Byte Formats, Recovery proof). Without it there is no window and no alert. All three start through `POST /accounts/{wallet_id}/recovery`, with the `wallet_id` and `backup_id` the wallet app keeps outside the keyring; finding the account from the passkey's locator or the paper code alone (D19, D20; never built) is deferred (`wallet.md` OQ-WALLET-9), and the paper `initiation_proof`, which went to the service in the clear, is replaced by the MAC. Process 1 steps 13–14b: a synced passkey or YubiKey backup must register its own credential, and a paper backup registers `paper_verifier = recovery_mac_key`; the service never sees the paper secret. Only calls with a valid proof count toward the 3-a-day limit, and failed ones, limited separately, never block a valid one. A window past its 72 hours that was never released no longer blocks anything, and a fresh proof from another device replaces a pending window of that backup, restarting the 72 hours and notifying every channel. Process 3: the rotation cancels every other pending recovery window and notifies every channel.

**Changelog (2026-12-13, 1.10 second security review, approved by David as drafted):** A second review found ways a thief holding one unlocked device could still get around the step 1.10 protections (`plans/wallet-site/spec-change-1.10-review2.md`). Processes 2a–2c and 3: the device that starts a recovery creates its device-bound passkey then and sends it; the service binds the recovery to it, and only that device can spend the recovery on the `service_secret` rotation. Before, the `recovery_id` (the cancellation code in every notification) was enough, so a thief could wait for the holder's YubiKey recovery to release and spend it himself. A rotation cancels every pending security action (a backup the thief planted included), notifies every channel, and must name the one device it keeps. A keyring-only update needs a device session and notifies every channel; it keeps the device wrappers, and a keyring a live backup still references is never deleted (`wallet.md §7.3`). §The Device-Add Delay and the Transfer Window: backup-factor challenges are issued without a limit; only failed assertions are counted, per card, and a valid one is never refused; a recovery that expired without being released no longer blocks removing its backup. Process 4, Device Security Trade-offs item 3, Key Security Properties and Error Paths: the claims about someone who photographed the QR code or the 24 words, and about the word-code checksum, are restated accurately.

**Changelog (2026-12-13, spec change 1.10, mailbox read proof and expected keyring):** Process 4: the transfer mailbox is no longer single-read. Before, anyone who photographed the QR code could read the mailbox once and so delete the hand-off; and a target that crashed after the read lost it. Now the source uploads a read key derived from `transfer_secret` with the hand-off (Step 8). Every read carries a proof of knowing `transfer_secret` (Step 10; exact bytes in §Byte Formats, Mailbox read proof), and failed proofs are rate-limited. The mailbox stays readable until the target registers (Step 11), or the add expires or is cancelled. A resumed target reads it again. The service never learns `transfer_secret`. Process 3 and §Byte Formats (Interrupted keyring flows): every keyring update names the keyring it replaces (`expected_keyring_id`, `wallet.md §7.3`), and the service refuses a stale one with 409 under a row lock. A recovery interrupted on one device and resumed after a newer recovery finished elsewhere is refused (`stale_pending_keyring`) and changes nothing: no rollback, and the holder decides whether to discard it.

**Changelog (2026-12-13, David, step 1.10 security fixes, Checkpoint B):** A security review found that a thief holding one unlocked device could undo the v0.5 protections through two calls the spec allowed. Keyring replacement (Process 3, `wallet.md §7.3`): a `service_secret` rotation needs the `recovery_id` of a released or approved recovery, usable once; the whole request is signed; a device installs only its own wrapper; a removed device is never revived; every channel is notified. Backup registration (Process 1): after the wallet's first setup, adding a backup factor is a 72-hour delayed security action; a backup that started a pending recovery can't be removed until that recovery ends. Process 4: the word code is 24 words; signed-action bytes, KDF and MAC labels, the mailbox layout and the confirmation-code derivation are pinned (§Byte Formats). Process 5: a backup factor names its action (`reverse` or `restore`); a device added in the last 7 days can be reversed while suspended; a removed device's sub-card is revoked when the removal becomes final, not when it is suspended. `security-challenge` is limited per client IP. Device Security Trade-offs item 5 reworded.

**Changelog (2026-12-13, David, step 1.10):** OQ-DEVICE-2, 3, 4 and 5 resolved. A recovery started with a YubiKey (Process 2b) can't be cancelled by the account key, only by a different backup factor. The delay is fixed at 72 hours in v1. A backup-factor restore of a removed device also suspends the device that issued the removal (Process 5). v0.4 accounts migrate on first unlock, with no period where the service supports both models.

**Changelog (2026-12-06, wallet v1 D20):** New **paper backup** (a printed recovery code): Process 1 step 14b registers it, new Process 2c recovers with it, and §Recovery Code defines the code and its derived keys. Security properties and error paths updated.

**Changelog (2026-12-06, wallet v1 D19):** The synced recovery passkey is discoverable and its WebAuthn user handle is an **account locator** (Process 1 step 11a). Backup registration sends the locator's `account_tag` and the passkey credential (step 13). Passkey recovery is started by a passkey assertion, not by `wallet_id` and `backup_id` (Process 2a step 2). New §Account Locator and §Recovery and Wallet Apps.

**Changelog (spec-consistency Phase 2):** Fix #2 — reworded §Keyring Storage and Replication to say keyring broadcast reuses the same peer list (not the same channel/endpoint) as `CardBindingAnnouncement` fanout, citing `wallet.md §7.5`'s actual separate `/federation/keyrings*` endpoints; Fix #56 — added a UUID registration step to Process 3 for newly-registered device sub-cards (`notification_relay.md §Process 1`); Fix #60 — updated Process 1 Steps 3-6 and Process 3 Step 10 to describe the real two-call service_secret/keyring bootstrap sequence (`wallet.md §7.2-7.3`; `wallet_sdk.md §5.3/§5.6`); Fix #61 — reworded the Error Paths "attacker completed recovery" row to reflect the default issuer-only 9xx authorization model; Fix #62 — corrected Process 3 Step 12's sub-card revocation code selection (811 vs. 810) per `subcard_creation_policy.md`/`wallet_sdk.md §6.4`. See `plans/spec-consistency/inconsistencies/phase-2-consolidated-fixes.md`.

**Changes from v0.4:** Several devices can now hold the wallet at once. The keyring is encrypted under a random `decryption_key`, wrapped separately for each device (§Keyring Key and Device Wrappers). Added Process 4 (add a device from an existing one, phone or desktop), Process 5 (remove a device) and Process 2d (early approval of a pending recovery). Adding a device waits 72 hours by default, cancellable from any device or any backup factor; **Settings → Transfer to a new device** opens a short window in which an add completes immediately (§The Device-Add Delay and the Transfer Window). Backup factors can now cancel and reverse device adds. Added §Device Security Trade-offs and open questions.

**Changes from v0.3:** Corrected the backup-registration wire format (Process 1, Steps 13-14) to match the implemented field names (`wrapped_blob`, `cancellation_pubkey`), and named the account key as the cancellation credential.

**Changes from v0.2:** The keyring blob no longer lives on IPFS (see `ARCHITECTURE.md` ADR-009-AMEND). It is stored in traditional, deletable storage and replicated across every wallet service in the federation, identified by `keyring_id` (a content hash) instead of an IPFS CID. Rotation now triggers a synchronized delete of the superseded version across the federation, rather than relying on IPFS unpinning.

---

## Overview

A card holder's wallet contains the private keys for every card they control. Loss of the wallet means loss of access to all cards and any services authenticated with them. This spec covers initial wallet setup with backup registration, synced passkey recovery (default), YubiKey recovery (opt-in upgrade), early approval of a pending recovery from an existing device, post-recovery re-registration, adding a device from an existing one, and removing a device.

**Which process applies.** Processes 2a/2b are for a holder who has *lost* every device that can unlock the wallet; they wait 72 hours because nothing present can prove the holder is who they claim to be. Process 4 is for a holder who still has such a device (a new phone, or adding a desktop): the existing device proves control of the account key directly. It also waits 72 hours by default, unless the holder starts it from **Settings → Transfer to a new device**. Process 5 removes a device that is retired, lost or not the holder's. Process 2d covers the overlap, where a holder started 2a/2b on a new device and then found an old one.

The security model: the wallet is encrypted with a key that each device can unlock only with both its own passkey (device-bound) and a service secret (held by the primary service). Neither alone is sufficient to decrypt. The encrypted keyring is replicated across every wallet service in the federation (see "Keyring Storage and Replication" below), so recovery does not depend on any single operator remaining available. Recovery is enabled by a wrapped copy of the decryption key held at the backup service, unwrappable by a second credential the holder registers at setup.

---

## Keyring Storage and Replication

The keyring blob (the encrypted store of every card private key the holder holds: the account key plus one per accepted card, ADR-009) is stored using ordinary, deletable storage — not IPFS — at **every wallet service in the federation**:

- The blob is identified by `keyring_id = keccak256(encrypted_blob)`, a content hash used as a lookup key and integrity check, not an IPFS CID.
- Whenever a holder's primary service creates or updates the keyring (initial setup, or re-encryption after rotation/recovery), it stores the blob locally and broadcasts it — alongside its `keyring_id` — to every other wallet service in the federation. This broadcast reuses the same **peer list** already maintained for `CardBindingAnnouncement` fanout (`specs/process_specs/message_routing.md §Wallet Service Registry`), but is structurally separate from that fanout: it is sent via its own dedicated endpoints, `POST /federation/keyrings` (replicate) and `POST /federation/keyrings/delete` (delete the superseded version), each authenticated by the same peer-wallet-service signature scheme (`wallet.md §6.5`) and documented as distinct message shapes/verification functions in `wallet.md §7.5`. Each receiving operator stores its own copy, keyed by `keyring_id` and associated with the holder's `wallet_id`.
- When the keyring is replaced (re-encrypted under a new `decryption_key`, e.g. during post-recovery re-registration), the broadcast also instructs every federation member to **delete its copy of the previous `keyring_id`**. Unlike the prior IPFS-based design, this deletion is a deliberate, synchronized operation across the whole federation, not a best-effort unpin that other parties may have already cached around.
- At recovery time, the holder's client may fetch the keyring blob by `keyring_id` from **any** reachable wallet service holding a replica — not necessarily the original primary service. This is what preserves the "recovery is independent of the primary service" property without using IPFS.

**Cards accepted after setup** (2026-12-16). Cards accepted after setup are added by keyring-only updates (`wallet.md` §7.3) under the same `decryption_key`, so every backup registered under that key opens every later keyring. The client uploads the updated keyring, and the service confirms it, before the new card key signs anything (`open_offer_acceptance_new_wallet.md` step 11, `open_offer_acceptance_existing_wallet.md` step 6). A keyring-only update names the keyring it replaces (`expected_keyring_id`). On `409 stale_keyring` the client fetches the current keyring, merges as in Process 2a step 9 (its own entries trusted), and retries. The service keeps the current keyring and every keyring a live backup references. Process 3 re-encrypts the recovered (merged) keyring.

**Holder details profiles.** The holder's per-card details profiles (`holder_details.md §2`) are backed up alongside the keyring as a separate blob, `details_blob_id = keccak256(encrypted_details_blob)`. The blob is encrypted client-side under the same `decryption_key` as the keyring, so neither the primary service, the federation, nor any backup service can read it. It is stored and replicated across the federation like the keyring (`wallet.md §5 details_blobs`, `§7.11`), with one difference: it is mutable. Every edit to any profile uploads a new blob and deletes the superseded one federation-wide. A holder's other devices fetch the current blob to stay in sync. Photo images are not in this blob as hosted files. The profile holds the plaintext image and its key, and the encrypted copy recipients fetch is a separate photo blob on the primary service.

**Recovery tiers:**

| Tier | Mechanism | Security | Setup friction | Recovery friction |
|---|---|---|---|---|
| Default | Synced passkey (iCloud / Google) | Medium | None — automatic | Low — any device on same account |
| Upgrade | YubiKey | High | Hardware required | Low — present YubiKey + PIN |

Both tiers use the same 72-hour cancellation window and notification flow. They can be registered simultaneously; either suffices to recover. A holder who still has a device that can unlock the account key does not need either tier: see Process 4 (direct transfer) and Process 2d (early approval).

## Keyring Key and Device Wrappers

*New in v0.5.* So that more than one device can unlock the wallet, `decryption_key` is a random 256-bit key rather than being derived from a single passkey. Each device holds a wrapped copy at the primary service:

```
decryption_key          = random 256 bits, generated at wallet setup (Process 1 Step 4)
device_wrap_key_i       = KDF(device_passkey_output_i, service_secret)
device_wrapper_i        = AES-256-GCM.Encrypt(device_wrap_key_i, decryption_key)
```

The exact bytes are in §Byte Formats.

- The primary service stores each device's `webauthn_credential_id`, public key and `device_wrapper_i` (`wallet.md §5 holder_devices`). After passkey login with credential *i*, it returns `service_secret` and `device_wrapper_i`; the device derives `device_wrap_key_i` and unwraps `decryption_key`.
- The two-factor property holds per device: the primary service has `service_secret` and every wrapper but no passkey output; a device has its passkey output but not `service_secret`.
- Devices never persist `decryption_key` or the account key. Removing a device's credential and wrapper (Process 5) is therefore enough to stop it unlocking the wallet.
- Backup registrations wrap `decryption_key` itself (Process 1 Steps 12–14), so adding or removing a device does not touch backups or the keyring blob.
- The holder details blob (§Keyring Storage and Replication) is encrypted under the same `decryption_key`, so every device reads and updates it with the key it already unwraps. A newly added device fetches it after registering (Process 4 Step 11).
- Paper backups (Process 1 step 14b) also wrap `decryption_key`, so adding or removing a device leaves them valid. Anything that replaces `decryption_key` (Process 3, Process 5 step 4, the migration below) voids them, as recovery already does.
- Rotating `service_secret` (Process 3) invalidates every device wrapper. After recovery the account has one device, the recovering one; others are added again through Process 4.

**Migration from v0.4.** A v0.4 account has one credential and `decryption_key = KDF(passkey_output, service_secret)`. On first unlock after upgrading, the client generates a random `decryption_key`, re-encrypts the keyring and the holder details blob under it (`PUT /accounts/{wallet_id}/keyring`, `rotate_service_secret: false`), stores its own wrapper, and re-registers backups under the new key. Existing paper backups are void after the migration; the client prompts the holder to print a new sheet. There is no transition period: only development accounts used v0.4, so the wallet service supports the v0.5 model only, and a v0.4 account is migrated on its first unlock (or reset). *(OQ-DEVICE-5, resolved 2026-12-13.)*

---

## Actors

| Actor | Role |
|---|---|
| **Holder** | The card owner setting up or recovering their wallet |
| **Primary service** | Holds `service_secret`; never sees the wallet's plaintext or decryption key |
| **Backup service** | Holds wrapped decryption key blob(s); manages the 72-hour cancellation window |
| **Synced passkey** | A WebAuthn platform credential backed up to iCloud Keychain or Google Password Manager; syncs to any device on the same account; requires biometric auth to use |
| **YubiKey** | Hardware token held by the holder; opt-in upgrade over synced passkey |
| **Active device** | A device registered on the account with its own passkey and device wrapper; it can unlock the keyring and reconstruct the account key |
| **Source device** | (Process 2d, 4) The active device used to approve a recovery or add a device |
| **Target device** | (Process 4) The phone or desktop being added |

---

## Process 1: Initial Wallet Setup

This flow runs when a new holder creates their first wallet, or when an existing holder sets up wallet infrastructure on a new primary service.

### Steps

**Wallet creation:**

1. The client generates a random **`wallet_id`** (32 bytes from the CSPRNG; never derived from a key) and an **account keypair** (ML-DSA-44):
   - The account key is not a card. It signs only the calls that act on the backup slot (this setup, keyring updates, device and backup changes, recovery approvals). No card in the wallet is special: the wallet has no primary or main card.
   - Private key is held in memory only during this step.

2. The user creates a **device-bound passkey** via the device authenticator (WebAuthn platform authenticator — Face ID, Touch ID, Windows Hello, etc.). This passkey is bound to this device and this application origin; it is used for daily operations and is not backed up.

3. The client calls `POST /accounts/challenge` to obtain a challenge, then signs it with the freshly generated account key and calls `POST /accounts` — the first call of a required **two-call bootstrap sequence** (`wallet.md §7.2-7.3`). This call registers the account and WebAuthn credential and submits a provisional `encrypted_keyring_blob` (necessarily provisional — see Step 4 — since the real `decryption_key` cannot be computed until this call returns). The primary service generates a `service_secret` — a random 256-bit value stored server-side, associated with the holder's account — and returns it, along with `keyring_id` and a session token, in the response. The service never sees any key material.

4. The **keyring decryption key** is generated and wrapped for this device (see "Keyring Key and Device Wrappers"):
   ```
   decryption_key   = random 256 bits
   device_wrap_key  = KDF(device_passkey_output, service_secret)
   device_wrapper   = AES-256-GCM.Encrypt(device_wrap_key, decryption_key)
   ```
   Neither `device_passkey_output` alone nor `service_secret` alone can unwrap `decryption_key`. The wrapper cannot be computed until Step 3's `service_secret` is known, which is why Step 3's submitted blob was provisional. The client stores `device_wrapper` at the primary service in Step 5's call.

5. The keyring is finalized as an append-only encrypted blob:
   - The blob contains the account private key, keyed by `wallet_id`, and later the holder's cards.
   - The blob is re-encrypted with the real `decryption_key` from Step 4 (AES-GCM).
   - The client makes the **second** bootstrap call, `PUT /accounts/{wallet_id}/keyring`, with the re-encrypted blob, this device's `device_wrapper`, and `rotate_service_secret: false` — installing the final blob under a new `keyring_id` without triggering a second, uninvited `service_secret` rotation (`wallet.md §7.3`). The primary service stores the blob and broadcasts it to every other wallet service in the federation (see "Keyring Storage and Replication" above).
   - `keyring_id` is stored by the primary service, associated with the holder's account.

6. The account private key is cleared from memory after the keyring is posted.

**Device sub-card setup (per card, on first use):**

7. The first time this device uses a card, the client generates a **device sub-card keypair** for that card in secure device storage:
   - Apple devices: Secure Enclave.
   - Other devices: TPM-backed Keystore.
   - The private key is scoped to this application and cannot be exported.

8. The card's own key is accessed from the keyring (decrypted using `decryption_key`):
   - The card key signs a sub-card registration binding the device sub-card to that card.
   - The card key is cleared from memory after signing.

9. The sub-card registration is published to the card's issuing press, linking the sub-card to that card. Each (device, card) pair has its own sub-card, and nothing links two of them except the keyring, which the service cannot read.

10. Routine operations (signing messages, accepting cards) now use the device sub-card key. The account key remains in the encrypted keyring and is accessed only for slot operations (key rotation, recovery approval); each card's key is accessed only to create that card's sub-cards.

**Synced passkey backup registration (default — automatic):**

11. The client automatically creates a **synced passkey** against the same application origin. Unlike the device-bound passkey in Step 2, this passkey is stored in iCloud Keychain (Apple) or Google Password Manager (Android) and syncs to any device logged into the same account. Biometric auth is required to use it on any device.

11a. The synced passkey is created as a **discoverable credential** (`residentKey: "required"`). Before creating it the client chooses the backup's `backup_id` (a random UUID), and sets the passkey's WebAuthn user handle (`user.id`) to the **recovery ids**, `0x02 || wallet_id || backup_id` (49 bytes, §Recovery Ids). A new device signed into the same Apple or Google account reads them back from the passkey and finds the account with no server lookup (Process 2a step 2). *(2026-12-14, fourth review: replaces D19's account locator, which was never built.)*

12. The client wraps `decryption_key` with the synced passkey output:
    ```
    wrapped_decryption_key_cloud = AES-GCM.Encrypt(synced_passkey_output, decryption_key)
    ```

13. The client sends the encrypted blob to the backup service:
    ```
    { type: "synced_passkey", backup_id, wrapped_blob, keyring_id, notification_channels, cancellation_pubkey,
      cancel_credential: { webauthn_credential_id, webauthn_public_key } }
    ```
    `backup_id` is the one chosen in step 11a and written into the passkey's user handle; the service keeps it, or refuses it with `409` if it is taken (2026-12-14, fourth review). Any registration may name its `backup_id` this way; without one the service picks it.
    `cancel_credential` is the synced passkey's own credential ID and COSE public key. The service verifies against it the assertion that starts a recovery (Process 2a step 2), so it is required: a synced passkey or YubiKey backup registered without one is refused (2026-12-13, third review). *(v0.5)* The same credential lets this backup factor cancel and reverse device adds (see "The Device-Add Delay and the Transfer Window"). *(2026-12-14, seventh review.)* Each backup has its own credential: a `cancel_credential` whose credential ID is already on a live backup registration of the account, or on its pending backup add, is refused (`409`), so an assertion always names exactly one backup. `cancellation_pubkey` is the holder's account key (ML-DSA-44 public key) — the credential used to authorize cancellation in Process 2a below. *(The D19 fields `account_tag`, `passkey_credential_id`, `passkey_public_key` and `passkey_rp_id` were never built and are withdrawn, `wallet.md` OQ-WALLET-9.)* The backup service stores the blob and returns a **backup registration confirmation**. The backup service never sees `decryption_key` in plaintext.

**YubiKey backup registration (opt-in upgrade):**

14. The holder may optionally register a YubiKey for higher-security recovery. Steps:
    - The holder inserts their YubiKey.
    - The client derives a wrapping key from the YubiKey (PIN required): the YubiKey computes a device-scoped derivation; the result is used as a wrapping key.
    - The client wraps `decryption_key`: `wrapped_decryption_key_yubikey = AES-GCM.Encrypt(yubikey_derived_key, decryption_key)`.
    - The client sends the encrypted blob to the backup service:
      ```
      { type: "yubikey", backup_id, wrapped_blob, keyring_id, notification_channels, cancellation_pubkey, cancel_credential }
      ```
      *(v0.5)* `cancel_credential` is a FIDO2 credential on the YubiKey, used the same way as the synced passkey's. *(2026-12-14, fifth review.)* It is a **discoverable credential** (`residentKey: "required"`), and before creating it the client chooses the backup's `backup_id` and sets the credential's user handle to the recovery ids `0x02 || wallet_id || backup_id`, as for the synced passkey (step 11a, §Recovery Ids). The request names that `backup_id`. A holder who has lost every device and has only the YubiKey can then find the account from it (Process 2b step 1). The credential takes one of the YubiKey's resident-credential slots (typically 25 to 100 per key).
    - The backup service stores this blob alongside (or instead of) the synced passkey blob.

15. The holder stores the YubiKey in a safe, separate location from their primary device.

**Paper backup registration (opt-in, added 2026-12-06):**

14b. The holder may add a **paper backup**: a printed recovery code (§Recovery Code). Steps:
    - The client generates a 128-bit `paper_secret` from a CSPRNG and a `backup_id` (a random UUID), and derives `wrap_key` and `paper_signing_key` from the secret (§Recovery Code).
    - The client wraps `decryption_key`: `wrapped_decryption_key_paper = AES-GCM.Encrypt(wrap_key, decryption_key)`.
    - The client sends to the backup service:
      ```
      { type: "paper", backup_id, wrapped_blob, keyring_id, notification_channels, cancellation_pubkey,
        paper_verifier }
      ```
      where `paper_verifier` is the Ed25519 public key of `paper_signing_key` (base64url, 32 bytes). The service checks a recovery's signature with it (Process 2c) and never receives `paper_secret`, `paper_signing_key` or `wrap_key`. A public key can verify a proof but not make one, so whoever reads the service's database still cannot forge one (2026-12-14, fourth review: before, `paper_verifier` was the MAC key `recovery_mac_key` itself). A paper backup has no `cancel_credential`. *(2026-12-13, third review: replaces `account_tag` and `initiation_proof_hash`. Before, the client would have sent `initiation_proof` itself in the clear to start a recovery, so the service, or anyone who saw one request, could start another.)*
    - The client shows the recovery sheet once, for the holder to print or write down: the 12 secret words, the 36 account words that spell `wallet_id` and `backup_id`, and a QR code that carries all three (§Recovery Code, §Byte Formats, Recovery ids). It is never stored by the app and never uploaded; printing happens on the device. The account words are not secret, but they let a holder on a new device find the account without the lost phone.
    - The holder confirms by retyping three of the words, chosen at random, before the backup counts as added.
    - If the account has no notification channel, the client warns that a found sheet could recover the wallet unnoticed, and recommends adding one.

Any of the registered backups — synced passkey, YubiKey, paper — suffices for recovery independently.

**Backups added later (2026-12-13, step 1.10).** Steps 13–14b take effect at once only during the wallet's first setup: from the session that account creation returned, while the account has never had a second device. Any later registration (after a recovery, during the v0.4 migration, from another device, or a YubiKey added months later) is a **delayed security action**, because a backup factor's `cancel_credential` can cancel recoveries and restore suspended devices, and its channels receive the holder's alerts: a thief holding one unlocked device must not be able to add their own. The request is signed by the account key as a signed action over the whole body (purpose `backup-add`, `wallet.md §6.1`); the backup exists only after **72 hours**; the account's existing channels are notified when it is requested; and until then any active device or existing backup factor can cancel it, as for a device add (§The Device-Add Delay and the Transfer Window). The client tells the holder when the new backup starts to protect the wallet. *(2026-12-14, seventh review.)* Its `cancel_credential` must not already belong to a live backup of the account or to another pending backup add (`409` when requested); if a live backup took it before the add falls due, the add fails and registers nothing.

---

## Recovery Ids

*2026-12-14, fourth review. Replaces §Account Locator (D19), which was never built.*

Every recovery names the account's `wallet_id` and the backup's `backup_id` (Processes 2a–2c, `wallet.md §7.4`). Neither is secret, and the wallet app keeps both outside the keyring, but a holder who lost their phone lost that copy too. So the backup factor carries them itself:

- **Synced passkey.** Its WebAuthn user handle (`user.id`, at most 64 bytes) is `0x02 || wallet_id (32 bytes) || backup_id (16 bytes)`, 49 bytes (step 11a). A credential-less assertion on the new device returns it as `userHandle`.
- **Paper sheet.** Its QR code carries `paper_secret || wallet_id || backup_id`, and 36 **account words** spell `wallet_id` (24 words) and `backup_id` (12 words) for when the QR code can't be scanned (§Recovery Code).
- **YubiKey.** Its FIDO2 credential (the backup's `cancel_credential`) is discoverable and has the same user handle, `0x02 || wallet_id || backup_id`, with the YubiKey backup's own `backup_id` (Process 1 step 14; 2026-12-14, fifth review). A credential-less assertion on the YubiKey returns it. A YubiKey registered before then has a random handle and carries nothing; its holder uses another factor's ids or the wallet app's own record.

`wallet_id` is read back as 64 lowercase hex digits (32 random bytes `setupWallet` draws at account creation; it is never derived from a key or a card, and the holder never types or remembers it: it travels in the passkey's user handle, the YubiKey credential and the paper QR code) and `backup_id` as a lowercase UUID. The exact bytes are in §Byte Formats, Recovery ids. No service route looks an account up: the app goes straight to `POST /accounts/{wallet_id}/recovery` on the wallet service it was set up with (`wallet.md` OQ-WALLET-9). The ids identify an account only to someone who already holds the factor, and a recovery still needs the factor's proof. The version byte `0x01` was the D19 locator (`service_tag || account_tag`) and is not used.

The daily device passkey (Process 1 step 2) keeps a random user handle. A YubiKey registered after the fifth review uses one of its resident-credential slots for this; a key whose slots are full can't register it, and the client says so.

## Recovery Code

A paper backup is a **recovery code**: a 128-bit secret generated on the holder's device.

- **Shown as:** 12 words from the BIP-39 English word list, whose checksum catches a mistyped word, and a QR code of `mcard-recovery:v2:<base64url(paper_secret || wallet_id || backup_id)>` (§Byte Formats, Recovery ids). The sheet also prints the 36 **account words** (`wallet_id` and `backup_id`, not secret), which the holder types only if the QR code can't be scanned. A v1 QR code (`mcard-recovery:v1:<base64url paper_secret>`, secret only) is still read; its holder then needs the ids from another source. Product UI may give the printed sheet its own name.
- **Derived values** (HKDF-SHA3-256 with `ikm = paper_secret`, no salt, and a distinct `info` label each):

  | Value | `info` | Length | Use |
  |---|---|---|---|
  | `wrap_key` | `card-paper-wrap-v1` | 32 bytes | AES-GCM key wrapping `decryption_key` |
  | `paper_signing_key` | `card-paper-recovery-sign-v1` | 32 bytes | Ed25519 private key (RFC 8032 seed). Its public key is registered as `paper_verifier`; it signs the proof that starts a recovery (§Byte Formats, Recovery proof) |

  The two are independent HKDF outputs. The service holds only the Ed25519 public key of `paper_signing_key`, which gives no information about `wrap_key` or `paper_secret` and cannot make a proof. *(2026-12-14, fourth review: `paper_signing_key` replaces `recovery_mac_key` (`card-paper-recovery-mac-v1`), which the service held and so could forge proofs with. Paper backups registered with a MAC key are flagged `needs_reregistration`: they can no longer start a recovery, and the holder prints a new sheet. 2026-12-13, third review: `recovery_mac_key` had replaced D20's `initiation_proof`, which the client would have sent in the clear. D20's `account_tag` is not used.)*
- **No service tag.** The sheet names the account and the backup, not the wallet service. The wallet app recovers through the service it uses (Process 2c).
- **No stretching.** The code is a 128-bit random secret, not a password, and failed proofs are rate-limited per `wallet_id` (`wallet.md §7.4`). The signature is over a fresh, single-use challenge, so a captured proof can't be replayed.
- **Not a seed phrase.** The words resemble a cryptocurrency seed phrase. The sheet and the app must say they are only ever typed into the wallet app's own recovery screen.

## Recovery and Wallet Apps

A passkey belongs to one relying-party ID (RP ID, a web domain). Only pages under that domain can use it, plus native apps the domain's owner has allowed (Apple associated domains, Android Digital Asset Links), and its PRF output is tied to the same credential. So:

- **Passkey recovery runs in a wallet app that can use the backup's RP ID** (`passkey_rp_id`, recorded at registration). An operator's web and native apps share one RP ID, so a passkey made in any of them recovers in any of them.
- **A wallet app from a different operator cannot recover a passkey backup made by another operator's app.** A holder moving operators moves their cards with card migration (`card_migration.md`) while they still have access, then sets up new backups in the new app. Migration, not recovery, is how holders change operators.
- A protocol-wide shared RP ID was considered and not adopted (one party would control every wallet's passkeys, and browsers limit related origins). See `plans/wallet-site/spec-change-account-locator.md`.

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

2. The holder opens the wallet app and initiates recovery ("Use my passkey"). The app needs the card's `wallet_id` and the synced passkey's `backup_id`. A fresh app has neither, so it asks the platform for a credential-less assertion over a local random challenge (nothing is sent) and reads them from the synced passkey's user handle (§Recovery Ids; 2026-12-14, fourth review). An app that kept them, outside the keyring, may use its own copy. The app (2026-12-13, third review):
   - creates this device's **device-bound passkey** (with PRF); its credential ID and public key go with the request, the service records them on the recovery, and only this device can later complete it (Process 3 step 10; second review);
   - requests a challenge from `POST /accounts/{wallet_id}/security-challenge` with `{ kind: "recovery", target_id: backup_id, webauthn_credential_id }` (`wallet.md §7.12`), which binds it to the card, the backup and this device;
   - asks the platform for an assertion over that challenge by the synced passkey (the one credential the challenge's `allowed_credentials` names);
   - sends `{ backup_id, webauthn_credential_id, webauthn_public_key, challenge, assertion }` to `POST /accounts/{wallet_id}/recovery` (`wallet.md §7.4`).

   The service verifies the assertion against the synced passkey's registered public key and counter, and starts the recovery window. Without a valid assertion it answers `401` and nothing starts: knowing the `wallet_id`, the `backup_id` or the account key is not enough.

3. The backup service simultaneously sends recovery initiation notifications to all configured channels:
   - Email.
   - SMS.
   - HTTPS webhook (if configured).
   - Secondary contacts (if configured).

   Notifications include: timestamp, backup service identity, recovery method used ("synced passkey"), and a cancellation link/code.

**Cancellation window:**

4. The backup service waits **72 hours** for a valid cancellation. A cancellation is valid if it is signed by the registered cancellation credential — the holder's account key (`cancellation_pubkey`, registered at backup time, Process 1 Step 13). *(v0.5)* A WebAuthn assertion against a `cancel_credential` of a **different** backup registration (for example, the YubiKey cancelling a recovery started with the synced passkey) is also a valid cancellation. If a device or the YubiKey approves the recovery early instead (Process 2d), it only adds this device.

5. If a cancellation is received:
   - The backup service aborts the recovery and notifies the holder via all channels.
   - The holder should treat their Apple/Google account as potentially compromised and rotate their account credentials.
   - The holder should also rotate any sub-cards registered under the wallet.

**Key release (after 72-hour window):**

6. If no cancellation is received after 72 hours, the backup service releases:
   - The `keyring_id` of the encrypted keyring blob.
   - The `wrapped_decryption_key_cloud` blob.
   - The account's current keyring id (`current_keyring_id`), which may be newer than the backup's keyring because of cards accepted since (§Keyring Storage and Replication).

**Decryption:**

7. The client fetches two keyrings by id from any reachable federation member, checking `keccak256(blob) = id` for each: the backup's keyring (`keyring_id`, released in step 6) and the account's current keyring (`current_keyring_id`, returned by the same release). If they are the same, one fetch suffices. The original primary service is not required, since keyrings are replicated across all federation members (see "Keyring Storage and Replication"). *(2026-12-16: the backup's keyring predates every card accepted since it was registered; the current keyring holds them.)*

8. The app requests the synced passkey. The device prompts biometric auth (Face ID, Touch ID, fingerprint). On success, the synced passkey output unwraps `decryption_key`:
   ```
   decryption_key = AES-GCM.Decrypt(synced_passkey_output, wrapped_decryption_key_cloud)
   ```
   The synced passkey private key never leaves the device.

9. The client decrypts both with `decryption_key`. The recovered keyring is every entry of the backup's keyring, plus every entry of the current keyring whose card address is not already present and whose private key derives the public key that hashes to that address. No entry of the backup's keyring is ever removed or replaced. If the current keyring cannot be fetched or fails its hash check, the client stops and retries; it must not start Process 3, whose rotation deletes the current keyring. If the current keyring is fetched intact but does not decrypt under `decryption_key` (the wallet's key was replaced after this backup was registered), the client tells the holder that cards accepted since then cannot be recovered with this backup, and continues only on the holder's explicit confirmation. The full wallet — the account private key and every accepted card's private key — is now accessible. *(2026-12-16. Backups keep pointing at the keyring they were registered with: if they pointed at the latest keyring, one keyring `PUT` by a thief would poison every backup. The backup's own keyring stays the floor; the current keyring only adds.)*

9a. The client fetches the current holder details blob for the account (`GET /details/{wallet_id}`) from any reachable federation member and decrypts it with the same `decryption_key`, restoring every card's details profile. If no blob exists, the holder simply has no saved details. This never blocks recovery.

10. Recovery is complete. Proceed to Process 3 (post-recovery re-registration).

### Security notes

- Starting this recovery requires a valid assertion from the synced passkey, over a challenge bound to this card, backup and recovering device (step 2). Knowing a `wallet_id` or `backup_id` is not enough, so a stranger cannot trigger the 72-hour window; a stranger's failed attempts are limited separately and never use up the holder's 3 recoveries a day of any backup.
- **The synced passkey is assumed present on every holder device a thief might hold** (2026-12-14, fourth review). It syncs to the setup phone and every device on the same Apple or Google account, so a thief who can unlock one of them holds this backup factor and *can* start this recovery. What that gets him: a 72-hour window, announced on every channel, which the holder cancels with the account key from any other device or with a YubiKey. He cannot shorten it: approving it early from the phone he holds (Process 2d) only adds his device, as an immediate device add would, and never removes the holder's devices. He cannot use the synced passkey to cancel the holder's YubiKey recovery (Process 2b step 3), and the 3-a-day limit counts per backup, so using up the synced passkey's starts blocks no other backup.
- If a recovery of this backup is already pending, a new one with a fresh assertion from another device replaces it: the old window is cancelled, the 72 hours restart, and every channel is told. A recovering phone that died, or a window that ran out without being released, never blocks the holder.
- An attacker who compromises the holder's Apple/Google account, without a holder device, can initiate this recovery flow too. The 72-hour window and multi-channel notification give the holder time to cancel.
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

1. The holder presents their YubiKey to the backup service (via the wallet client or a recovery web interface). A wallet app on a new device that has neither `wallet_id` nor `backup_id` first asks the YubiKey for a credential-less assertion over a local random challenge (nothing is sent) and reads both from the credential's user handle (§Recovery Ids; 2026-12-14, fifth review), so a holder whose phone is lost and who has only the YubiKey can recover. The YubiKey's FIDO2 credential, registered as the backup's `cancel_credential` (Process 1 step 14), signs a recovery challenge bound to this card, this backup and the new device (`POST /accounts/{wallet_id}/security-challenge`, kind `recovery`). Without that assertion the service answers `401` and nothing starts, so a thief holding the account key cannot start a YubiKey recovery (2026-12-13, third review). The new device creates its **device-bound passkey** (with PRF) now and sends its credential ID and public key with the request (`POST /accounts/{wallet_id}/recovery`, `wallet.md §7.4`). The service records them on the recovery: only this device can complete it (Process 3 step 10), so a thief who holds the account key and learns the `recovery_id` from a notification cannot spend the holder's released recovery on his own device (2026-12-13, second review). A retry from the same device gets the same recovery back. A second device that presents the YubiKey again replaces a pending recovery of the same backup: the earlier one is cancelled, the 72 hours restart, and every channel is told (third review).

2. The backup service simultaneously sends recovery initiation notifications to all configured channels:
   - Email.
   - SMS.
   - HTTPS webhook (if configured).
   - Secondary contacts (if configured).

   Notifications include: timestamp, backup service identity, recovery method used ("YubiKey"), and a cancellation link/code.

**Cancellation window:**

3. The backup service waits **72 hours** for a valid cancellation. *(Changed 2026-12-13, OQ-DEVICE-2; 2026-12-14, fourth review.)* A recovery started with a YubiKey can be cancelled **only** by a WebAuthn assertion against the `cancel_credential` of a **different YubiKey** backup registration. Neither the account key (`cancellation_pubkey`) nor the synced passkey can cancel it: both are on, or sync to, the holder's phone, so a thief holding an unlocked device has both, and either would let him block the holder's YubiKey recovery. A holder with one YubiKey can't cancel a YubiKey recovery at all; the 72-hour window and its alerts still apply, and the holder can still approve it early from a device they hold (Process 2d), which adds the recovering device without evicting any.

4. If a cancellation is received:
   - The backup service aborts the recovery and notifies the holder via all channels.
   - The holder must treat the old YubiKey as potentially compromised and register a new one.
   - The holder should also rotate any sub-cards registered under the wallet.

**Key release (after 72-hour window):**

5. If no cancellation is received after 72 hours, the backup service releases:
   - The `keyring_id` of the encrypted keyring blob.
   - The `wrapped_decryption_key_yubikey` blob.
   - The account's current keyring id (`current_keyring_id`), which may be newer than the backup's keyring because of cards accepted since (§Keyring Storage and Replication).

**Decryption:**

6. The client fetches the backup's keyring (`keyring_id`, released in step 5) and the account's current keyring (`current_keyring_id`, returned by the same release) by id from any reachable federation member, checking `keccak256(blob) = id` for each, as in Process 2a step 7. If they are the same, one fetch suffices. The original primary service is not required.

7. The holder presents the YubiKey (PIN required). The client sends the `wrapped_decryption_key_yubikey` to the YubiKey. The YubiKey decapsulates it locally and returns the `decryption_key`. The private key of the YubiKey never leaves the device.

8. The client decrypts both with `decryption_key` and merges them exactly as in Process 2a step 9: every entry of the backup's keyring, plus every entry of the current keyring at a new card address whose private key matches that address; no entry of the backup's keyring is removed or replaced. A current keyring that cannot be fetched or fails its hash check stops the client, which retries and does not start Process 3; one that is intact but does not decrypt under `decryption_key` means cards accepted since this backup was registered cannot be recovered with it, and the client continues only on the holder's explicit confirmation. The full wallet is now accessible.

8a. The client restores holder details profiles as in Process 2a step 9a.

9. Recovery is complete. Proceed to Process 3 (post-recovery re-registration).

---

## Process 2c: Paper Recovery (Opt-In, added 2026-12-06)

This flow runs when the holder has a paper backup and has lost their device.

### Preconditions

- The holder has a paper backup registered under the current keyring (step 14b) and has the sheet.
- At least one wallet service holding the backup is reachable.

### Steps

1. The holder opens the wallet app and chooses the recovery sheet. They scan the QR code, which gives the app `paper_secret`, `wallet_id` and `backup_id` (§Recovery Ids), or type the 12 secret words and, if the app has no record of the account, the 36 account words. A failed word checksum is reported before anything is sent.
2. The client derives `paper_signing_key` (§Recovery Code) and creates this device's device-bound passkey. It requests a challenge from `POST /accounts/{wallet_id}/security-challenge` with `{ kind: "recovery", target_id: backup_id, webauthn_credential_id }`, signs `paper_proof` over it (§Byte Formats, Recovery proof), wipes `paper_signing_key`, and calls `POST /accounts/{wallet_id}/recovery` with `{ backup_id, webauthn_credential_id, webauthn_public_key, challenge, paper_proof }` (`wallet.md §7.4`). The recovery is bound to this device, as in Process 2b step 1. *(2026-12-13, third review: replaces `POST /recovery/paper` with `{ account_tag, initiation_proof }`. 2026-12-14, fourth review: an Ed25519 signature replaces the MAC.)*
3. The service verifies the Ed25519 signature against the registered `paper_verifier` and opens the 72-hour recovery window with notifications to every configured channel, exactly as in Process 2a steps 3–6. A wrong or missing proof, or a paper backup flagged `needs_reregistration` (registered with a MAC key before 2026-12-14), is `401` and opens nothing. Cancellation and release are unchanged.
4. After release, the client fetches the backup's keyring (`keyring_id`) and the account's current keyring (`current_keyring_id`) from any reachable federation member, checking each against its id, unwraps `decryption_key` with `wrap_key`, decrypts both, and merges them exactly as in Process 2a steps 7 and 9 (the backup's keyring is the floor, the current keyring only adds valid entries at new card addresses; a current keyring that cannot be fetched intact stops the client before Process 3, and one that does not decrypt is skipped only on the holder's explicit confirmation).
5. Recovery is complete. Proceed to Process 3. Process 3 replaces the keyring and its `decryption_key`, so **every existing paper backup is void after a recovery**; the client prompts the holder to make a new sheet.

### Security notes

- Anyone holding the sheet can start a recovery. The defence is the 72-hour window and its alerts, as for a compromised Apple/Google account. The holder cancels with their account key from any device that still holds the wallet.
- With no notification channel and no remaining device, a found sheet recovers the wallet unnoticed. The client warns about this when the backup is added (step 14b). A pending recovery is visible in the wallet app on any device that still runs it: the app lists the account's open recoveries (`GET /accounts/{wallet_id}/recoveries`, `wallet.md §7.4`; 2026-12-14, fifth review) and lets the holder cancel or approve one, or remove the backup that started it.
- The backup service never sees `paper_secret`, `paper_signing_key` or `wrap_key`, so it cannot unwrap `decryption_key`. It holds only the Ed25519 public key, so someone who reads its database cannot make a paper proof, start an alarming recovery or use up the backup's limit (2026-12-14, fourth review: before, it held the MAC key and could). The service itself could still open a window directly in its own database, which every channel would hear about.
- A thief holding the holder's phone can cancel a paper recovery with the account key, as he can a synced-passkey one, but not a YubiKey one (Process 2b step 3). The holder who finds the sheet missing cancels a paper recovery the same way.
- A proof is over a single-use challenge bound to the card, the backup and the recovering device, so a captured request can't be replayed or redirected to another device.

---

## Process 2d: Early Approval of a Pending Recovery from an Existing Device

This flow runs when a recovery (Process 2a, 2b or 2c) is pending and the holder finds, or regains access to, a device that can still unlock the account key. It ends the 72-hour wait early by **adding the recovering device**, exactly as an immediate device add (Process 4) would. It never rotates `service_secret`, removes a device or cancels a pending change (2026-12-14, fourth review). Because it is a device add, it is available only inside a transfer window opened from **Settings → Transfer to a new device** (see "The Device-Add Delay and the Transfer Window"). Where the holder has the old device *before* starting recovery, Process 4 is preferred: it does not depend on the synced passkey or YubiKey being usable on the new device.

### Preconditions

- A recovery window is pending (Process 2a, 2b or 2c has opened a window) and has not been cancelled or released.
- The holder has a source device that can unlock the keyring (device-bound passkey user verification + a fresh `service_secret` fetch from the primary service).

### Steps

1. The recovering (new) device displays the pending `recovery_id` and its `expires_at`, as a QR code and as a short human-readable code. The recovery notifications sent in Process 2a Step 3 / 2b Step 2 also carry the `recovery_id`.

2. On the source device, the holder opens **Settings → Transfer to a new device** (which opens a transfer window, Process 4 Step 1), chooses "Approve a recovery", and scans or enters the code. The source device fetches the window's details from the backup service (recovery method, initiation time, and the coarse location and device description supplied at initiation, if any) and shows them to the holder alongside a warning that approving gives the recovering device full control of the wallet.

3. The holder confirms with **fresh user verification** on the source device (device-bound passkey assertion; native clients SHOULD require biometrics rather than allowing a device-passcode fallback for this step). The source device unlocks the keyring, reconstructs the account key, and signs an approval:
   ```
   RecoveryApproval = { recovery_id, wallet_id, transfer_window_id, approved_at }
   signature = ML-DSA-44.Sign(primary_sk, canonical(RecoveryApproval))
   ```
   The account key is cleared from memory immediately after signing.

4. The source device sends `{ approval, signature }` to the backup service (`POST /recovery/{recovery_id}/approve`, `wallet.md §7.4`). The backup service verifies the signature against the backup registration's `cancellation_pubkey` (the same credential that authorizes cancellation), checks that `transfer_window_id` names an open transfer window for this account (and closes it), marks the recovery releasable now and **approved early** (`approved_at`), and notifies every configured channel that the recovery was approved early from an existing device. An approved-early recovery can never authorize a `service_secret` rotation, even after its 72 hours pass (`wallet.md §7.3`, `403 recovery_approved_early`).

5. The recovering device's next `GET /recovery/{recovery_id}/release` returns the wrapped blob immediately, with `approved_early: true`. The device unwraps `decryption_key` with the backup factor, as in the decryption steps of Process 2a, 2b or 2c, and checks that it opens the account's **current** keyring (`current_keyring_id`); the keyring is unchanged by the recovery, so it does.

6. **The recovering device joins as a device. Process 3 does not run.** The device signs, with the account key from the keyring, a registration naming the recovery and its own device-bound passkey (the one the recovery is bound to; signed action `recovery-device-register`), and sends it to `POST /accounts/{wallet_id}/devices` with `recovery_id` (`wallet.md §7.12`). The service checks that the recovery is of this account, approved early, unspent, not cancelled, and bound to exactly this credential and public key; spends it; adds the device as `active`; notifies every channel (`device_added`); and returns a session. From that session the device fetches `service_secret` (unchanged), wraps `decryption_key` for itself (§Keyring Key and Device Wrappers), and installs its wrapper with `PUT /accounts/{wallet_id}/keyring`, `rotate_service_secret: false`, re-sending the current keyring blob unchanged. It then registers its device sub-card (Process 3 step 11). `service_secret`, `decryption_key`, the keyring, the other devices, the backups and every pending security action stay as they were, and every existing backup, paper sheets included, still works.

### Security notes

- Approval needs the account key and an open transfer window, the same conditions as an immediate device add (Process 4), and its result is the same: one new device. It grants nothing an immediate add does not. *(Before 2026-12-14 an approved recovery could authorize the rotation of Process 3, which removes every other device: a thief holding the setup phone, which also holds the synced passkey, could start a recovery, approve it from the same phone and evict the holder at once.)*
- Like a device added in a transfer window, the added device can be reversed with a backup factor for 7 days (Process 5), and its add was announced on every channel.
- Approval and cancellation are both one-shot. Once a window is approved it can no longer be cancelled, and once cancelled it can no longer be approved. An approved recovery adds one device, once.
- No sub-card is revoked and no device is removed: the source device, still in the holder's hands, keeps working. *(Before 2026-12-14 Process 3 followed, and step 12 revoked the source device's sub-card with 811.)* If the holder actually wants the clean slate of Process 3 (a new `service_secret` and `decryption_key`, every other device removed), they let a recovery run its full 72 hours without approving it.

---

## Process 3: Post-Recovery Re-registration

After a recovery that ran its full 72 hours **without early approval** (Processes 2a–2c), the holder re-establishes their wallet on a new primary service to restore the dual-factor encryption model. A recovery approved early (Process 2d) never reaches this process: it adds the recovering device instead (2026-12-14, fourth review).

### Steps

10. The holder registers with a **new primary service**, via the same two-call bootstrap sequence used in Process 1 Steps 3–5 (`wallet.md §7.2-7.3`; `wallet_sdk.md §5.3/§5.6`):
    - Uses the device-bound passkey the new device created when it started the recovery (Processes 2a–2c): the recovery is bound to that credential. A device that did not start the recovery cannot complete it.
    - A new random `decryption_key` is generated, and the keyring blob is re-encrypted under it.
    - First call (`PUT /accounts/{wallet_id}/keyring`, `rotate_service_secret: true`): carries the `recovery_id` of the recovery just released (never one approved early, Process 2d) and the new device's credential and public key, and is signed by the account key as a signed action over the whole body (purpose `keyring-update`, `wallet.md §6.1`). The service accepts a rotation only with a released recovery of this account that was not approved early (`403 recovery_approved_early` otherwise, 2026-12-14, fourth review), and each `recovery_id` authorizes one rotation, so a thief holding one unlocked device cannot use this call to remove the holder's other devices. The device the call keeps must be the device that started the recovery, or the service refuses with `403` and changes nothing (2026-12-13, second review): the `recovery_id` reaches every notification channel and release needs no authentication, so holding the account key and the `recovery_id` is not enough. A rotation that names no device is refused. The service mints a new `service_secret`, invalidates every session token previously issued for this `wallet_id`, keeps only the new device and marks every other device removed (a removed device is never revived, here or later), cancels **every** pending security action (device adds and removals, backup additions and removals, notification channel changes: a backup factor a thief planted on the old account never takes effect), cancels every other pending recovery window of the account and tells every channel about each (2026-12-13, third review), notifies every channel, and returns a session token for the new device. A change the holder made shortly before losing the device and still wants is made again from the new device.
    - Rotating `service_secret` invalidates every other device's wrapper, so the account now has exactly one device. The holder adds further devices again through Process 4.
    - Both calls name the keyring they replace (`expected_keyring_id`, inside the signed body, `wallet.md §7.3`): the first call names the account's current keyring as `GET /recovery/{recovery_id}/release` reported it (`current_keyring_id`), and the second names the keyring the first call installed. The service checks it under a row lock in the same transaction and refuses a stale one with `409`, changing nothing. If two recoveries of the same card race, only the first to update the keyring wins. A client that saved an interrupted re-registration and resumes it after a newer one completed elsewhere is refused, and the newer keyring and its device stay intact. The client does not roll anything back: the holder chooses whether to discard the interrupted one (§Byte Formats, Interrupted keyring flows).
    - The client wraps `decryption_key` for the new device under its passkey and the new `service_secret` ("Keyring Key and Device Wrappers"). Second call: `PUT /accounts/{wallet_id}/keyring` with `rotate_service_secret: false`, the new device's wrapper, and the session from the first call (a device installs only its own wrapper), again signed over the whole body. It installs the re-encrypted blob under a new `keyring_id` without triggering a further, uninvited rotation of the `service_secret` it was just encrypted under. This second call also broadcasts the new blob to every wallet service in the federation and instructs all federation members to delete their copy of the previous `keyring_id`, unless a backup registration that still exists references it (a recovery through that backup fetches exactly that keyring). A later keyring-only update (no device, no rotation) needs a session of an active device and notifies every channel; it keeps the device wrappers, since `decryption_key` is unchanged (`wallet.md §7.3`).

11. The holder registers new **device sub-cards** for their new device(s):
    - Generate a new device sub-card keypair in the new device's secure storage.
    - Access the account key from the recovered keyring.
    - Sign a new sub-card registration and post it on Arbitrum One.
    - Clear the account key from memory.
    - For each newly-registered sub-card, run UUID pool registration against the new wallet service (`notification_relay.md §Process 1`, `POST /cards/{card_hash}/subcards/{subcard_hash}/uuids`). Without this step, the new sub-card is active on-chain but has no UUID pool at any wallet service and cannot receive messages.

12. **Deregister potentially-compromised sub-cards:**
    - For each device sub-card that was active on the lost device: submit a revocation intent via the card update flow (see `card_updates.md`), selecting the code based on the scenario (`subcard_creation_policy.md`; `wallet_sdk.md §6.4`) — code **811** ("app installation lost or uninstalled") if there is no reason to suspect the sub-card's signing key was extracted before the device was lost, or code **810** ("sub-card's signing key compromised") if key compromise is suspected. A lost-or-stolen device more often warrants 810 than 811, since the device leaving the holder's control is itself grounds for suspecting key exposure; the holder should default to 810 unless they have specific reason for confidence the key was never at risk.

13. **Update backup registrations:**
    - Register a new synced passkey blob under the new `decryption_key` (Process 1, Steps 11–13).
    - If a YubiKey is registered, re-wrap under the new `decryption_key` (Process 1, Steps 14–15).
    - Revoke the old backup registrations at the backup service.
    - These are not the wallet's first setup, so each new registration is a delayed security action and takes effect after 72 hours (Process 1, §Backups added later).
    - **The wallet does this itself (David, 2026-12-31).** The holder does not have to remember it. As soon as the recovery has finished and the new device holds the new `decryption_key`, the wallet (a) creates a new synced passkey and registers it (a delayed `backup_add`, 72 hours), and (b) **only once that registration is `active`** requests removal of every older `synced_passkey` registration (a delayed `backup_removal`, 72 hours, signed by the account key with the new device's session). The old passkey is never removed before the new one is active, so the holder is never without a synced recovery method. If the new registration is cancelled or fails, nothing is removed, and the wallet tells the holder and retries on the next unlock. Both steps are visible and cancellable in the wallet app's list of pending security actions, and every channel is notified as for any delayed action. The wallet does the same for a re-wrapped YubiKey or paper backup, which keeps its own registration (no removal) unless the holder removes it. The screens and wording belong in the wallet app, not the SDK; the SDK's `replaceSyncedPasskeyAfterRecovery` starts this once, keeps its progress in storage, makes no call while the new passkey waits out its delay, and resumes after a restart. If the new registration is still missing 24 hours after it was due, it removes nothing and starts again.

### After a theft: what a recovery does not change

*(2026-12-14, fifth review.)*

- **The account key does not change on recovery.** The keyring that the recovery unwraps holds the same account key, and the card's on-chain identity is bound to it. Process 3 replaces `service_secret`, `decryption_key` and the keyring's encryption, and removes every other device, but a thief who unlocked a stolen device may have seen the account key, and he still has it afterwards. With it alone he can sign as the card. At the wallet service it no longer cancels the holder's delayed changes, which now also need the session of an active device (`wallet.md §7.12`), and the rotation removed his devices. It can still cancel a recovery started with the synced passkey or paper (Process 2a step 4, the holder's own defence), so a holder who must recover again uses a YubiKey, whose recovery it can't cancel. A recovery approved early (Process 2d) changes nothing at all, since the holder still had a device.
- **After a theft, the holder migrates the card to a new key.** After a recovery that ran its full 72 hours (the holder had no device left), the wallet app prompts the holder to migrate the card to a new account key (`card_migration.md`): migration is the only way to retire a key the thief has seen. The SDK reports when to prompt (`wallet_sdk.md §5.6`, `cardMigrationRecommended`).
- **The thief may also hold the old synced passkey** (Process 2a security notes). The holder removes that backup (step 13). He can't cancel the removal: not with the account key, which needs a device session he no longer has, and not with any backup factor, since only the account key from an active device cancels a backup removal (2026-12-14, seventh review). Not even with two synced passkeys, each cancelling the other's removal, as the fifth review's rule (a backup never cancels its *own* removal) still allowed. The holder removes every backup the thief may hold the same way. Starting synced-passkey recoveries doesn't hold it back either: only a YubiKey's pending recovery blocks its backup's removal, and the removal cancels the recovery (§The Device-Add Delay and the Transfer Window). Until the removal executes, the holder cancels each recovery he starts with the account key or a YubiKey, and sees them in the wallet app's list of open recoveries.
- **Cards accepted during the theft window** (2026-12-16). Someone holding an unlocked device can add keys to the keyring. Those are keys they generated, so cards accepted during the theft window should be treated as compromised and re-issued; wallets show each card's acceptance date. They cannot remove or replace entries a backup already holds (Process 2a step 9).

---

## Postconditions (Processes 2a–3)

- The holder's wallet is accessible from the new device.
- All compromised device sub-cards are revoked.
- The wallet is protected again by the dual-factor encryption model (new passkey + new service secret).
- Backup registration(s) are updated under the new decryption key.
- The holder's details profiles are restored, re-encrypted under the new `decryption_key`, and re-uploaded. Photos whose blobs are no longer reachable are re-uploaded from the profile's plaintext copy, which gives them new URLs.

---

## Process 4: Add a Device (Transfer from an Existing Device)

This flow puts the wallet on a new phone or desktop using a device that already holds it. The new device becomes an additional holder of the account key: it gets its own device wrapper (see "Keyring Key and Device Wrappers"), and the source device keeps working. A holder who is replacing a device runs this process and then removes the old device (Process 5).

The protocol is the same in every direction (phone to phone, phone to desktop, desktop to phone, desktop to desktop); only the platform providers differ (see "Desktop targets" below).

**Delay by default.** A new device does not receive the wallet until **72 hours** after the source authorizes it, unless the holder started the transfer from **Settings → Transfer to a new device**, which opens a short transfer window in which the add completes immediately. See "The Device-Add Delay and the Transfer Window" below.

### Preconditions

- The source device is an active device on the account (its passkey and device wrapper are registered) and the primary service is reachable.
- Both devices are online. They do not need to be on the same network; all traffic goes through the primary service's transfer mailbox over oblivious transport (ADR-007).
- The target device has a platform authenticator that supports the WebAuthn PRF extension, or the holder uses a roaming authenticator (security key) as the target's device passkey.
- No recovery window is pending for this `wallet_id`. If one is, the source device is offered a choice first: cancel it (it was not the holder) or approve it (Process 2d).

### Steps

**Choosing the path (source device):**

1. On the source device, the holder either:
   - opens **Settings → Transfer to a new device** (the immediate path), or
   - chooses "Add a device" anywhere else in the app, or reaches the flow from the target's prompt (the delayed path).

   The immediate path asks for the **card-use check** (the same user verification as signing with a card; see "The Device-Add Delay and the Transfer Window"), so Step 6 below happens here, up front, and opens a **transfer window** at the primary service: the source signs `TransferWindow = { wallet_id, opened_at, expires_at }` with the account key, with `expires_at` at most **15 minutes** later, and sends it to the primary service (`POST /accounts/{wallet_id}/transfer-window`, `wallet.md §7.12`). The primary service notifies every configured channel that a transfer window was opened. The window closes when one device has been added through it or when it expires, whichever comes first.

**Pairing (target displays, source scans):**

2. On the target device, the holder opens the wallet app and chooses "Set up from another device". The target device:
   - creates its **device-bound passkey** now, with the PRF extension, and checks that PRF output is actually returned (a target without PRF stops here; see Error Paths);
   - generates an ephemeral **ML-KEM-768** keypair (`target_kem_pk`, `target_kem_sk`) and a random 128-bit `transfer_secret`;
   - stores `target_kem_sk` encrypted under a key derived from its new passkey's PRF output, so it survives the app being closed during a delayed add;
   - opens a transfer mailbox at the primary service (`POST /transfer`, `wallet.md §7.12`), receiving a `transfer_id`;
   - uploads `target_kem_pk`, the new passkey's `webauthn_credential_id` and public key, a short device description (e.g. "Chrome on Windows", "iPhone") and its capabilities (PRF available, hardware-backed key storage available), all MACed under `transfer_secret` so the source can detect substitution;
   - displays a QR code containing `{ v: 1, transfer_id, service_url, transfer_secret }` (encoding in §Byte Formats).

   The QR code carries nothing that unlocks the wallet: `transfer_secret` authenticates the target's entry, derives the confirmation code and the mailbox read key (Step 10). The mailbox must be paired within **10 minutes**.

3. The source device scans the QR code. Scanning a desktop screen with a phone covers phone-to-desktop directly. If the source has no camera (moving from a desktop), the target shows a **24-word code** that the holder types into the source. It carries `transfer_id` and `transfer_secret` (two 128-bit values, which 12 words cannot hold) but not `service_url`: the source uses its own primary service, where the target must have opened the mailbox. The 24 words carry an 8-bit BIP-39 checksum, which catches a single mistyped word about 255 times in 256. A typo it misses changes `transfer_id` or `transfer_secret`, so the transfer is not found or the entry's MAC fails (Step 4): pairing never completes with the wrong device. The wallet's general-purpose QR scanner MUST NOT accept transfer payloads; only the add-device screens do.

4. The source fetches the target's entry and verifies the MAC under `transfer_secret`. A mismatch aborts the transfer.

**Confirmation:**

5. Both devices derive and show a 6-digit **confirmation code**:
   ```
   confirmation_code = truncate6(HKDF-SHA3-256(ikm=transfer_secret, salt=transfer_id, info="card-protocol-transfer-confirm-v1" || target_kem_pk))
   ```
   (`truncate6` and the encodings are in §Byte Formats.)
   The source shows the code, the target's device description, whether the add will be immediate or delayed (with the date and time it will complete), and a plain warning: "This device will be able to use and control your whole wallet. Only continue if you are holding both devices." The holder confirms the codes match.

6. The holder authorizes with **fresh user verification** on the source (a new device-bound passkey assertion, even if the app is already unlocked). Native clients SHOULD require biometrics for this step rather than allowing a device-passcode fallback, where the platform allows it. On the immediate path this already happened in Step 1 and is not repeated if the window is still open.

**Handoff:**

7. The source unlocks the keyring (fetches `service_secret` and its device wrapper, unwraps `decryption_key`, decrypts the keyring) and signs a device-add authorization with the account key:
   ```
   DeviceAddAuthorization = {
     wallet_id, transfer_id,
     target_kem_pk_hash = keccak256(target_kem_pk),
     target_webauthn_credential_id,
     transfer_window_id,          // present only on the immediate path
     authorized_at
   }
   ```
   It submits this to the primary service (`POST /accounts/{wallet_id}/transfer`, `wallet.md §7.12`). The primary service verifies the signature against `account_pubkey`, checks the mailbox entry matches, and sets the add's `releases_at`:
   - **immediate path:** `releases_at = now`, if `transfer_window_id` names an open window for this account (the window is then closed);
   - **delayed path:** `releases_at = now + 72 hours`.

   It then notifies every configured channel: time, target device description, `releases_at`, and how to cancel.

8. The source encrypts the handoff payload to the target and uploads it to the mailbox:
   ```
   (kem_ct, shared) = ML-KEM-768.Encaps(target_kem_pk)
   k = HKDF-SHA3-256(ikm=shared, salt=transfer_secret, info="card-protocol-transfer-v1")
   payload = { wallet_id, decryption_key, service_secret, keyring_id }
   mailbox_blob = kem_ct || AES-256-GCM.Encrypt(k, payload, aad=transfer_id)
   ```
   (The exact layout is in §Byte Formats.)
   With the blob, the source uploads `mailbox_read_key = HKDF-SHA3-256(transfer_secret, …)` (§Byte Formats, Mailbox read proof; `PUT /transfer/{transfer_id}/payload`, `wallet.md §7.12`). It lets the primary service check that a reader knows `transfer_secret` without the service ever learning it, and it cannot be turned back into `transfer_secret`.
   The source then clears the account key, `decryption_key`, `service_secret` and the keyring plaintext from memory. If `service_secret` is rotated before the target registers (a recovery completes in the meantime), Step 11 fails and the add must be started again. The primary service holds `mailbox_blob` and **does not release it before `releases_at`**. The primary service sees only ciphertext.

**Waiting period (delayed path only):**

9. Until `releases_at`, the pending add can be cancelled (`POST /security-actions/{id}/cancel`, `wallet.md §7.12`) by:
   - any active device on the account (account key signature), or
   - any backup factor: the synced passkey or the YubiKey, by a WebAuthn assertion against the `cancel_credential` registered with the backup (Process 1 Steps 13–14).

   Cancelling deletes `mailbox_blob` and its read key, and notifies every channel. The target shows the pending state and the time remaining. If the target app is closed, it resumes at Step 10 the next time it opens after `releases_at`.

**Target registration:**

10. After `releases_at`, the target unlocks `target_kem_sk` with its passkey (biometric prompt), downloads `mailbox_blob`, decapsulates and decrypts it, and destroys `target_kem_sk` once it has registered (Step 11).
    - Every download carries a proof that the reader knows `transfer_secret` (`Authorization: TransferRead …`, §Byte Formats). Someone who knows only `transfer_id` (from a log or the network, for example) cannot read the mailbox. Someone who photographed the QR code or the 24 words has `transfer_secret` too and can make read proofs, but what they read is ciphertext that only the target's `target_kem_sk` opens, and no read deletes the mailbox, so they can neither learn the payload nor destroy the hand-off. Wrong proofs are counted per client IP and per transfer and, past the limit, refused with `429`. A correct proof is never refused by that count, so a stranger guessing cannot lock the holder out. A proof refused only because the target's clock is off is reported as such, with the service's time.
    - A read does **not** delete the mailbox. It stays until the target registers (Step 11), or the add is cancelled or expires. If the target crashes, or the response to its read is lost, it reads the mailbox again when it resumes.

11. The target registers itself as a device (`POST /accounts/{wallet_id}/devices`, `wallet.md §7.12`):
    - It fetches `keyring_id`'s blob from any federation member, decrypts it with `decryption_key`, and reconstructs the account key.
    - Using `service_secret` from the payload, it computes its own wrapper `device_wrapper_target = AES-256-GCM.Encrypt(KDF(target_passkey_output, service_secret), decryption_key)`, and submits `{ transfer_id, webauthn_credential_id, webauthn_public_key, device_wrapper, device_description }` signed by the account key. The credential must match the one the source authorized in Step 7.
    - The keyring blob, `keyring_id`, `decryption_key` and every backup registration are **unchanged**. Nothing about the source device changes.
    - On registration the primary service deletes `mailbox_blob` and its read key.
    - It fetches and decrypts the current holder details blob (`GET /details/{wallet_id}`), as in Process 2a step 9a, so the new device shows the same details profiles.

12. The target registers its own **device sub-card** exactly as in Process 3 Step 11 (keypair in the target's secure storage, primary-card-key-signed registration on Arbitrum One, UUID pool registration with the wallet service).

13. The target clears the account key and `decryption_key` from memory. From now on it unlocks like any other device: passkey login → `service_secret` + its own wrapper → `decryption_key`.

    **Cards another device added** (2026-12-16). On unlock, every device's client compares the `keyring_id` the service reports (`POST /auth/passkey/login` or `GET /accounts/{wallet_id}/service-secret`, `wallet.md` §7.2–7.3) with its cached keyring. If they differ, the client (the wallet SDK's unlock reports this as `keyringBehindService` and adopts nothing itself; the host app then calls the SDK's `syncKeyringWithService`, `wallet-sdk/README.md`) fetches the current keyring, validates it as in Process 2a step 9 (this device's own entries are kept as they are; the service's keyring adds only entries at new card addresses whose private key matches the address), and adopts it, uploading any entry only this device holds as a keyring-only update (§Keyring Storage and Replication).

**Reversal (after completion):**

14. For **7 days** after an add completes, any backup factor can remove the added device immediately (Process 5, reversal path), and every channel's notification for the add includes that option. Reversal stops the device from unlocking the wallet from then on. It cannot take back what the device may already have done with the account key, so a holder reversing an add they did not make should also follow the "Device added that the holder did not add" row in Error Paths.

### Desktop targets

The protocol is the same for a desktop target. The platform-specific parts are the target's providers:

| Concern | Phone target | Desktop target |
|---|---|---|
| Device-bound passkey (PRF) | Platform authenticator (Face ID / Touch ID, Android biometrics) | Windows Hello, or Touch ID in a native macOS app. A Linux desktop, or any desktop without a PRF-capable platform authenticator, uses a roaming security key as its device passkey. |
| Device sub-card key storage | Secure Enclave / StrongBox or TEE Keystore | Secure Enclave (native macOS app), TPM via the platform crypto provider (Windows). A browser-only wallet has no non-exportable key storage and MUST NOT act as a target. |
| Sub-card attestation | T2 where the platform supports it | Often T1 only. A policy that does not accept T1 will reject the desktop's sub-card request; the add itself still completes, and the client tells the holder which cards cannot be used from the desktop. |
| Pairing | Source camera scans target's QR | Phone source scans the desktop's QR; a desktop source with no camera uses the 24-word code |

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
| **Retire** (removing *this* device, from itself) | Account key, on the device being removed | Immediate and final |
| **Remove another device** | Account key, on any other active device | The removed device is **suspended immediately** (it can no longer fetch its wrapper or `service_secret`). The removal becomes final after 72 hours. Until then, any backup factor can restore it, and every channel is notified. A restore also **suspends the device that issued the removal**, under the same rules (final after 72 hours unless a backup factor restores it), so a thief holding one device cannot keep re-suspending the holder's others. *(OQ-DEVICE-4, resolved 2026-12-13.)* |
| **Reversal** (within 7 days of the device being added, Process 4 Step 14, or by an early-approved recovery, Process 2d) | Any backup factor (WebAuthn assertion against a `cancel_credential`, naming the action `reverse`) | Immediate and final. Also allowed while the device is suspended, so a holder can make final at once a removal they started. |

Suspending at once protects against a thief who holds a lost device and can pass its user verification. The 72-hour restore window protects against the opposite case: a thief who holds one of the holder's devices removing all the others.

**The synced passkey never overrides a YubiKey** (2026-12-14, fourth review). The synced passkey is on every holder device a thief might hold, so it may not undo what a YubiKey did: it can't restore a device whose suspension was caused by a YubiKey restore (the device that issued the removal), and it can't reverse a device that a YubiKey restored. The YubiKey, the account key's paths and other backup factors are unaffected. The same rule stops the synced passkey cancelling a YubiKey recovery (Process 2b step 3). *(2026-12-14, fifth review.)* A device that a recovery added (Process 2d) is weighed as that recovery's backup factor: reversing it follows the same rule as cancelling the recovery, so the synced passkey can't reverse a device that a YubiKey recovery added, even after that YubiKey backup is removed.

Removing a backup registration is not a device path: it is a delayed action (§The Device-Add Delay and the Transfer Window), and only the account key from an active device can cancel it, never a backup factor (2026-12-14, seventh review).

A backup factor always **names the action** it is taking, `reverse` or `restore`, when it asks for its challenge (`POST /accounts/{wallet_id}/security-challenge`, `wallet.md §7.12`), and the challenge is bound to that action and device: an assertion made to restore a device cannot be used to reverse it, or the other way round. *(2026-12-13, step 1.10.)*

### Steps

1. The holder opens **Settings → Devices**, which lists every device on the account (description, when it was added, when it last unlocked), and chooses Remove.
2. The acting device signs `DeviceRemoval = { wallet_id, device_id, reason: "retired" | "lost" | "not_mine", signed_at }` with the account key, or a backup factor signs its challenge for the named action, and submits it (`DELETE /accounts/{wallet_id}/devices/{device_id}`, `wallet.md §7.12`). The primary service deletes (or suspends) the device's credential and wrapper and notifies every channel.
3. **Sub-card.** The device's wallet sub-card is revoked through the card update flow, signed by the account key from an active device, **when the removal becomes final**: at once on retire or reversal, and for a removal of another device only after its 72 hours pass without a restore. A suspension can be undone; a revocation can't, so the client does not revoke at the moment of suspension. *(2026-12-13, step 1.10.)* The code:
   - **retired**: code **811** (installation key lost or uninstalled); the retiring device also deregisters its UUID pool (`DELETE /cards/{card_hash}/subcards/{subcard_hash}`) and deletes its local wallet state;
   - **lost**: 811 if there is no reason to think the key was extracted, otherwise **810**, as in Process 3 Step 12;
   - **not_mine**: 810.

   Sub-cards that *other apps* on the removed device hold follow `key_rotation.md §1.5` and are revoked with 811 when the device is retired or lost.
4. **When to rotate the keyring key.** A device never stores `decryption_key` or the account key, so removing its wrapper is enough when the device was simply retired or lost. If the device may have been compromised while it was active (malware, or reason "not_mine"), the account key itself may have been copied: the holder rotates `decryption_key` (new random key, re-encrypted keyring and holder details blob, re-registered backups including a new paper sheet, and every other device re-added through Process 4) and follows the account key compromise response (`key_rotation.md §2.5`, §4).

---

## The Device-Add Delay and the Transfer Window

Adding a device gives that device full control of the wallet. By default the protocol makes that slow and visible, and gives the holder a deliberate way to make it fast.

**Default: 72-hour delay.** Every device add (Process 4) waits 72 hours between authorization and release, the same period as recovery. During that time every channel is notified and the add can be cancelled from any active device or with any backup factor.

**Settings → Transfer to a new device.** This settings option is how the holder skips the delay when they are setting up a new device themselves. Choosing it:

- requires the **card-use check** on an active device: the same fresh user verification the wallet requires before signing with a card (`card_login.md` Step 19), that is, a new device-bound passkey assertion with user verification, using biometrics where the platform offers them. Decided 2026-12-10: no additional backup-factor check is required;
- opens a **transfer window** of at most 15 minutes, signed by the account key and recorded at the primary service;
- notifies every channel that the window was opened;
- lets exactly **one** device add complete immediately, then closes. An add that is not bound to an open window takes the delayed path, even if it was started on the same device a minute later.

The same window also allows early approval of a pending recovery (Process 2d), since approving a recovery is equivalent to adding a device immediately.

**Backup factors can cancel and reverse.** At backup registration (Process 1 Steps 13–14; after the first setup, a delayed action itself), the client also registers the backup factor's WebAuthn public key as a `cancel_credential` (for the synced passkey, the passkey's own public key; for a YubiKey, a FIDO2 credential on it). A paper backup has no `cancel_credential` and cannot do any of this; it can only start a recovery (Process 2c). A WebAuthn assertion against a `cancel_credential` can cancel a pending device add, restore a device removed in the last 72 hours, reverse a device add from the last 7 days (Process 5), and cancel a pending recovery started with a *different* backup registration. The synced passkey never overrides a YubiKey: it can't cancel a YubiKey recovery, restore a device a YubiKey restore suspended, or reverse a device a YubiKey restored (Process 5; 2026-12-14, fourth review) or one a YubiKey recovery added (fifth review). A backup factor never cancels a backup's removal, its own or another's (2026-12-14, seventh review; the fifth review refused only its own): otherwise a thief holding the old synced passkey after the holder's recovery could keep the holder from removing it, and a thief holding two backup factors could cancel each one's removal with the other. Each backup has its own `cancel_credential` (Process 1). It cannot add a device, open a transfer window, or read anything.

**Other changes that use the same delay.** Changing notification channels, adding a backup registration after the first setup (Process 1, §Backups added later) and removing a backup registration also wait 72 hours, notify the existing channels, and can be cancelled the same way (a backup removal only with the account key from an active device, never by a backup factor: 2026-12-14, seventh review), so that a device holder cannot first silence the alerts, or plant their own backup factor, and then act unnoticed. These are not affected by the transfer window. A **YubiKey** backup that started a recovery that is still pending can't be removed until that recovery ends, so a thief holding the account key cannot remove the YubiKey whose recovery he is trying to block (the account key can't cancel that recovery directly, Process 2b step 3). A recovery whose 72 hours passed without anyone releasing it counts as ended, so an abandoned recovery does not block the removal for ever (2026-12-13, second review). *(2026-12-14, fifth review.)* A synced passkey or paper backup is removed even while its recovery is pending, and the removal cancels that recovery: the account key could cancel such a recovery anyway, so the block protected nothing, and it let a thief holding the old synced passkey keep the holder from removing it by starting recoveries.

**Cancelling with the account key needs a device (2026-12-14, fifth review).** Any of these delayed actions (a device add, a backup add or removal, a channel change) can be cancelled with the account key only together with the session of an **active device** of the account (`wallet.md §7.12`). A recovery does not change the account key (Process 3, §After a theft), so a thief may still hold it; but the rotation removed his devices, so he can no longer cancel the holder's changes with it. A backup factor's cancel needs no session. **A backup removal is the exception (2026-12-14, seventh review):** it is cancelled only by the account key with an active device's session; no backup factor, synced passkey, YubiKey or paper, cancels it (`403`). The holder who removes the backups a thief may hold therefore needs only to keep him off the account's devices, which the rotation already does.

**Recovery limit (2026-12-14, fourth review).** Recovery starts with a valid proof are limited to 3 per backup per 24 hours (`wallet.md §7.4`), counted per (`wallet_id`, `backup_id`), so someone who holds one factor (a thief with the phone and its synced passkey, or a finder of the paper sheet) cannot use up the holder's recoveries through the others. A retry from the device whose recovery of that backup is already running gets its recovery back and uses no slot.

**Rate limit (2026-12-13, second review).** Backup-factor challenges (`security-challenge`) are stateless, bound to the card and the action, valid for 5 minutes and usable once, so they are issued without a limit. Only failed backup-factor assertions are counted, per card (`wallet.md §7.12`); past the limit a failure is refused with `429`, but a valid assertion is always checked and never refused. So someone who knows only a `wallet_id` cannot block the holder's cancel, reverse or restore. *(Before, challenges were limited per client IP. Under oblivious transport every client's IP is the relay's, so anyone could use up that budget for every holder at once.)* Per-IP limits elsewhere trust a forwarded client address only from a relay the operator configured.

---

## Byte Formats

*Pinned 2026-12-13 (step 1.10) from the implementation (`wallet-sdk`, `wallet-service`).* HKDF is RFC 5869 with SHA3-256. AES-256-GCM uses a fresh random 12-byte nonce, written in front of the ciphertext (`nonce || ciphertext || tag`). Strings are UTF-8. Canonical JSON is RFC 8785. base64url is unpadded.

**Signed actions.** `signature = ML-DSA-44.Sign(account_key, canonicalize({ purpose, challenge, payload }))`, with a fresh single-use challenge from `POST /accounts/{wallet_id}/keyring/challenge` (`wallet.md §6.1`, which lists the purposes). For `keyring-update` and `backup-add`, `payload` is the whole request body without `challenge` and `signature`. For `recovery-device-register` (Process 2d step 6, 2026-12-14), `payload` is `{ wallet_id, recovery_id, webauthn_credential_id, webauthn_public_key, description }`. Recovery approval (Process 2d) signs `canonicalize({ purpose: "recovery-approval", payload: approval })`.

> **Legacy (superseded 2026-12-31):** this describes the pre-private-card-format model (address `keccak256(pubkey)`, content key from the public key, chain registry). Authoritative: `private_card_format.md` (card id from the DID identifier; the public key only verifies).

**Device wrapper.**
```
passkey_output    = keccak256(PRF output)
device_wrap_key   = HKDF-SHA3-256(ikm=passkey_output, salt=service_secret, info="card-protocol-device-wrap-key-v1", 32 bytes)
device_wrapper    = AES-256-GCM(device_wrap_key, decryption_key, aad = wallet_id (UTF-8, "0x" + 64 hex) || webauthn_credential_id (raw bytes))
```
A v0.4 key (migration only) is `HKDF-SHA3-256(ikm=passkey_output, salt=service_secret, info="card-protocol-wallet-decryption-key-v1", 32 bytes)`.

**Keyring blob.** `AES-256-GCM(decryption_key, JSON { entries: [ { cardAddress, privateKey (base64) } ] })`, no AAD. `keyring_id = keccak256(blob)`.

**Backup wrap.** `wrapped_blob = AES-256-GCM(wrapping_key, decryption_key)`, no AAD.

**Pairing (Process 4 Steps 2–3).**
- QR: `mcard-transfer:v1:` followed by base64url of the canonical JSON `{ v: 1, transfer_id, service_url, transfer_secret }` (`transfer_secret` base64url).
- Word code: the 24 BIP-39 English words encoding the 32 bytes `transfer_id (16 bytes) || transfer_secret (16 bytes)`, with BIP-39's 8-bit checksum (a single-word typo passes it about once in 256; such a code then fails at the transfer lookup or the entry MAC).
- Target entry: `{ body, mac }`, with `body = { v: 1, kem_pk, webauthn_credential_id, webauthn_public_key, description, capabilities: { prf, hardware_key_storage } }` (binary fields base64url) and `mac = HMAC-SHA3-256(HKDF-SHA3-256(ikm=transfer_secret, no salt, info="card-protocol-transfer-entry-mac-v1", 32 bytes), canonicalize(body))`.

**Confirmation code (Step 5).** `okm = HKDF-SHA3-256(ikm=transfer_secret, salt=transfer_id as its base64url string, info="card-protocol-transfer-confirm-v1" || target_kem_pk, 8 bytes)`; `truncate6(okm)` reads `okm` as a big-endian unsigned integer, takes it mod 10^6, and zero-pads to 6 digits.

**Mailbox blob (Step 8).**
```
k             = HKDF-SHA3-256(ikm=ML-KEM-768 shared secret, salt=transfer_secret, info="card-protocol-transfer-v1", 32 bytes)
mailbox_blob  = kem_ct (1088 bytes) || nonce (12) || AES-256-GCM(k, payload, aad = transfer_id as its base64url string)
payload       = JSON { wallet_id, decryption_key, service_secret, keyring_id }   (keys base64url)
```

**Mailbox read proof (Step 10, 2026-12-13, spec change 1.10).**
```
read_key       = HKDF-SHA3-256(ikm=transfer_secret, salt=transfer_id as its base64url string (UTF-8), info="card-protocol-transfer-mailbox-read-v1", 32 bytes)
message        = canonicalize({ purpose: "transfer-mailbox-read", transfer_id, issued_at })
               = {"issued_at":<integer>,"purpose":"transfer-mailbox-read","transfer_id":"<base64url>"}   (RFC 8785 key order)
mac            = HMAC-SHA3-256(read_key, message)
Authorization: TransferRead <issued_at as a decimal integer, milliseconds since the epoch>.<base64url(mac)>
```
The source uploads `read_key` (base64url, 32 bytes) as `mailbox_read_key` with the blob in Step 8. The primary service recomputes `mac` from its stored `read_key` and compares it in constant time. It accepts `issued_at` within 5 minutes of its own clock either way. There is no server nonce, so there is no issuance endpoint a stranger could use up. A replayed proof yields only ciphertext that only the target can open, and only within those 5 minutes.

Test vector: `transfer_secret` = bytes `00 01 … 0f` (16 bytes), `transfer_id` = `EBESExQVFhcYGRobHB0eHw` (bytes `10 11 … 1f`), `issued_at` = `1765584000000`:
```
read_key       = 6cfd1ac6625c5aecb8ee2c32ae8011b2c229d54d3f8f2e3c92fa7f45669ab077
Authorization: TransferRead 1765584000000.eWlayqRU1KHLG5c6B4aV4zs2G4U3_FM7ZwZetHXZaOE
```
(Pinned in `wallet-sdk` `test/multiDevice/primitives.test.ts` and `wallet-service` `test/mailbox-keyring-spec-change.test.ts`.)

**Recovery proof (Processes 2a–2c, 2026-12-13, third 1.10 review; paper proof changed 2026-12-14, fourth review).** Every recovery start carries a single-use challenge from `POST /accounts/{wallet_id}/security-challenge` with `{ kind: "recovery", target_id: backup_id, webauthn_credential_id }`. Its binding (`wallet.md §7.12`) is the string `recovery:<backup_id, lowercase>:<webauthn_credential_id of the recovering device, base64url>`. A synced passkey or YubiKey answers with an ordinary WebAuthn assertion over the challenge (as its base64url string) by its registered credential. A paper backup answers with:
```
paper_signing_key = HKDF-SHA3-256(ikm=paper_secret, no salt, info="card-paper-recovery-sign-v1", 32 bytes)   (an Ed25519 seed, RFC 8032)
paper_verifier    = base64url(Ed25519 public key of paper_signing_key)   (32 bytes; registered)
message           = canonicalize({ purpose: "paper-recovery", wallet_id, backup_id, webauthn_credential_id, challenge })
                  = {"backup_id":"<uuid>","challenge":"<base64url>","purpose":"paper-recovery","wallet_id":"<as in the request path>","webauthn_credential_id":"<base64url>"}   (RFC 8785 key order)
paper_proof       = base64url(Ed25519.Sign(paper_signing_key, message))   (64 bytes, 86 characters)
```
The service verifies with RFC 8032 strict (non-ZIP-215) rules, and refuses at registration a `paper_verifier` that is not a valid point or is of small order. Both sides use `@noble/curves` `ed25519`. `wrap_key = HKDF-SHA3-256(ikm=paper_secret, no salt, info="card-paper-wrap-v1", 32 bytes)`. *(Before 2026-12-14: `paper_verifier` was `recovery_mac_key = HKDF(…, info="card-paper-recovery-mac-v1")` and `paper_proof` an HMAC-SHA3-256 under it; that vector, `paper_proof = eV2tB-D9V50hGR6v_OjLR8BFNcagpe6eK7gw7WptMcA`, is withdrawn.)*

Test vector: `paper_secret` = bytes `00 01 … 0f` (16 bytes), `wallet_id` = `0x` followed by 64 × `1`, `backup_id` = `00000000-0000-4000-8000-000000000001`, `webauthn_credential_id` = `AQIDBA`, `challenge` = `Y2hhbGxlbmdl`:
```
paper_signing_key = 2322e9ebe7a41e3ba5007c0bcf9ba325c8ce9822289c9a02d63aec2de2cbfcee
paper_verifier    = hE2KLYlo4Tdkt6yW1e8laBvYN0O4T_Jnt5JqCO8yRd4
                    (844d8a2d8968e13764b7ac96d5ef25681bd83743b84ff267b7926a08ef3245de)
wrap_key          = 8af871cb920ca4c38e745c52eee6e9641e02f8f34f6c446ab4117dc7c2255b69
paper_proof       = 84D9oOEw77RxI8v1oClXp8CQO0lX4EvIvuW9UZKrTGOPDWXzaPPMT68PY9k6bRA62dpIZbuJ4Hl7miXPFFhgAg
```
(Ed25519 signatures are deterministic, so the proof is fixed. Pinned in `wallet-sdk` `test/wallet/paperRecovery.test.ts`, checked there against `node:crypto` too, and `wallet-service` `test/review3-backup-proof.test.ts`.)

**Recovery ids (2026-12-14, fourth review; §Recovery Ids).** `wallet_id` (32 bytes) is written from, and read back as, 64 lowercase hex digits with no `0x`; `backup_id` (16 bytes) from and as a lowercase UUID (hyphens at 8-4-4-4-12).
```
ids              = wallet_id (32 bytes) || backup_id (16 bytes)                       (48 bytes)
user handle      = 0x02 || ids                                                         (49 bytes ≤ WebAuthn's 64; synced passkey, and since the fifth review the YubiKey)
paper QR         = "mcard-recovery:v2:" || base64url(paper_secret (16) || ids)          (64 bytes before encoding)
paper QR, v1     = "mcard-recovery:v1:" || base64url(paper_secret)                     (still read; carries no ids)
account words    = BIP-39(wallet_id) (24 words, 8-bit checksum) || BIP-39(backup_id) (12 words, 4-bit checksum)
```
A user handle of another length or version (for example a random one) carries no ids. The YubiKey's credential uses the same layout with the YubiKey backup's `backup_id` (2026-12-14, fifth review), so one decoder reads both. Test vector: `paper_secret` = bytes `00 01 … 0f`, `wallet_id` = 64 × `1`, `backup_id` = `00000000-0000-4000-8000-000000000001`:
```
user handle      = AhERERERERERERERERERERERERERERERERERERERERERAAAAAAAAQACAAAAAAAAAAQ   (base64url)
paper QR         = mcard-recovery:v2:AAECAwQFBgcICQoLDA0ODxERERERERERERERERERERERERERERERERERERERERERAAAAAAAAQACAAAAAAAAAAQ
secret words     = abandon amount liar amount expire adjust cage candy arch gather drum buyer
account words    = baby mass dust captain baby mass dust captain baby mass dust captain baby mass dust captain baby mass dust captain baby mass dust cake
                   abandon abandon abandon abandon advice able abandon abandon abandon abandon abandon adapt
```
(Pinned in `wallet-sdk` `test/wallet/recoveryIds.test.ts` and `test/wallet/paperRecovery.test.ts`.)

> **Legacy (superseded 2026-12-31):** this describes the pre-private-card-format model (address `keccak256(pubkey)`, content key from the public key, chain registry). Authoritative: `private_card_format.md` (card id from the DID identifier; the public key only verifies).

**Target's saved state during a delayed add.** `target_kem_sk` and the transfer state are sealed under `HKDF-SHA3-256(ikm=passkey_output, salt=webauthn_credential_id as its base64url string, info="card-protocol-transfer-pending-v1", 32 bytes)`.

**Interrupted keyring flows.** A client that has re-encrypted the keyring but not yet finished its keyring calls (setup, recovery, migration) keeps the new key sealed under `HKDF-SHA3-256(ikm=passkey_output, salt=webauthn_credential_id (raw bytes), info="card-protocol-pending-keyring-v1", 32 bytes)`, with AAD binding the flow, `wallet_id`, credential, public key, for a recovery `recovery_id`, and the keyring the flow replaces. The AAD is the UTF-8 JSON array `[v, flow, wallet_id, credential_id, webauthn_public_key, recovery_id?, "replaces:" + replaces_keyring_id]` (absent optional entries left out). `replaces_keyring_id` is the account's keyring when the flow staged: for a recovery, `current_keyring_id` from `GET /recovery/{recovery_id}/release`; for setup, the provisional keyring; for a migration, the v0.4 keyring. The record also keeps, in the clear, the keyring that the next keyring call replaces (the flow's own provisional keyring, once its first call took effect). Every keyring call sends that id as `expected_keyring_id` (`wallet.md §7.3`). If the service answers `409 stale_keyring`, the resume stops with `stale_pending_keyring` and changes nothing, and the record stays until the holder discards it.

---

## Device Security Trade-offs

**1. Stolen, unlocked device.** Someone who holds one of the holder's devices and can pass its user verification (the holder's biometrics, or the device passcode where the platform falls back to it) can reconstruct the account key on that device, as they could before this version. What changes:
   - *Cloning the wallet to the thief's own device* takes 72 hours and notifies every channel, and the holder can cancel it with any other device or backup factor, unless the thief uses **Settings → Transfer to a new device**. That option is protected by the card-use check, the same check that already lets whoever passes it sign with the holder's cards, so **against a thief who can unlock the device, the transfer window removes the delay**. This was accepted deliberately (OQ-DEVICE-1, resolved). It still notifies every channel, and the holder can reverse the add with a backup factor for 7 days.
   - *Locking the holder out* is harder: removing another device only suspends it for 72 hours and a backup factor can restore it, and silencing the notification channels is itself delayed.
   - *Re-registering the wallet to drop the holder's other devices* needs a recovery that ran its full 72 hours without early approval and that the thief's own device started (Process 3), not just the account key. **Assume the thief also holds the synced passkey** (2026-12-14, fourth review): it is in the iCloud Keychain or Google Password Manager of the phone he took, so he can start a synced-passkey recovery. He cannot shorten it: approving it early from the phone he holds only adds his device (Process 2d), as the transfer window already lets him, and never removes the holder's. So he must wait 72 hours while every channel is told, and the holder cancels with the account key from any other device or with a YubiKey. He cannot spend a recovery the holder started, even once it is released and its `recovery_id` is in every notification: the rotation must keep the device that started it. When the holder's recovery completes, it cancels every pending change the thief made (a planted backup factor included) and removes every other device.
   - *Replacing only the keyring* needs a session of an active device and notifies every channel; it cannot remove devices, and a keyring that a backup still references is never deleted, so it cannot break the holder's recovery.
   - *Planting their own backup factor* (to cancel the holder's recoveries, restore their own devices, or receive the holder's alerts) waits 72 hours and notifies every channel (Process 1, §Backups added later).
   - *Cancelling the holder's recovery* is possible with the account key, or the synced passkey, for a recovery started with the synced passkey or the paper code, because that is how the holder stops someone who took over their Apple or Google account or found the sheet. A recovery started with a YubiKey can't be cancelled with the account key or the synced passkey (OQ-DEVICE-2, resolved; fourth review), only by another YubiKey, so a holder who keeps a YubiKey has a recovery path a thief holding a device can't block. Nor can he use up its starts: the daily limit counts per backup.
   - *Undoing what the holder's YubiKey did*: the synced passkey can't restore a device suspended by a YubiKey restore, reverse a device a YubiKey restored, or reverse a device a YubiKey recovery added (Process 5).
   - *After the holder recovers* (2026-12-14, fifth review): the thief may still have the account key, which a recovery never changes, and the old synced passkey. Without a device of the account the account key no longer cancels the holder's delayed changes (it can still cancel a synced-passkey or paper recovery, as anyone holding it always could), and no backup factor he holds can cancel a backup's removal (2026-12-14, seventh review: before, two synced passkeys could each cancel the other's); recoveries he starts with them don't hold that removal back, and the holder sees and cancels them. He can still sign as the card with the account key, so the wallet app prompts the holder to migrate the card to a new key (Process 3, §After a theft).

**2. Phishing with a QR code.** An attacker can show the holder a QR code ("scan to verify your membership") that is a target they control. The confirmation code does not help, because the attacker's device shows the matching code. Mitigations: only the add-device screens accept transfer payloads, the warning in Step 5 says the holder must be holding both devices, the target's description is shown, and **an add started outside Settings → Transfer to a new device waits 72 hours**, during which the holder is notified and can cancel. This is the main case the default delay protects against.

**3. Interception.** An attacker who photographs the QR code or the 24 words but does not control the target learns `transfer_secret`, so they can make mailbox read proofs (Process 4 Step 10). They still cannot read the payload, which is encrypted to `target_kem_sk`, and they cannot delete the mailbox, because a read does not delete it. Substituting their own key fails the MAC check (Step 4) and changes the confirmation code (Step 5). The read proof stops only people who know `transfer_id` alone. The primary service and relay see only ciphertext and timing.

**4. More devices, more exposure.** Each additional device that can unlock the account key is another device that can be stolen. Settings → Devices shows every device and when it last unlocked, so the holder can prune ones they no longer use.

**5. Backup factors as cancel credentials.** Someone who takes over the holder's Apple or Google account gets the synced passkey, and can cancel or reverse the holder's own device adds and restore removed devices. Because a restore also suspends the device that issued the removal (OQ-DEVICE-4), they can **suspend one of the holder's devices** by restoring a device the holder suspended, for example the holder's lost phone, which they may also hold. That is more than a nuisance: it can take the holder's working device away for up to 72 hours and bring back a device the holder meant to remove. It is still not a takeover: a backup factor can never add a device, add another backup factor, open a transfer window or read the wallet, and the holder's other backup factor can restore their device in turn. A holder who sees this should restore their own device with another backup factor, remove the synced passkey backup (which itself waits 72 hours) and rely on a YubiKey. What a YubiKey restored or suspended, the synced passkey can't undo (Process 5, 2026-12-14). The same applies to a thief who holds a holder device, since the synced passkey syncs there.

**6. Early approval (Process 2d).** Approval needs the account key and an open transfer window, the same conditions as an immediate device add, and since 2026-12-14 (fourth review) its effect is the same too: the recovering device is added, and nothing is rotated, removed or cancelled. So it grants nothing an immediate add does not. *(Before, an approved recovery could authorize the rotation of Process 3, which evicts every other device. A thief holding the setup phone has the account key, a transfer window and the synced passkey, so he could start a recovery, approve it himself and evict the holder in minutes.)* Only a recovery that ran its full 72 hours, during which the holder could cancel it, can evict.

---

## Open Questions

- **OQ-DEVICE-1 (resolved 2026-12-10): Should opening a transfer window require a backup factor?** No. Opening the window requires the card-use check, the same user verification as signing with a card, and nothing more. The consequence (a thief who can pass that check can skip the delay) is recorded in Device Security Trade-offs item 1.
- **OQ-DEVICE-2 (resolved 2026-12-13): Recovery cancellation by a thief.** A recovery started with a YubiKey can be cancelled only by a different backup factor, never by the account key. Passkey and paper recoveries stay cancellable by the account key (Process 2b step 3). *Extended 2026-12-14 (fourth review):* the synced passkey is not such a factor either, since it is on the devices a thief would hold; it also can't undo a YubiKey restore or reverse a device a YubiKey restored (Process 5). *Extended 2026-12-14 (fifth review):* nor reverse a device a YubiKey recovery added (Process 5). A pending recovery holds back its backup's removal only for a YubiKey, the one recovery the account key can't cancel (§The Device-Add Delay and the Transfer Window).
- **OQ-DEVICE-3 (resolved 2026-12-13): Delay length.** Fixed at 72 hours in v1, matching recovery. Holders can't choose another delay.
- **OQ-DEVICE-4 (resolved 2026-12-13): Suspend/restore loops.** Yes: a backup-factor restore also suspends the device that issued the removal (Process 5).
- **OQ-DEVICE-5 (resolved 2026-12-13): Migrating existing accounts.** No transition period. Only development accounts exist, so they migrate on first unlock (§Keyring Key and Device Wrappers).

---

## Key Security Properties

| Property | Mechanism |
|---|---|
| Primary service cannot read the wallet | Each device's wrapper needs `KDF(passkey_output, service_secret)`; the service holds `service_secret` and the wrappers but no passkey output |
| Backup service cannot read the wallet | Backup service holds wrapped blobs only; unwrapping requires the holder's synced passkey, YubiKey or recovery code |
| A found recovery sheet cannot immediately compromise the wallet | 72-hour cancellation window and notifications, as for a YubiKey; the code is single-keyring and void after any recovery |
| Synced passkey theft requires Apple/Google account access, or a holder device | The synced passkey syncs to every device on the account, so a thief who unlocks one holds it; either way he gets a 72-hour, announced recovery the holder can cancel, never an early eviction (Process 2d adds a device only) |
| A stolen phone cannot block the holder's YubiKey recovery | Neither the account key nor the synced passkey can cancel it; the daily limit counts per backup; the synced passkey can't undo a YubiKey restore |
| A thief who kept the account key and the synced passkey after the holder's recovery cannot undo the holder's changes | The account key cancels a delayed action only with an active device's session; only it, so used, cancels a backup removal, never a backup factor (seventh review); each backup has its own cancel credential; only a YubiKey's pending recovery holds back its removal; the holder's devices list open recoveries; the app prompts a card migration to retire the account key |
| A holder left with only a YubiKey can find the account | The YubiKey's discoverable credential carries `0x02 \|\| wallet_id \|\| backup_id` in its user handle (§Recovery Ids) |
| Early approval cannot evict | An approved-early recovery only adds the recovering device; a rotation needs a recovery that ran its full 72 hours unapproved (`403 recovery_approved_early`) |
| The service's database cannot forge a paper proof | `paper_verifier` is an Ed25519 public key; the proof is a signature over a single-use, bound challenge |
| YubiKey theft cannot immediately compromise wallet | 72-hour cancellation window; multi-channel notification allows the holder to abort |
| Account compromise alone does not decrypt the wallet | `service_secret` from the primary service is still required during re-registration |
| Lost synced passkey + lost device | Holder must switch recovery to YubiKey path, or re-enroll after regaining Apple/Google account access |
| Lost YubiKey + lost device (no synced passkey) | No recovery path; synced passkey default prevents this for most users |
| Adding a device requires the account key, not just possession of a device | The source must pass fresh user verification and reconstruct the account key to sign `DeviceAddAuthorization` (Process 4 Steps 6–7) |
| Adding a device is slow and visible by default | 72-hour delay with notifications, cancellable from any device or backup factor, unless the holder opened a transfer window in settings (§The Device-Add Delay and the Transfer Window) |
| The transfer mailbox cannot be read with `transfer_id` alone, and cannot be destroyed or decrypted even with the QR code or the 24 words | Each read proves knowledge of `transfer_secret` by an HMAC under a key derived from it; the service holds only the derived key; reads do not delete; the payload opens only with `target_kem_sk`; failed proofs are rate-limited |
| A stale keyring update cannot overwrite a newer one | `expected_keyring_id` in the signed body, checked under a row lock (`wallet.md §7.3`) |
| Transfer payload is readable only by the target | ML-KEM-768 encapsulation to an ephemeral key bound by MAC to the QR code; the primary service sees only ciphertext |
| Removing a device takes effect at once | The device never stores `decryption_key`; deleting or suspending its wrapper stops it unlocking (Process 5) |
| Alerts cannot be silenced quickly | Changing notification channels or removing a backup waits 72 hours and notifies the existing channels |
| A device holder cannot plant a backup factor or re-register the wallet | After first setup, adding a backup waits 72 hours and notifies the existing channels; rotating `service_secret` needs a released recovery that was not approved early, once, started by the device the rotation keeps; a rotation cancels every pending security action |
| A thief cannot spend the holder's recovery | The recovery records the credential of the device that started it; the rotation must keep exactly that device (`wallet.md §7.3`, `403` otherwise) |
| A stranger cannot block the holder's backup-factor actions | Challenges are stateless and unlimited; only failed assertions are counted, per card; a valid assertion is never refused |
| Replacing the keyring cannot strand a backup | A keyring-only update needs a device session and notifies every channel; a keyring that a live backup references is never deleted |
| Wallet service cannot read holder details | Details profiles are encrypted under `decryption_key` like the keyring; photo blobs are encrypted under per-photo keys the service never receives |
| Account key is cold during routine operations | All routine signing uses device sub-card keys; account key accessed only for sub-card creation and rotation |

---

## Error Paths

| Condition | Resolution |
|---|---|
| Passkey creation fails | Use a different device or browser; passkey is device- and origin-bound |
| Primary service unavailable during setup | Cannot complete wallet setup without a service secret; choose an available primary service |
| Synced passkey unavailable (e.g., account switched) | Use YubiKey recovery path if registered; otherwise recover Apple/Google account first |
| YubiKey PIN forgotten | YubiKey recovery is blocked; use synced passkey recovery path instead |
| Recovery code mistyped | The word checksum fails before any request; the holder re-enters the words |
| The service refuses the recovery code (`401 backup_proof_rejected`) | The code is wrong, or was voided by a later recovery (its backup was replaced), or the sheet was made before 2026-12-14 (MAC verifier, flagged `needs_reregistration`); the holder checks the words or tries another backup, and makes a new sheet from an unlocked device |
| New device has neither `wallet_id` nor `backup_id` | Read them from the synced passkey's or the YubiKey's user handle, or the paper sheet's QR code or account words (§Recovery Ids); a v1 sheet and a YubiKey registered before 2026-12-14 (fifth review) carry none, so use another factor's ids |
| Cancelling a delayed action with the account key refused with `401` | It needs the session of an active device of the account (fifth review); cancel from a device the holder still has, or with a backup factor |
| A backup factor's cancel of a backup removal refused with `403` (message prefix `backup_removal_needs_account_key`) | No backup factor cancels any backup's removal (seventh review; the fifth refused only its own); cancel it with the account key from an active device |
| Registering a backup refused with `409` (message prefix `cancel_credential_taken`) | Its `cancel_credential` is already a live backup's of the account, or a pending backup add's (seventh review); each backup needs its own credential |
| Re-registration refused with `403 recovery_approved_early` | The recovery was approved early (Process 2d): it adds this device (`POST /accounts/{wallet_id}/devices` with `recovery_id`) and never rotates. The SDK's `recoverWallet` does this itself |
| A YubiKey recovery cancel, device restore or reversal by the synced passkey refused with `403` | The synced passkey never overrides a YubiKey (Process 5); use another YubiKey, or the account key where it is allowed |
| Recovery start refused with `401` for a synced passkey or YubiKey | The assertion was not by the backup's registered credential, or its challenge expired (5 minutes) or was used; the app gets a new challenge and asks again |
| Recovery start refused with `409 recovering_credential_conflict` | This device's passkey belongs to another account, a removed device, or another key; the app creates a new device passkey and starts again |
| A recovery of the backup is already pending (another phone started it, or it ran out without being released) | Starting again with the backup factor replaces it: the old one is cancelled, the 72 hours restart, and every channel is told |
| Keyring blob unavailable from any federation member | Retry against other wallet services in the federation holding a replica; if no federation member has it (last resort), the keyring blob must be re-derived from any surviving private key material (manual recovery) |
| Cancellation window expires and holder did not intend recovery | Holder must immediately rotate all card sub-cards that may have been exposed; treat account keys as compromised; issue successor cards as needed |
| Device-add notification received and the holder did not start it | During the 72-hour delay: cancel it from any device or with a backup factor (Process 4 Step 9). If it was immediate (transfer window) or has completed: reverse it with a backup factor within 7 days (Process 5) and treat the wallet as fully compromised, since that device may have copied the account key: request 910 revocations from each card's issuer (row below) and issuer-initiated recovery rotation (`key_rotation.md §2.6`). |
| Transfer-window notification received and the holder did not open it | Same as above; the window lasts at most 15 minutes and allows one add. |
| Target crashes after reading the mailbox, before registering | The mailbox is still there (Process 4 Step 10): the target reads it again when it resumes |
| Someone else has the QR code or the 24 words (photographed them) | They can make read proofs, but they get only ciphertext that the target's `target_kem_sk` opens, and a read deletes nothing. Someone with only `transfer_id` cannot read at all; their failed proofs only use up the per-IP and per-transfer failure limits, which never refuse a correct proof |
| A word of the 24-word transfer code mistyped | The checksum catches it about 255 times in 256; otherwise the transfer is not found or the entry MAC fails (Process 4 Step 4), and the holder types the code again |
| Re-registration refused with `403` although the recovery was released | The rotation names a device other than the one that started the recovery. Complete the recovery on the device that started it (its passkey is recorded there), or start a new recovery from this device |
| An interrupted recovery is resumed after a newer recovery of the same card finished | The keyring update is refused (`409 stale_keyring`) and nothing changes; the newer keyring and device stay. The client reports `stale_pending_keyring`, and the holder discards the interrupted recovery |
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
- `specs/object_specs/wallet.md` — wallet service wire protocol (challenge/response, session tokens, keyring/recovery endpoints) implementing this spec's processes; §7.4 `POST /recovery/{recovery_id}/approve` and §7.12 device and transfer endpoints (proposed) implement Processes 2d, 4 and 5
- `specs/object_specs/wallet_sdk.md` — §5.8 (proposed) client functions for Processes 2d, 4 and 5
- `specs/key_rotation.md §1.5, §3` — sub-card replacement on a new device; keyring re-encryption
- `specs/subcards.md §Sub-Card Revocation` — code 811 for a retired device's sub-card
