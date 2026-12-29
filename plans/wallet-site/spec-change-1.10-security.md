# Spec change proposal: step 1.10 security fixes

**Status:** approved by David as drafted, 2026-12-13. He also approved two additions: a re-readable transfer mailbox with a read proof, and `expected_keyring_id` on keyring updates. Touches `specs/object_specs/wallet.md` §7.3, §7.4, §7.12 and `specs/process_specs/wallet_backup_and_recovery.md` Processes 1, 3, 4, 5.

A fresh security review and a separate adversarial test pass both found that two endpoints let **a thief holding one unlocked device** undo the v0.5 protections. In both cases the spec itself allows it, so the fix needs spec text.

## 1. Keyring replacement (wallet.md §7.3, Process 3)
**Today:** `PUT /accounts/{card_hash}/keyring` needs only a primary-key signature over a challenge. With `rotate_service_secret: true` it removes every other device at once: no suspension, no backup-factor restore, no notification. With `false` it can overwrite another device's wrapper.

**Proposed:**
- `rotate_service_secret: true` is accepted only with the `recovery_id` of a released or approved recovery for this account. Each `recovery_id` can be used once.
- The whole request body is signed as a signed action (purpose `keyring-update`), not just the challenge.
- `rotate_service_secret: false` with a `device` object is accepted only from that device's own session.
- A removed device is never revived.
- Every rotation notifies every channel.

## 2. Registering a backup factor (wallet.md §7.4, Process 1)
**Today:** `POST /accounts/{card_hash}/backups` needs only a device session. A thief can register their own backup factor, and with it:
- cancel the holder's YubiKey recovery, which undoes OQ-DEVICE-2;
- restore their own removed device while suspending the holder's, which undoes OQ-DEVICE-4;
- receive the holder's security alerts.

**Proposed:**
- After the wallet's first setup, adding a backup factor (or a `cancel_credential`) is a delayed security action. It needs a primary-key signed action, waits 72 hours, notifies the existing channels, and can be cancelled like a device add.
- Backups registered during initial setup, before any second device exists, are immediate, as today.
- A backup that started a pending recovery can't be removed until that recovery ends.

## 3. Smaller changes
- **Rate limit (§7.12):** `security-challenge` is limited per IP, with a much higher ceiling per card. Anyone who knows a `card_hash` can currently use up the 10-per-hour budget and block the holder's restores for the whole 72 hours.
- **Removal (Process 5 step 3):** a removed device's sub-card is revoked when the removal becomes final, or on retire, not at the moment of suspension. A suspension can be undone; a revocation can't.
- **Reversal (Process 5):** a backup factor names the action it is taking (`reverse` or `restore`), bound to its challenge. A device added in the last 7 days can be reversed even while it is suspended.
- **Pairing code (Process 4):** 24 words instead of 12. Twelve words can't carry both the transfer ID and the secret.
- **Byte formats:** pin the formats in the spec: signed-action bytes, KDF and MAC labels, the mailbox layout and the confirmation-code derivation.
- **Trade-off #5:** reword it. Because of OQ-DEVICE-4, someone who takes over the synced passkey can now suspend a holder's device by restoring one the holder suspended. That is more than "a nuisance".
