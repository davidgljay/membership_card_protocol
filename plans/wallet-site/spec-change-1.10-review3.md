# Spec change proposal: findings from the third 1.10 review

**Status:** approved by David as drafted, 2026-12-13.

**What prompted this.** A third fresh Opus review of PR 49 found a deeper gap. The service never checks that the device doing a recovery actually holds the backup factor. All it needs is a released `recovery_id` and the primary card key. A thief holding one unlocked phone already has that key, so he can start a "recovery" against the holder's YubiKey backup, release it, and rotate. That evicts the holder's other devices, and the holder can't undo it. Scratch tests confirm this. The other findings are ways to block or stall a real holder's recovery.

## 1. A recovery must prove the backup factor (critical)

**Today:** `POST /recovery` names a `backup_id` and the new device's credential. Neither initiation, release nor rotation checks the backup itself.

**Proposed:**
- Initiation carries proof of the backup factor, bound to `{card_hash, backup_id, recovering credential_id}` through a security challenge:
  - **YubiKey or synced passkey:** a WebAuthn assertion by that backup's own credential.
  - **Paper:** a MAC under a key derived from the paper secret, checked against a verifier registered with the backup.
- Without valid proof the service answers 401, and no window is created.
- Passkey and paper recoveries use the same proof.

## 2. Strangers can't use up the recovery limit (high)

**Today:** the 3-a-day limit on `POST /recovery` counts every call before anything is checked. Three bogus calls a day from anyone who knows the `card_hash` block the holder.

**Proposed:**
- Only calls with valid backup proof count toward the daily limit.
- Failed proofs are limited separately, per card, and never block a valid call.

## 3. A stuck window never blocks the holder (high)

**Today:** any pending window on a backup returns 409 to a different device, even long after it expired. If the holder's recovering phone dies, the new phone is blocked.

**Proposed:**
- An expired, unreleased window counts as ended, everywhere.
- A new initiation with fresh backup proof from a different device replaces a pending window on that backup. This restarts the 72 hours and notifies every channel. It is safe, because only someone holding the backup can do it (part 1).
- The SDK shows the 409 with a clear next step.

## 4. A rotation closes other recovery windows (medium)

**Today:** after the holder recovers, a window on another backup can stay pending.

**Proposed:** a rotation cancels every other pending recovery window on the account and notifies every channel.

## Code-only fixes (no approval needed, in progress)

- A same-device retry must match the public key too.
- Spent challenges are pruned by the app clock, so no replay window opens.
- Rotation notifications survive a crash between commit and send.
