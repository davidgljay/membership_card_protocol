# Spec change proposal: findings from the fifth 1.10 review

**Status:** proposed 2026-12-14. Waiting for David (Checkpoint B).

**What the review found.** The fifth Opus review confirmed that the stolen-phone fixes work. An early-approved recovery can no longer evict anyone, by any sequence of calls. Two problems remain.

1. **A recovery doesn't take everything back from the thief.**
   - Process 3 rotates the service secret but not the primary card key, so the thief keeps that key after the holder recovers.
   - The thief also keeps the old synced passkey.
   - With those two, he can cancel the holder's attempts to remove the synced passkey. He can also keep starting synced-passkey recoveries, which the holder must cancel every 72 hours, indefinitely.
2. **"Phone lost, YubiKey only" cannot recover.** The YubiKey doesn't carry the account IDs, and nothing else the holder still has does either.

## 1. Cutting off a thief after recovery (high)

- Cancelling a security action with the primary card key also needs an active device session. After the holder's rotation removes the thief's devices, he loses that power.
- A backup factor can never cancel its own removal.
- A pending recovery blocks removing its backup only for a YubiKey backup. For a synced passkey or paper, the primary key can cancel the recovery anyway, so the block protects nothing.
- A session route lists pending recoveries, so the app can show them. That makes the spec's "visible in the wallet app" claim true.
- The spec says plainly that the primary card key does not change on recovery. After a theft, the app prompts the holder to migrate the card to a new key, the only way to retire a key the thief has seen.

## 2. YubiKey-only recovery works (high)

The YubiKey's credential is registered as discoverable, with the same user handle as the synced passkey: `0x02 ‖ card_hash ‖ backup_id`. A new device can then read the IDs straight from the key.

Trade-off: a discoverable credential uses one of the key's limited resident slots, typically 25 to 100.

## 3. The synced passkey can't reverse a YubiKey recovery's device (medium)

Reversing a device that a recovery added follows the same rule as cancelling: the synced passkey can't undo what a YubiKey did.

## Code-only fixes (in progress, no approval needed)

- A unique index stops two delayed backup adds from claiming the same `backup_id`.
- Each due security action runs in its own savepoint, so one bad action can't stall the scheduled sweep.
- A retried backup registration that already succeeded counts as success, not 409.
- The migration flags old-format paper backup adds that are still queued.
