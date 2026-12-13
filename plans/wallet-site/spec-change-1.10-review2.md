# Spec change proposal: findings from the second 1.10 review

**Status:** approved by David as drafted, 2026-12-13.

**What prompted it.** A fresh Opus review of PR 49 found four ways that a thief holding one unlocked device can still get around the protections approved this morning. A scratch exploit test (`/tmp/rev110/exploit.test.ts`) confirmed three of them. Fixing them changes the spec, in `wallet.md` §7.3, §7.12 and Process 3.

## 1. Bind a recovery's rotation to the device that started it (H1)

**Today:**
- A rotation needs the primary card key and a released `recovery_id`.
- The thief has the primary key.
- The `recovery_id` is the cancellation code sent by email and SMS, and release needs no authentication.

So the thief can wait for the holder's YubiKey recovery to release, then spend it on his own rotation. The holder is locked out, and the thief can do it again for every new recovery.

**Proposed:**
- `POST /recovery` records the credential ID of the recovering device.
- The rotation's `device` must be that credential. If it isn't, the service returns 403.

## 2. A recovery rotation evicts everything else (H2)

**Today:**
- A rotation cancels only pending device adds and removals.
- A pending `backup_add` survives. The thief may have planted one and labelled it `yubikey`, so the phone key can't cancel it, and it goes live 72 hours after the holder recovers.
- A rotation sent without a `device` leaves every device active.

**Proposed:**
- A rotation cancels every pending security action and notifies every channel.
- A rotation must name the device it keeps. Every other device is removed.

## 3. Rate limits that a thief can't use to block the holder (H3)

**Today:** under OHTTP, the per-IP limit on `security-challenge` counts the relay's IP. Ten calls an hour from anyone through the relay block every holder's backup-factor reverse, restore and cancel.

**Proposed:**
- Issue challenges without a limit. They are stateless, HMAC-bound and short-lived.
- Rate-limit only failed assertions, per card. A valid assertion is never refused.
- Trust `X-Forwarded-For` only from the configured relay.

## 4. Replacing only the keyring (H4)

**Today:**
- A `PUT /keyring` with no `device` and no rotation needs only the primary key, with no session and no notification.
- It can replace the blob, and peers are told to delete the old keyring that backups may still point to.
- The spec says this call clears wrappers. The code doesn't.

**Proposed:**
- This call needs a device session and notifies every channel.
- The service never deletes a keyring that an active backup still references.
- Wrappers are kept, because the `decryption_key` is unchanged. The spec line is corrected to match.

## 5. Smaller spec text fixes

- **QR photographer (M1).** Reword the claim. Someone who photographs the QR or the 24 words can make read proofs. They still get only ciphertext that the target device alone can open, and they can't delete the mailbox. The read proof stops people who know only the `transfer_id`.
- **Abandoned recoveries (L3).** A recovery window that expired without being released counts as ended, so it no longer blocks removing its backup.
- **Typo checksum.** State the claim honestly. A single-word typo is caught by the checksum about 255 times in 256. The rest fail at the entry MAC or the transfer lookup, so pairing never completes with the wrong device.
