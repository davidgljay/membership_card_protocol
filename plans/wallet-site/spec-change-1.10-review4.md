# Spec change proposal: findings from the fourth 1.10 review

**Status:** proposed 2026-12-13, waiting for David (Checkpoint B).

**What prompted this.** The third-round fix makes a recovery prove its backup factor. That closes the hole for YubiKey and paper backups. But the synced passkey lives in iCloud Keychain or Google Password Manager on the setup phone, which is the phone most likely to be stolen. A thief who can unlock that phone therefore holds a backup factor too. Today he can start a recovery with it, approve it early from the same phone, and evict every other device at once. He can then cancel the holder's YubiKey recovery with the synced passkey and lock the holder out for good. A scratch test confirms both.

## 1. Early approval adds a device. It never evicts (critical)

**Proposed:**
- A recovery approved early (Process 2d) only adds the recovering device, the same as an immediate device add. It cannot rotate the service secret or remove other devices.
- Only a recovery that ran its full 72 hours without approval can authorise the rotation that evicts other devices.
- The spec says this explicitly, and corrects trade-off 6 and Process 2d.

## 2. The synced passkey can't cancel a YubiKey recovery (critical)

**Proposed:**
- A recovery started with the YubiKey can't be cancelled by the synced passkey. This extends OQ-DEVICE-2, which already stops the phone key.
- The threat model is rewritten to say the synced passkey is assumed present on every holder device a thief might hold.

**What a thief who steals the phone can still do:** start a synced-passkey recovery and wait 72 hours. During that time the holder can cancel it with the primary key from any other device, or with the YubiKey, and every channel is notified.

## 3. The daily recovery limit counts per backup (medium)

**Proposed:**
- The 3-a-day limit counts per backup, not per card. Someone holding one factor (for example a paper finder) can then no longer block recovery through the others.
- A same-device retry doesn't use up a slot.

## 4. A holder on a new device can find their account (medium)

**Today:** recovery needs the `card_hash` and `backup_id`, which were stored on the lost phone. There is no lookup route.

**Proposed:**
- The paper sheet and its QR carry `card_hash` and `backup_id`.
- The synced passkey's user handle carries them too, so a new device signed into the same Apple or Google account can find them.
- No server lookup route is needed.

## 5. The paper verifier becomes a public key (low)

**Today:** `paper_verifier` is a symmetric MAC key. Anyone who reads the service database can forge paper proofs. They can't take over the wallet, but they can start alarming recoveries and use up the limit.

**Proposed:** the verifier becomes an Ed25519 public key derived from the paper secret, and the proof is a signature. The database then holds nothing that can forge a proof.

## Code-only fixes (no approval needed, in progress)

- A rotation also voids other released but unspent recoveries. wallet.md §7.3 already requires this.
- Recovery-initiated notices are queued in the same transaction as the window.
- The migration voids windows opened under the old no-proof rule, and flags backups that can no longer recover.
- A failing bundled-server smoke test is being investigated.
