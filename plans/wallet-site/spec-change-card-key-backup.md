# Spec change: backing up card keys accepted after setup

Status: draft, awaiting David's approval (Checkpoint B). The wallet-sdk code on branch
`h1-keyring-backup` already behaves this way; nothing under `specs/` changes until approved.

## Why

The wallet app review (step 2.4) found that a card accepted after setup was written only to
the device's local keyring. The service-side keyring, and so every backup, held the primary
key alone. Losing the device lost every card. The SDK fix uploads the keyring before every
claim. Three spec texts don't match that:

- Recovery fetches the keyring a backup was registered with. That keyring predates every
  card accepted since, so recovery must also read the account's current keyring.
- The acceptance specs still describe the v0.4 key model (`KDF(passkey_output, service_secret)`).
- Nothing says how a second device learns about cards another device added.

## Changes

### 1. `wallet_backup_and_recovery.md` Process 2a steps 7 and 9 (mirror in 2b steps 6/8, 2c step 4)

> 7. The client fetches two keyrings by id from any reachable federation member, checking
> `keccak256(blob) = id` for each: the backup's keyring (`keyring_id`, released in step 6) and
> the account's current keyring (`current_keyring_id`, returned by the same release). If they
> are the same, one fetch suffices.
>
> 9. The client decrypts both with `decryption_key`. The recovered keyring is every entry of
> the backup's keyring, plus every entry of the current keyring whose card address is not
> already present and whose private key derives the public key that hashes to that address.
> No entry of the backup's keyring is ever removed or replaced. If the current keyring cannot
> be fetched or fails its hash check, the client stops and retries; it must not start
> Process 3, whose rotation deletes the current keyring. If the current keyring is fetched
> intact but does not decrypt under `decryption_key` (the wallet's key was replaced after
> this backup was registered), the client tells the holder that cards accepted since then
> cannot be recovered with this backup, and continues only on the holder's explicit
> confirmation.

Why not point backups at the latest keyring instead: one keyring PUT by a thief would then
poison every backup. The backup's own keyring stays the floor; the current keyring only adds.

### 2. `wallet_backup_and_recovery.md` §Keyring Storage and Replication

- "the append-only encrypted store of the holder's primary card private keys" becomes
  "every card private key the holder holds: the primary key plus one per accepted card".
- Add:

> Cards accepted after setup are added by keyring-only updates (`wallet.md` §7.3) under the
> same `decryption_key`, so every backup registered under that key opens every later
> keyring. The client uploads the updated keyring, and the service confirms it, before the
> new card key signs anything. A keyring-only update names the keyring it replaces. On
> `409 stale_keyring` the client fetches the current keyring, merges as in Process 2a step 9
> (its own entries trusted), and retries. The service keeps the current keyring and every
> keyring a live backup references. Process 3 re-encrypts the recovered (merged) keyring.

### 3. `open_offer_acceptance_new_wallet.md` (lines ~81-85) and `open_offer_acceptance_existing_wallet.md` steps 5-6

- Replace the `KDF(passkey_output, service_secret)` wording with the current model: unlock
  through the device wrapper, add the new key, then a keyring-only `PUT` with
  `expected_keyring_id` under a device session, with the 409 merge above.
- Step 5: "fresh" means never used to sign and never disclosed. A key staged for an offer
  whose upload failed may be reused for that same offer only.

### 4. Other devices (Process 4 / unlock)

> On unlock, a device compares the `keyring_id` the service reports with its cached keyring.
> If they differ, it fetches the current keyring, validates it as in Process 2a step 9, and
> adopts it, uploading any entry only it holds.

### 5. "After a theft" (threat model)

> Someone holding an unlocked device can add keys to the keyring. Those are keys they
> generated, so cards accepted during the theft window should be treated as compromised and
> re-issued; wallets show each card's acceptance date. They cannot remove or replace
> entries a backup already holds.

## Open question (not part of this change)

Every card acceptance now sends a `keyring_replaced` notice on every channel (`wallet.md`
§7.3, H4). That is correct but noisy, and noise weakens the one alert against a thief
replacing the keyring. A later change could word it "a device updated your wallet (this
happens when you accept a card)" and add a stronger alert when the keyring shrinks.
