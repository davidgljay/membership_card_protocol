# Spec change summary: paper backup (D20, M11)

**Status:** approved by David and applied 2026-12-06. While applying: `addPaperBackup` re-derives `decryption_key` inside its own scope from the passkey PRF output and `service_secret` (it runs after setup, so it can't reuse setup's scope); `wallet_sdk.md` §10 names it alongside `setupWallet` and `recoverWallet`. `startPaperRecovery` hands `recoverWallet` an opaque unwrap handle, so the caller never holds `wrap_key`. A `confirmPaperWords` helper backs the retype-three-words check.

## What it is
A paper backup is a printed **recovery code**. It works like the YubiKey backup, but the secret is on paper instead of in a hardware key:
- the code unwraps the wallet's `decryption_key` after the usual 72-hour window;
- the backup service stores only the wrapped key and cannot unwrap it.

Brief 01 calls this a "paper passkey". It is not a WebAuthn passkey, because those can't be printed. This draft calls it a **recovery code** in the specs. The UI word is for the Brief 03 vocabulary (Checkpoint J). I suggest "recovery sheet".

## The code
- **Secret:** 128 random bits, generated on the device.
- **Shown as:**
  - **12 words** from the BIP-39 English list, which is public and has a built-in checksum, so a mistyped word is caught;
  - a **QR code** of `mcard-recovery:v1:<base64url secret>` on the same sheet.
- **Everything else is derived from the secret** with HKDF-SHA3-256, each under its own label:
  - `wrap_key`, under `card-paper-wrap-v1`, encrypts `decryption_key`: `wrapped_blob = AES-GCM(wrap_key, decryption_key)`;
  - `account_tag`, under `card-paper-account-v1`, 16 bytes, finds the backup at the service, as in the D19 locator;
  - `initiation_proof`, under `card-paper-initiate-v1`, proves the holder has the code when starting a recovery. The service stores only `SHA3-256(initiation_proof)`.
- **No service tag** on the sheet: twelve words are enough to type. On a fresh device, the wallet app asks each service it knows (its default first, then the federation list) with the `account_tag`. The tag is random-looking and reveals nothing to a service that doesn't hold it.
- **No stretching is needed:** the code is 128 bits, not a password, and guesses are rate-limited online.

The three outputs are separate HKDF branches. Seeing `initiation_proof` at recovery start doesn't help the service, or anyone who reads its database, recover `wrap_key`.

## Setup (S2, "Add a recovery sheet")
1. The device generates the secret and derives the three values.
2. It sends the service `{ type: "paper", wrapped_blob, keyring_id, notification_channels, cancellation_pubkey, account_tag, initiation_proof_hash }`.
3. It shows the sheet once, printable or for writing down by hand. The sheet carries the 12 words, the QR code, the date and the wallet app's name, plus a line saying that anyone holding the sheet can start a recovery and that it should be kept somewhere safe.
4. Before the backup counts as added, the holder confirms by retyping three of the words, chosen at random.
5. The app never stores the secret. Printing is done in the browser or device, and the sheet is never uploaded.

## Recovery (S2X, "Use my recovery sheet")
1. The holder types the 12 words or scans the QR code. The checksum catches typos.
2. The app derives `account_tag` and `initiation_proof`, and calls `POST /recovery/paper` with `{ account_tag, initiation_proof }` on each known service until one recognises it.
3. That service checks the proof against the stored hash and opens the 72-hour window with alerts, exactly as for other backups.
4. After release, the app unwraps `decryption_key` with `wrap_key` and continues with Process 3 (re-registration).
5. Recovery replaces the keyring and its `decryption_key`, so **every paper backup is void after a recovery**. The app prompts the holder to make a new sheet, the same rule as the other backups (OQ-WALLET-2).

## Risks, stated in the spec
- **Anyone who finds the sheet can start a recovery.** The 72-hour window and alerts are the defence, as for a stolen Apple or Google account. The holder cancels with their primary key from a device they still have.
- **No alert contact (allowed by D14) and no device left:** a found sheet recovers the wallet unnoticed. The app says so when someone adds a sheet without an alert contact, and recommends adding one.
- **The pending recovery has to be visible in the app.** A recovery in progress shows on any device where the wallet still runs (S2A, which needs the pending-recoveries read, M9). This is the backstop when there are no alert contacts.
- **Phishing:** 12 words look like a crypto seed phrase. The sheet and app say the words are only ever typed into the wallet app's recovery screen.

## Service and SDK changes
- **`wallet.md`:**
  - `type` gains `paper`;
  - `backup_registrations` gains `initiation_proof_hash` (paper) and reuses `account_tag` (D19);
  - new route `POST /recovery/paper` (no auth beyond the proof; rate limits per IP and per `account_tag`; the same `404` for unknown tag and wrong proof; returns `{ recovery_id, expires_at, card_hash, backup_id }`);
  - `POST /accounts/{card_hash}/recovery` refuses paper backups, as it does passkey ones.
- **`wallet_sdk.md`:**
  - `addPaperBackup(providers, session)` returns `{ backupId, words, qrPayload }` once and keeps nothing;
  - `startPaperRecovery(words | qrPayload, knownServices)`;
  - `recoverWallet` accepts a paper unwrap;
  - word encoding and the checksum live in wallet-sdk and are tested against BIP-39 test vectors.
- **Where it unwraps:** `wrap_key` and `decryption_key` exist only inside `addPaperBackup` and `recoverWallet`, like the other factors (wallet_sdk §10, invariant 1).

## Spec files touched
1. **`wallet_backup_and_recovery.md`:**
   - Process 1, new step 14b: paper backup registration;
   - new Process 2c: paper recovery;
   - §Account Locator, noting that paper uses a derived `account_tag`;
   - Postconditions and security properties;
   - Error Paths: a wrong code, and an unknown tag;
   - a changelog entry.
2. **`wallet.md`:** §5 data model, §7.4 routes, §8 error table, changelog.
3. **`wallet_sdk.md`:** §5.5 backups, §5.6 recovery, §10 invariants, changelog.

## Not changed
The keyring, `decryption_key` derivation, the 72-hour window, cancellation, release, and the passkey and YubiKey backups.

## Plan impact
- **Scope:** paper backup is in v1 (D20), as S2 "Add a recovery sheet" and S2X "Use my recovery sheet". Phase 3's settings and recovery step (3.3) already lists paper, so no new step is needed.
- **The printed sheet needs a design.** It is a new surface: a page layout plus print CSS. It goes through the visual guide (Checkpoint J), as a small addition to the S2 design work.
- **Code (Phase 1):**
  - wallet-service: the route, migration and tests;
  - wallet-sdk: the two functions, word encoding, tests;
  - My Cards: the screens and the print view;
  - MockCore: model `addPaperBackup` and paper recovery.
- **Review:** paper backup is custody code, so it gets the ★ fresh-context review with the other recovery flows.
