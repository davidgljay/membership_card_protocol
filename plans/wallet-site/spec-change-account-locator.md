# Spec change summary: an account locator in the passkey (D19, M6)

**Status:** approved by David and applied 2026-12-06. While applying: the stale PRF "known gap" notes in `app_sdk.md` and `wallet_sdk.md` now say web is fixed (90f2bc06) and React Native is still open (G9); `wallet.md` marks the new routes as specified ahead of the code.

## The problem
On a fresh device, "Use my passkey" has to tell the backup service which account and backup to recover. Today it can't:
- `POST /accounts/{card_hash}/recovery` needs the `card_hash` and a `backup_id`. A person who has lost their phone has neither.
- `wallet_backup_and_recovery.md` Process 2a step 2 only says the app "identifies the account".
- `PasskeyProvider.register` takes no user ID, and the passkey's user handle is random and known only to the authenticator.
- `PasskeyProvider.assert` doesn't return the user handle.
- Recovery initiation is unauthenticated. Anyone who knows a `card_hash` and `backup_id` can start a 72-hour recovery and set off the alerts.

## Design

### The locator
When the wallet registers its synced recovery passkey, it sets the WebAuthn user handle (`user.id`, at most 64 bytes) to an **account locator**. The locator is 33 bytes:

```
locator = 0x01 (version) || service_tag (16 bytes) || account_tag (16 bytes)
service_tag = first 16 bytes of keccak256("mcard-wallet-service:" || backup service origin)
account_tag = 16 random bytes, generated once per backup registration
```

- **Not secret, and not linkable across services.** `account_tag` is random. It goes only to the one backup service holding that backup. `service_tag` reveals only which service the account uses, and only to whoever can already see the passkey: the wallet app and that service.
- **Finding the service.** The wallet app compares `service_tag` with the hashes of the services it knows: its own default, plus the federation peer list. On a match, it knows where to go. So the locator works even when the new wallet was set up with a non-default service (the `w` in an invite link, D18).
- **A discoverable passkey.** The recovery passkey is created with `residentKey: "required"`, so a fresh device can use it with no credential ID supplied.

### Recovery initiation, authenticated by the passkey
Two new routes in `wallet.md` §7.4 replace the card_hash route for passkey recovery:
- **`POST /recovery/passkey/challenge`:** no body. Returns `{ challenge, expires_at }`. Rate-limited per IP.
- **`POST /recovery/passkey`:** body `{ challenge, assertion }`. The service:
  1. reads the locator from `assertion.response.userHandle` and finds the backup registration by `account_tag`;
  2. verifies the assertion against the passkey public key it stored at backup registration;
  3. consumes the challenge;
  4. starts the recovery window, exactly as the current route does.

  It returns `{ recovery_id, expires_at, card_hash }`.

With this, starting a recovery requires the passkey itself, not just knowing two identifiers. The 72-hour window and the alerts are unchanged. A locator that isn't found and a signature that fails both return the same `404`, so the route can't be used to probe for accounts.

**The old route:** `POST /accounts/{card_hash}/recovery` stays for YubiKey recovery (Process 2b), where the hardware key holds no locator. It gains a rule: a backup of type `synced_passkey` can only be started through the passkey route.

### What's stored at backup registration
`POST /accounts/{card_hash}/backups` for `synced_passkey` gains two fields:
- `account_tag`: unique per service;
- the recovery passkey's `credential_id`, `public_key` (COSE) and `rp_id`.

The wallet service data model gains these columns on the backup registration.

### SDK interfaces
- **`PasskeyProvider.register(challenge, options?)`:** new options `{ userId?: Uint8Array; userName?: string; discoverable?: boolean }`. Web passes them to `navigator.credentials.create`. RN passes them to `react-native-passkey`.
- **`PasskeyProvider.assert`:** its result gains `userHandle?: Uint8Array` on web and RN.
- **wallet-sdk:**
  - `setupWallet` builds the locator, registers the recovery passkey with it, and sends `account_tag` and the credential to the service.
  - New `startPasskeyRecovery(providers, knownServices)` does a discoverable assertion, matches `service_tag`, and calls the passkey route.
  - `recoverWallet` then continues from the `recovery_id` as now.
  - The caller no longer supplies `cardHash` or `backupId`.

### More than one wallet app
- **The locator is app-neutral.** It names a backup service and an account, never a wallet app, so any wallet app can read and use it. The version byte leaves room to change the format later.
- **What limits recovery is the passkey, not the locator.** A passkey belongs to one relying-party domain (the RP ID). Only web pages under that domain can use it, plus native apps the domain's owner has allowed (Apple associated domains, Android Digital Asset Links). Its PRF output, which unwraps the keyring, is tied to the same credential.
  - **One operator, several apps.** My Cards on web, iOS and Android share the RP ID `my.membershipcard.io` (strategic plan, stack table). A passkey made in any of them recovers in any of them. A future app from the same operator joins by being added to the same domain's association files.
  - **Different operators.** Another company's wallet app can't use a My Cards passkey, so recovery happens in the wallet app family that created the backup. Someone moving to another operator's app moves their cards with card migration (`card_migration.md`) while they still have access, then sets up new backups there.
- **A shared protocol-wide RP ID was considered and not proposed.** All certified wallets would share one neutral passkey domain and list each other through related origins (`/.well-known/webauthn`). That would make cross-operator recovery possible, but:
  - one party would control every wallet's passkeys;
  - browsers cap related origins at a handful of sites;
  - native apps would need that party's association files.
- **Added to the spec:** a backup records the RP ID of its recovery passkey, and `wallet_backup_and_recovery.md` states that passkey recovery runs in a wallet app that can use that RP ID.

## Spec files touched
1. **`wallet_backup_and_recovery.md`:**
   - Process 1: the synced recovery passkey is discoverable and carries the locator, and the backup registration sends `account_tag` and the credential.
   - Process 2a step 2: the authenticated passkey initiation and service discovery.
   - Security notes: initiation now needs the passkey.
   - A note that passkey recovery runs in a wallet app that can use the backup's RP ID, and that moving operators is migration, not recovery.
2. **`wallet.md`:**
   - §7.4: the two new routes and the `synced_passkey` rule on the old route;
   - the backup registration body;
   - the data model rows;
   - a changelog entry.
3. **`app_sdk.md`:** the `PasskeyProvider` interface (register options, `userHandle`).
4. **`wallet_sdk.md`:**
   - §5.3 setup: building the locator;
   - §5.6 recovery: `startPasskeyRecovery`, and dropping `cardHash` and `backupId` from the passkey path;
   - the stale "web provider lacks PRF" note is also corrected.
5. **`client_sdk.md`:** the matching interface lines, where it repeats them.

## Not changed
- The 72-hour window, alerts, cancellation and key release.
- YubiKey recovery (Process 2b).
- The daily device passkey, which keeps a random user handle.
- `decryption_key` derivation.

## Open, for Phase 1 (not a spec decision)
- **One passkey or two.** The spec has a device-bound daily passkey and a synced recovery passkey. On iOS and Android, platform passkeys sync by default, so v1 may end up with a single synced passkey doing both jobs. If so, that passkey carries the locator. The 0.1 spike should confirm what each platform does.
- **The federation peer list on a fresh device.** The wallet app needs it before any account exists. It ships a copy, refreshed from its default service.

## Code impact (Phase 1)
- **wallet-service:** the two routes, the migration, the `synced_passkey` rule on the old route, tests.
- **app-sdk / sdk-providers-web / sdk-providers-rn:** the register options and `userHandle`. RN depends on `react-native-passkey` support, which is the 0.1 spike's job, alongside PRF (G9).
- **wallet-sdk:** locator building, `startPasskeyRecovery`, tests.
- **My Cards:** S2X "Use my passkey" calls `startPasskeyRecovery`. MockCore already models it without inputs.
