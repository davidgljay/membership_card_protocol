# Protocol fixes for My Cards v1

Owned by step 0.2 (gap audit), which adds one section per known gap: location, status, fix, spec impact and proving test. That step hasn't run yet.

## From step 0.3 (screen-to-core map, 2026-12-06)

The full list of missing SDK functions, and which screens need them, is in [screen-core-map.md § Missing SDK functions](screen-core-map.md#missing-sdk-functions). These block `SdkCore` (or one of its methods), not MockCore:
- **Custody-shaped:**
  - a scoped unlock;
  - a scoped `cancelRecovery`;
  - account discovery on a fresh device, including a user handle from `PasskeyProvider.assert`;
  - `recoverWallet` returning the recovered cards;
  - passkey-gated sub-card signing for login.
- **Setup:** `setupWallet` without a required notification channel, which needs a product decision (screen-core-map, Open for David B).
- **Reads:** `fetchOpenOffer`, a card reader (export `readCardFields`), the open-offer use count, a modern `getLogEntries`, `listBackups`, `listPendingRecoveries`.
- **Spec:**
  - a paper backup type;
  - the SG-5 name field and profile;
  - router registration when an invite has no `redirect`.
