export { setupWallet, registerCancelCredential, type WalletSetupOptions, type WalletSetupResult } from './setupWallet.js';
export { deriveDecryptionKey, passkeyOutputFromPrf } from './kdf.js';
export {
  encryptKeyring,
  decryptKeyring,
  computeKeyringId,
  type KeyringEntry,
} from './keyring.js';
export {
  registerDeviceSubCard,
  type RegisterDeviceSubCardOptions,
  type DeviceSubCardResult,
} from './deviceSubCard.js';
export {
  wrapDecryptionKey,
  unwrapDecryptionKey,
  registerBackup,
  type BackupType,
  type NotificationChannels,
  type RegisterBackupOptions,
  type BackupRegistrationResult,
  type CancelCredential,
} from './backupRegistration.js';
export {
  initiateRecovery,
  cancelRecovery,
  releaseRecoveryKey,
  fetchKeyringBlob,
  recoverWallet,
  type RecoveryMethod,
  type InitiateRecoveryResult,
  type CancelRecoveryResult,
  type ReleaseRecoveryKeyOutcome,
  type RecoverWalletOptions,
  type RecoverWalletResult,
} from './recovery.js';
// v0.5 multi-device wallets (wallet_backup_and_recovery.md Processes 2d, 4, 5; wallet_sdk.md §5.8)
// M6: generateKeyringKey, deriveDeviceWrapKey and unwrapDeviceWrapper stay module-internal (a host never needs a
// raw keyring key, a wrap key or an unwrapped decryption_key); tests import them from './deviceWrapper.js'.
export { wrapForDevice, type DeviceWrapperBinding } from './deviceWrapper.js';
export {
  resumePendingKeyring,
  getPendingKeyring,
  discardPendingKeyring,
  PendingKeyringError,
  type PendingKeyringFlow,
  type PendingKeyringInfo,
  type ResumePendingKeyringOptions,
  type ResumePendingKeyringResult,
} from './pendingKeyring.js';
export {
  passkeyLogin,
  saveDeviceCredentialId,
  loadDeviceCredentialId,
  DeviceAccessError,
  WalletMigrationRequiredError,
  type DeviceAccessCode,
  type PasskeyLoginOptions,
  type PasskeyLoginResult,
  type UnlockOptions,
} from './deviceSession.js';
export {
  beginDeviceAddAsTarget,
  completeDeviceAddAsTarget,
  getPendingDeviceAdd,
  abandonDeviceAdd,
  previewDeviceAdd,
  openTransferWindow,
  authorizeDeviceAdd,
  parseTransferPairing,
  isTransferPairingPayload,
  encodeTransferQr,
  encodeTransferWords,
  deriveConfirmationCode,
  DeviceTransferError,
  TRANSFER_WINDOW_MAX_MS,
  type TransferPairing,
  type ParsePairingResult,
  type BeginDeviceAddOptions,
  type DeviceAddPairing,
  type PendingDeviceAdd,
  type DeviceAddPreview,
  type DeviceAddPreviewOutcome,
  type DeviceAddPreviewFailure,
  type OpenTransferWindowOptions,
  type TransferWindow,
  type AuthorizeDeviceAddOptions,
  type AuthorizeDeviceAddOutcome,
  type CompleteDeviceAddOptions,
  type CompleteDeviceAddOutcome,
} from './transfer.js';
export {
  listDevices,
  removeDevice,
  revocationCodeFor,
  cancelSecurityAction,
  approveRecovery,
  cancelRecoveryFromDevice,
  cancelRecoveryWithBackupFactor,
  addBackupsFromDevice,
  migrateToDeviceWrappers,
  registerDeviceSubCardFromDevice,
  type DeviceSummary,
  type DeviceAuth,
  type BackupFactorAuth,
  type DeviceRemovalReason,
  type SubCardRevocationTarget,
  type RemoveDeviceOptions,
  type RemoveDeviceOutcome,
  type CancelSecurityActionOutcome,
  type ApproveRecoveryOutcome,
  type CancelRecoveryOutcome,
  type BackupFactorsInput,
  type MigrateOptions,
  type MigrateResult,
} from './devices.js';
export { entropyToWords, wordsToEntropy, type WordsDecodeResult } from './bip39.js';
export {
  deregisterSubCard,
  deregisterSubCardsAfterRecovery,
  type DeregisterSubCardOptions,
  type DeregisterSubCardResult,
  type PreviouslyActiveSubCard,
  type SubCardDeregistrationOutcome,
} from './subCardDeregistration.js';
