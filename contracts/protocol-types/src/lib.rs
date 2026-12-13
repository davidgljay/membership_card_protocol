//! # protocol-types
//!
//! Pure Rust (no_std) shared type library for the Card Protocol registry contracts.
//!
//! This crate defines all structs, enums, and error codes shared across the three
//! contract crates (storage-contract, logic-contract, verifier-module). It has no
//! Stylus SDK dependency and can be used in tests, scripts, and off-chain tooling
//! in addition to the WASM contracts.
//!
//! ## Error Code Reference (§8 of registry_contract.md v0.6)
//!
//! | Code | Name | Trigger |
//! |------|------|---------|
//! | E-01 | CARD_ALREADY_EXISTS | RegisterCard for an existing card address |
//! | E-02 | CARD_NOT_FOUND | Operation targets an unregistered address |
//! | E-03 | UNRECOGNIZED_POLICY | policy_address not in PolicyAuthorizerKeys |
//! | E-04 | PRESS_NOT_AUTHORIZED | No PressAuthorizations entry for (policy, press) |
//! | E-05 | PRESS_REVOKED | Entry exists but active == false |
//! | E-06 | INVALID_PRESS_SIGNATURE | secp256r1 / RIP-7212 verification failure |
//! | E-07 | SEQUENCE_MISMATCH | Press payload sequence != next_sequence |
//! | E-07G | NONCE_REUSED | Governance payload nonce already used |
//! | E-08 | STALE_PREV_CID | prev_log_cid does not match stored head |
//! | E-09 | POLICY_ALREADY_REGISTERED | RegisterPolicy for an existing policy |
//! | E-10 | SUB_CARD_NOT_FOUND | DeregisterSubCard for unknown address |
//! | E-11 | SUB_CARD_ALREADY_ACTIVE | RegisterSubCard for already-active sub-card |
//! | E-12 | OFFER_EXPIRED | ClaimOpenOffer after expires_at |
//! | E-13 | OFFER_AT_CAPACITY | ClaimOpenOffer when use_count >= max_acceptances |
//! | E-14 | INVALID_ISSUER_SIGNATURE | Press-side only; not an on-chain revert |
//! | E-15 | GOVERNANCE_VERSION_MISMATCH | Payload version != stored keyset version |
//! | E-16 | INVALID_GOVERNANCE_SIGNATURE | Governance sig fails RIP-7212 verification |
//! | E-17 | DUPLICATE_SIGNER | Two governance sigs from the same key |
//! | E-18 | INSUFFICIENT_QUORUM | Valid distinct sigs < quorum threshold |
//! | E-19 | QUORUM_TOO_LOW | RotateGovernanceKeys: new_quorum <= len/2 |
//! | E-20 | KEYSET_TOO_SMALL | RotateGovernanceKeys: fewer than 3 keys |
//! | E-21 | LOG_CID_TOO_LONG | CID bytes exceed 64-byte maximum |
//! | E-22 | INVALID_PRIMARY_SIGNATURE | Press-side only; not an on-chain revert |
//! | E-23 | KEY_SCHEME_ALREADY_UPGRADED | RotateOnChainKeyScheme for press already on ML-DSA-44 |
//! | E-24 | SCHEME_UPGRADE_NOT_AVAILABLE | RotateOnChainKeyScheme in Phase 1 |
//! | E-25 | ROTATION_PAYLOAD_EXPIRED | deadline_block has passed |
//! | E-26 | MLDSA44_KEY_HASH_MISMATCH | new_mldsa44_pubkey does not hash to stored hash |
//! | E-27 | FORWARD_ALREADY_SET | RegisterAddressForward: old_address.forward_to non-zero |
//! | E-28 | FORWARD_ON_REVOKED_CARD | Press-side only; not an on-chain revert |
//! | E-29 | CALLER_NOT_LOGIC_CONTRACT | Storage setter called by non-logic address |
//! | E-30 | UPGRADE_ALREADY_PENDING | ProposeLogicUpgrade while proposal pending |
//! | E-31 | UPGRADE_TIMELOCK_NOT_ELAPSED | ConfirmLogicUpgrade before 7 days |
//! | E-32 | UPGRADE_ADDRESS_MISMATCH | Confirmation address != pending address |
//! | E-33 | BATCH_SIZE_INVALID | BatchUpdateCardHeads: empty or > 100 items |
//! | E-34 | BATCH_ITEM_INVALID | Duplicate card or cross-policy item in batch |
//! | E-35 | POLICY_DELETE_DISABLED | delete_policy_authorizer_key called after PolicyDeleteDisabled is set |
//! | E-36 | POLICY_DELETE_ALREADY_DISABLED | DisablePolicyDeletePermanently called when already disabled |
//! | E-37 | DOMAIN_NOT_FOUND | Operation targets a domain with exists == false |
//! | E-38 | DOMAIN_ALREADY_REGISTERED | RegisterDomain when domain already has active admin |
//! | E-39 | DOMAIN_SUSPENDED | SetPolicyAddress on suspended domain |
//! | E-40 | CARD_NOT_DNS_GOVERNANCE_POLICY | Card not issued under DnsGovernancePolicyAddress |
//! | E-41 | POLICY_CARD_NOT_FOUND | policy_card_address does not exist in CardEntries |
//! | E-42 | DOMAIN_PATH_ENTRY_NOT_FOUND | RemovePolicyAddress on zero entry |
//! | E-43 | INVALID_DNS_PARAMETER | Bad domain string length or inconsistent fraud_risk params |
//! | E-44 | DOMAIN_PATH_SCOPE_VIOLATION | Press-side only; dns_path_scope mismatch |
//! | E-45 | SUB_CARD_NOT_DOMAIN_ADMIN_SUBCARD | sub_card_address not a direct sub-card of admin |
//! | E-46 | ADMIN_CARD_MISMATCH | admin_card_address != DomainRegistrations[domain].admin_card_address |
//! | E-47 | INVALID_ADMIN_CARD_SIGNATURE | RegisterSubCard admin secp256r1 check failed |
//! | E-49 | PAYLOAD_CALLDATA_MISMATCH | A signed write payload's operation-specific fields don't equal the calldata (§6.1 step 8) |

#![no_std]

/// Maximum allowed length in bytes for a log head CID or sub-card doc CID.
/// Accommodates SHA2-256 (34 bytes), SHA3-256 (34 bytes), and BLAKE3 (34 bytes) CIDs.
/// The contract does not validate CID format; this limit is enforced at write time.
pub const MAX_CID_LEN: usize = 64;

/// Maximum number of items in a BatchUpdateCardHeads call (§4.15).
pub const MAX_BATCH_SIZE: usize = 100;

/// Maximum number of paths in a ClearDomainEntries call (§4.21).
pub const MAX_CLEAR_ENTRIES_BATCH: usize = 500;

/// Maximum length in bytes of a DNS path string (§4.19).
pub const MAX_DNS_PATH_LEN: usize = 512;

/// Maximum length in bytes of a domain string (RFC 1035 §2.3.4).
pub const MAX_DOMAIN_LEN: usize = 255;

/// Unix seconds in 7 days — the logic upgrade timelock duration (§4.14).
pub const LOGIC_UPGRADE_TIMELOCK_SECS: u64 = 7 * 24 * 60 * 60;

/// Unix seconds in 48 hours — the verifier upgrade timelock duration (§6.3).
pub const VERIFIER_UPGRADE_TIMELOCK_SECS: u64 = 48 * 60 * 60;

/// Minimum number of keys required in a GovernanceKeyset after rotation (§4.10).
pub const MIN_GOVERNANCE_KEYS: usize = 3;

/// Maximum number of keys in a GovernanceKeyset (on-chain and off-chain representations).
/// The storage contract stores keys as a flat byte array (key_count * 64 bytes) with
/// this as the practical upper bound. The off-chain GovernanceKeyset struct uses a
/// fixed-size array of this length for no_std compatibility.
pub const MAX_GOVERNANCE_KEYS: usize = 50;

/// Governance body identifiers (§3.6).
///
/// Security note: These are stored as u8 values in storage. The discriminant
/// values are fixed and must not be changed — doing so would corrupt existing
/// storage mappings.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum GovernanceBodyId {
    /// Governs: RegisterPolicy, RotateAuthorizerKey, UpgradeLogic, UpgradeVerifier.
    RootPolicyBody = 0,
    /// Governs: AuthorizePress, RevokePress.
    PressRegistryBody = 1,
    /// Governs: RegisterDomain, DeregisterDomain, SetPolicyAddress (governance path),
    /// RemovePolicyAddress (governance path), ClearDomainEntries, FlagDomainFraudRisk,
    /// GovernanceSetPolicyAddress, SetDnsGovernancePolicyAddress.
    DnsGovernanceBody = 2,
}

impl GovernanceBodyId {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(GovernanceBodyId::RootPolicyBody),
            1 => Some(GovernanceBodyId::PressRegistryBody),
            2 => Some(GovernanceBodyId::DnsGovernanceBody),
            _ => None,
        }
    }

    pub fn to_u8(self) -> u8 {
        self as u8
    }
}

/// Key scheme identifier for press authorizations and governance keysets (§3.3, §3.6).
///
/// Phase 1 uses secp256r1 exclusively. Phase 2/3 enables ML-DSA-44 via
/// RotateOnChainKeyScheme (§4.11) once key_scheme_phase is advanced to >= 1.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum KeyScheme {
    /// secp256r1 (P-256) via RIP-7212 precompile. Phase 1 default.
    Secp256r1 = 0,
    /// ML-DSA-44 (Dilithium). Phase 3+ only.
    MlDsa44 = 1,
}

impl KeyScheme {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(KeyScheme::Secp256r1),
            1 => Some(KeyScheme::MlDsa44),
            _ => None,
        }
    }
}

/// Error codes for the Card Protocol registry (§8 of spec).
///
/// Each variant corresponds to a specific error defined in the spec.
/// The numeric values are the ABI selector discriminants emitted as
/// custom errors and must not be changed after deployment.
///
/// Security note for auditors: All error codes that are "press-side only"
/// (E-14, E-22, E-28) are NOT enforced on-chain. They document press behavior.
/// The storage contract enforces E-29 unconditionally in every setter.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ContractError {
    // Card operation errors
    /// E-01: card_address already exists in CardEntries.
    CardAlreadyExists,
    /// E-02: card_address not found in CardEntries.
    CardNotFound,
    /// E-03: policy_address not in PolicyAuthorizerKeys.
    UnrecognizedPolicy,
    /// E-04: No PressAuthorizations entry for (policy, press).
    PressNotAuthorized,
    /// E-05: PressAuthorizations entry exists but active == false.
    PressRevoked,
    /// E-06: secp256r1 signature verification failed (RIP-7212).
    InvalidPressSignature,
    /// E-07: Press payload sequence != PressAuthEntry.next_sequence.
    SequenceMismatch,
    /// E-07G: Governance payload nonce has already been used.
    NonceReused,
    /// E-08: prev_log_cid does not match stored CardEntries[addr].log_head_cid.
    StalePrevCid,

    // Policy/press governance errors
    /// E-09: RegisterPolicy called for an already-registered policy address.
    PolicyAlreadyRegistered,
    /// E-10: DeregisterSubCard called for unknown sub_card_address.
    SubCardNotFound,
    /// E-11: RegisterSubCard called for an address already in SubCardRegistrations with active=true.
    SubCardAlreadyActive,
    /// E-12: ClaimOpenOffer called after the offer's expires_at timestamp.
    OfferExpired,
    /// E-13: ClaimOpenOffer called when use_count >= max_acceptances.
    OfferAtCapacity,
    // E-14 (INVALID_ISSUER_SIGNATURE) is press-side only — not enforced on-chain.

    // Governance errors
    /// E-15: governance_version in payload != GovernanceKeysets[body_id].version.
    GovernanceVersionMismatch,
    /// E-16: A governance signature fails RIP-7212 secp256r1 verification.
    InvalidGovernanceSignature,
    /// E-17: Two governance signatures from the same key in the keyset.
    DuplicateSigner,
    /// E-18: Valid distinct governance signatures < quorum threshold.
    InsufficientQuorum,
    /// E-19: RotateGovernanceKeys: new_quorum <= len(new_keys) / 2 (majority not satisfied).
    QuorumTooLow,
    /// E-20: RotateGovernanceKeys: len(new_keys) < MIN_GOVERNANCE_KEYS (3).
    KeysetTooSmall,
    /// E-21: CID bytes exceed MAX_CID_LEN (64 bytes).
    LogCidTooLong,
    // E-22 (INVALID_PRIMARY_SIGNATURE) is press-side only — not enforced on-chain.

    // Key scheme rotation errors
    /// E-23: RotateOnChainKeyScheme called for a press already on ML-DSA-44.
    KeySchemeAlreadyUpgraded,
    /// E-24: RotateOnChainKeyScheme called while key_scheme_phase == 0 (Phase 1).
    SchemeUpgradeNotAvailable,
    /// E-25: RotateOnChainKeyScheme deadline_block has passed.
    RotationPayloadExpired,
    /// E-26: new_mldsa44_pubkey does not hash to the stored mldsa44_key_hash.
    MlDsa44KeyHashMismatch,

    // Address forward errors
    /// E-27: RegisterAddressForward: old_address.forward_to is already non-zero.
    ForwardAlreadySet,
    // E-28 (FORWARD_ON_REVOKED_CARD) is press-side only — not enforced on-chain.

    // Storage access control
    /// E-29: A storage setter was called by an address other than LogicContract.
    /// This is enforced by the storage contract, not the logic contract.
    CallerNotLogicContract,

    // Upgrade lifecycle errors
    /// E-30: ProposeLogicUpgrade called while a prior proposal is still pending.
    UpgradeAlreadyPending,
    /// E-31: ConfirmLogicUpgrade called before 7 days have elapsed.
    UpgradeTimelockNotElapsed,
    /// E-32: proposed_logic_address does not match PendingLogicUpgrade.proposed_address.
    UpgradeAddressMismatch,

    // Batch operation errors
    /// E-33: BatchUpdateCardHeads called with 0 items or > MAX_BATCH_SIZE (100) items.
    BatchSizeInvalid,
    /// E-34: Batch item failed: duplicate card_address or cross-policy card.
    BatchItemInvalid,

    // Policy delete-disable errors (§8; added 2026-07-16, Phase 3 Tier 1 item 5 —
    // these variants were missing despite E-35/E-36 already being implemented and
    // enforced by the storage contract).
    /// E-35: delete_policy_authorizer_key called after PolicyDeleteDisabled has been set true.
    PolicyDeleteDisabled,
    /// E-36: DisablePolicyDeletePermanently called when PolicyDeleteDisabled is already true.
    PolicyDeleteAlreadyDisabled,

    // DNS operation errors (§8, E-37–E-47)
    /// E-37: Domain not found in DomainRegistrations (exists == false).
    DomainNotFound,
    /// E-38: RegisterDomain for a domain that already has a non-zero admin_card_address.
    DomainAlreadyRegistered,
    /// E-39: SetPolicyAddress on a suspended domain (fraud_risk == 2, active suspension).
    DomainSuspended,
    /// E-40: Card not issued under DnsGovernancePolicyAddress, or DnsGovernancePolicyAddress == 0.
    CardNotDnsGovernancePolicy,
    /// E-41: policy_card_address does not exist in CardEntries.
    PolicyCardNotFound,
    /// E-42: RemovePolicyAddress on an entry that is already zero.
    DomainPathEntryNotFound,
    /// E-43: Bad domain string length or inconsistent fraud_risk/suspension_expires_at params.
    InvalidDnsParameter,
    // E-44 (DOMAIN_PATH_SCOPE_VIOLATION) is press-side only — not enforced on-chain.
    /// E-45: sub_card_address is not a registered direct sub-card of admin_card_address.
    SubCardNotDomainAdminSubcard,
    /// E-46: admin_card_address does not match DomainRegistrations[domain].admin_card_address.
    AdminCardMismatch,
    /// E-47: RegisterSubCard admin secp256r1 check failed (missing, mismatched, or invalid sig).
    InvalidAdminCardSignature,
    /// E-49: A signed write payload's operation-specific fields don't equal the
    /// calldata (§6.1 step 8). See `calldata_binding`.
    PayloadCalldataMismatch,

    // Internal errors (not in spec, used for implementation-specific cases)
    /// Payload JSON is malformed or missing required fields.
    InvalidPayload,
    /// New logic address is zero or same as current.
    InvalidUpgradeAddress,
    /// Pending upgrade proposal does not exist.
    NoUpgradePending,
    /// Governance sub-card address is zero.
    InvalidAddress,
    /// registration_log_head does not match primary card's current log head.
    StaleRegistrationLogHead,
}

/// Trait that future verifier modules must implement.
///
/// In Phase 1, the secp256r1 verifier module implements this by delegating
/// to the RIP-7212 precompile. In Phase 3, an ML-DSA-44 verifier module
/// would implement this using the new key scheme.
///
/// This trait is defined here so it can be referenced in documentation and
/// tests without importing the Stylus SDK. The actual cross-contract call
/// pattern is implemented via `sol_interface!` in the logic contract.
pub trait IVerifier {
    /// Verify a secp256r1 (P-256) signature.
    ///
    /// # Arguments
    /// * `message_hash` — keccak256 of the signed payload (32 bytes)
    /// * `signature`    — r||s concatenated (64 bytes, NOT DER-encoded)
    /// * `public_key`   — uncompressed x||y (64 bytes, no 0x04 prefix)
    ///
    /// # Returns
    /// `true` if the signature is valid, `false` otherwise.
    /// Does NOT revert on invalid signatures — callers convert `false` to a revert.
    fn verify(&self, message_hash: [u8; 32], signature: [u8; 64], public_key: [u8; 64]) -> bool;
}

// ─── Off-chain type definitions (for documentation and test tooling) ──────────
//
// The following types mirror what is stored in Stylus storage but are expressed
// as plain Rust structs for use in tests and off-chain tooling. The actual
// on-chain storage uses Stylus SDK storage types (StorageAddress, StorageU64,
// StorageBytes, StorageMap, etc.).

/// Off-chain representation of a CardEntry (§3.1).
/// Used in tests and scripts. On-chain storage uses Stylus storage types.
#[derive(Clone, Debug)]
pub struct CardEntry {
    /// Current IPFS log head CID. Max 64 bytes.
    pub log_head_cid: [u8; MAX_CID_LEN],
    pub log_head_cid_len: usize,
    /// Policy card registry address. Immutable after creation.
    pub policy_address: [u8; 32],
    /// Press sub-card address that last wrote to this card.
    pub last_press_address: [u8; 32],
    /// Successor card address (non-zero means address has been forwarded). Immutable once set.
    pub forward_to: [u8; 32],
    /// Write-once-true: once true, cannot be set to false.
    pub exists: bool,
}

/// Off-chain representation of a PressAuthEntry (§3.3).
#[derive(Clone, Debug)]
pub struct PressAuthEntry {
    /// secp256r1 public key (x||y, 64 bytes). Verified via RIP-7212 on writes.
    pub press_public_key: [u8; 64],
    /// keccak256 of the ML-DSA-44 public key (1312 bytes). Stored for Phase 2 upgrade path.
    pub mldsa44_key_hash: [u8; 32],
    /// 0 = secp256r1 (Phase 1), 1 = ML-DSA-44 (Phase 3+).
    pub key_scheme: u8,
    /// True = press may write; false = revoked.
    pub active: bool,
    /// Monotonically incrementing counter for replay prevention.
    pub next_sequence: u64,
    /// Unix timestamp of most recent AuthorizePress call.
    pub authorized_at: u64,
    /// Unix timestamp of RevokePress; 0 if never revoked.
    pub revoked_at: u64,
}

/// Off-chain representation of a SubCardEntry (§3.4).
#[derive(Clone, Debug)]
pub struct SubCardEntry {
    /// Registry address of the primary card.
    pub primary_card_address: [u8; 32],
    /// Log head CID of primary card at registration time (scope check).
    pub registration_log_head: [u8; MAX_CID_LEN],
    pub registration_log_head_len: usize,
    /// CID of the SubCardDocument on IPFS. Max 64 bytes.
    pub sub_card_doc_cid: [u8; MAX_CID_LEN],
    pub sub_card_doc_cid_len: usize,
    /// True until DeregisterSubCard is called.
    pub active: bool,
    /// Unix timestamp of registration.
    pub registered_at: u64,
    /// Unix timestamp of deregistration; 0 if still active. Write-once-non-zero.
    pub deregistered_at: u64,
}

/// Off-chain representation of a GovernanceKeyset (§3.6).
///
/// Security note: `quorum` must always satisfy `quorum > keys.len() / 2`.
/// This is enforced by RotateGovernanceKeys but NOT by the storage contract.
/// The storage contract stores whatever the logic contract writes.
/// After a logic upgrade, the new logic must continue to enforce this.
#[derive(Clone, Debug)]
pub struct GovernanceKeyset {
    /// Active secp256r1 public keys (64 bytes each). Minimum 3 after first rotation.
    pub keys: [[u8; 64]; MAX_GOVERNANCE_KEYS], // Fixed-size array for no_std; actual on-chain uses dynamic storage
    pub key_count: usize,
    /// Minimum number of signatures required from keys[].
    pub quorum: u8,
    /// Incremented on every RotateGovernanceKeys. Included in signed payloads.
    pub version: u32,
    /// 0 = secp256r1, 1 = ML-DSA-44.
    pub key_scheme: u8,
}

// Manual Default impls required because derive(Default) only covers arrays up to [T; 32].
impl Default for CardEntry {
    fn default() -> Self {
        Self {
            log_head_cid: [0u8; MAX_CID_LEN],
            log_head_cid_len: 0,
            policy_address: [0u8; 32],
            last_press_address: [0u8; 32],
            forward_to: [0u8; 32],
            exists: false,
        }
    }
}

impl Default for PressAuthEntry {
    fn default() -> Self {
        Self {
            press_public_key: [0u8; 64],
            mldsa44_key_hash: [0u8; 32],
            key_scheme: 0,
            active: false,
            next_sequence: 0,
            authorized_at: 0,
            revoked_at: 0,
        }
    }
}

impl Default for SubCardEntry {
    fn default() -> Self {
        Self {
            primary_card_address: [0u8; 32],
            registration_log_head: [0u8; MAX_CID_LEN],
            registration_log_head_len: 0,
            sub_card_doc_cid: [0u8; MAX_CID_LEN],
            sub_card_doc_cid_len: 0,
            active: false,
            registered_at: 0,
            deregistered_at: 0,
        }
    }
}

impl Default for GovernanceKeyset {
    fn default() -> Self {
        Self {
            keys: [[0u8; 64]; MAX_GOVERNANCE_KEYS],
            key_count: 0,
            quorum: 0,
            version: 0,
            key_scheme: 0,
        }
    }
}

/// Off-chain representation of a PendingUpgrade (§3.7).
#[derive(Clone, Debug, Default)]
pub struct PendingUpgrade {
    /// New logic contract address proposed. Zero means no proposal pending.
    pub proposed_address: [u8; 20],
    /// Block timestamp when proposal was submitted.
    pub proposed_at: u64,
    /// GovernanceKeysets[RootPolicyBody].version at proposal time.
    pub governance_version: u32,
    /// Replay-prevention nonce from proposal payload.
    pub nonce: [u8; 32],
}

/// Off-chain representation of a pending verifier upgrade.
#[derive(Clone, Debug, Default)]
pub struct PendingVerifierUpgrade {
    /// New verifier module address proposed. Zero means no proposal pending.
    pub proposed_address: [u8; 20],
    /// Block timestamp when proposal was submitted.
    pub proposed_at: u64,
    /// GovernanceKeysets[RootPolicyBody].version at proposal time.
    pub governance_version: u32,
    /// Replay-prevention nonce from proposal payload.
    pub nonce: [u8; 32],
}

/// Off-chain representation of a DomainEntry (§3.8).
/// Used in tests and scripts. On-chain storage uses Stylus storage types.
#[derive(Clone, Debug, Default)]
pub struct DomainEntry {
    /// Registry address of the current active domain admin card.
    pub admin_card_address: [u8; 32],
    /// Unix timestamp of most recent RegisterDomain call.
    pub registered_at: u64,
    /// 0 = normal, 1 = monitored, 2 = suspended.
    pub fraud_risk: u8,
    /// Unix timestamp after which suspension lapses; 0 if not suspended.
    pub suspension_expires_at: u64,
    /// Write-once-true. Once true, cannot be cleared.
    pub exists: bool,
}

/// A single item in a BatchUpdateCardHeads call (§4.15).
#[derive(Clone, Debug)]
pub struct UpdateItem {
    pub card_address: [u8; 32],
    pub prev_log_cid: [u8; MAX_CID_LEN],
    pub prev_log_cid_len: usize,
    pub new_log_cid: [u8; MAX_CID_LEN],
    pub new_log_cid_len: usize,
}

/// Minimal JSON field extractor for press and governance payloads.
///
/// The payload is canonical RFC 8785 JSON (UTF-8). This module provides
/// a zero-dependency, allocation-free scanner that reads the **top-level**
/// members of the payload object. It is intentionally minimal — only
/// extracts the fields the contract needs to validate.
///
/// Security notes:
/// - Only top-level keys match. A key-shaped sequence inside a string value
///   (for example a DNS `path` containing `\"sequence\":`) or inside a nested
///   object or array is never mistaken for a top-level field. Before
///   2026-11-15 the scanner matched the first `"name":` anywhere in the bytes,
///   which let caller-chosen string content shadow later fields.
/// - A payload that names the same top-level key twice yields `None` for that
///   key. RFC 8785 output never repeats a key.
/// - A payload that is not a single well-formed object yields `None`.
///
/// The `op` field check is a critical security invariant: verifying that
/// the `"op"` field matches the expected operation name prevents a press
/// from replaying a valid signature from one operation type in a different
/// operation. For example, a "register_card" payload cannot be accepted
/// as a valid "update_card_head" payload even if all other fields match.
/// Audit D1 (2026-12-13): who may call `initialize` on the storage and logic
/// contracts. Stylus SDK 0.8 has no constructor, so without this the first
/// caller after deployment would win. The deployer's address is compiled in
/// from the `PROTOCOL_INITIALIZER` environment variable (`deploy.sh` sets it to
/// the signing account before it builds). A build without it can never be
/// initialised, so the check fails closed.
pub const INITIALIZER_ENV: Option<&str> = option_env!("PROTOCOL_INITIALIZER");

/// Parse a 20-byte address from 40 hex digits, with an optional `0x` prefix.
pub fn parse_address_hex(s: &str) -> Option<[u8; 20]> {
    let h = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")).unwrap_or(s).as_bytes();
    if h.len() != 40 {
        return None;
    }
    let nib = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    };
    let mut out = [0u8; 20];
    for i in 0..20 {
        out[i] = nib(h[2 * i])? << 4 | nib(h[2 * i + 1])?;
    }
    Some(out)
}

/// The address allowed to call `initialize`, if this build has one.
pub fn initializer() -> Option<[u8; 20]> {
    INITIALIZER_ENV.and_then(parse_address_hex)
}

/// True iff `caller` is this build's initializer. An all-zero address never is.
pub fn is_initializer(caller: &[u8]) -> bool {
    match initializer() {
        Some(a) => a != [0u8; 20] && caller == a,
        None => false,
    }
}

pub mod payload_parser {
    /// The JSON type of a top-level value.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum Kind {
        /// A JSON string. The returned slice is the raw text between the quotes
        /// (escape sequences are left as written).
        String,
        /// A number, `true`, `false` or `null`. The returned slice is the token.
        Bare,
        /// A JSON object. The returned slice includes the braces.
        Object,
        /// A JSON array. The returned slice includes the brackets.
        Array,
    }

    fn skip_ws(p: &[u8], mut i: usize) -> usize {
        while i < p.len() && matches!(p[i], b' ' | b'\t' | b'\n' | b'\r') {
            i += 1;
        }
        i
    }

    /// `p[i]` is an opening quote. Returns the index just past the closing quote.
    fn skip_string(p: &[u8], i: usize) -> Option<usize> {
        let mut j = i + 1;
        while j < p.len() {
            match p[j] {
                b'\\' => j += 2,
                b'"' => return Some(j + 1),
                _ => j += 1,
            }
        }
        None
    }

    /// Reads one value starting at `p[i]` (no leading whitespace).
    /// Returns its kind, start and end (exclusive).
    fn skip_value(p: &[u8], i: usize) -> Option<(Kind, usize, usize)> {
        match *p.get(i)? {
            b'"' => Some((Kind::String, i, skip_string(p, i)?)),
            open @ (b'{' | b'[') => {
                let kind = if open == b'{' { Kind::Object } else { Kind::Array };
                let mut depth: usize = 0;
                let mut j = i;
                while j < p.len() {
                    match p[j] {
                        b'"' => {
                            j = skip_string(p, j)?;
                            continue;
                        }
                        b'{' | b'[' => depth += 1,
                        b'}' | b']' => {
                            depth -= 1;
                            if depth == 0 {
                                return Some((kind, i, j + 1));
                            }
                        }
                        _ => {}
                    }
                    j += 1;
                }
                None
            }
            b',' | b':' | b'}' | b']' => None,
            _ => {
                let mut j = i;
                while j < p.len()
                    && !matches!(p[j], b',' | b'}' | b']' | b' ' | b'\t' | b'\n' | b'\r')
                {
                    j += 1;
                }
                Some((Kind::Bare, i, j))
            }
        }
    }

    /// Calls `f(key, kind, value)` for each top-level member of the object in
    /// `obj`, where `value` is the raw slice (string values: the text between
    /// the quotes). Returns `None` if `obj` is not exactly one well-formed
    /// object (surrounding whitespace allowed), or if `f` returns `false`.
    pub fn for_each_member<'a>(
        obj: &'a [u8],
        mut f: impl FnMut(&'a [u8], Kind, &'a [u8]) -> bool,
    ) -> Option<()> {
        let p = obj;
        let mut i = skip_ws(p, 0);
        if p.get(i) != Some(&b'{') {
            return None;
        }
        i = skip_ws(p, i + 1);
        if p.get(i) == Some(&b'}') {
            return if skip_ws(p, i + 1) == p.len() { Some(()) } else { None };
        }
        loop {
            if p.get(i) != Some(&b'"') {
                return None;
            }
            let key_end = skip_string(p, i)?;
            let key = &p[i + 1..key_end - 1];
            // A key written with an escape (`\u006fp` for `op`) would be a
            // different key here but the same key to any JSON library. Refuse it.
            if key.contains(&b'\\') {
                return None;
            }
            i = skip_ws(p, key_end);
            if p.get(i) != Some(&b':') {
                return None;
            }
            i = skip_ws(p, i + 1);
            let (kind, start, end) = skip_value(p, i)?;
            let value = if kind == Kind::String { &p[start + 1..end - 1] } else { &p[start..end] };
            if !f(key, kind, value) {
                return None;
            }
            i = skip_ws(p, end);
            match p.get(i) {
                Some(b',') => i = skip_ws(p, i + 1),
                Some(b'}') => {
                    return if skip_ws(p, i + 1) == p.len() { Some(()) } else { None };
                }
                _ => return None,
            }
        }
    }

    /// Finds a top-level member by name. Returns `None` if the payload is
    /// malformed, the member is absent, or it appears more than once.
    pub fn find_member<'a>(payload: &'a [u8], field_name: &[u8]) -> Option<(Kind, &'a [u8])> {
        let mut found: Option<(Kind, &'a [u8])> = None;
        let mut duplicate = false;
        for_each_member(payload, |key, kind, value| {
            if key == field_name {
                if found.is_some() {
                    duplicate = true;
                }
                found = Some((kind, value));
            }
            true
        })?;
        if duplicate {
            None
        } else {
            found
        }
    }

    /// Find a top-level JSON field value as a raw byte slice within the payload.
    ///
    /// For string fields, returns the bytes inside the quotes.
    /// For numeric fields, returns the digits.
    ///
    /// Returns `None` if the field is not found (see [`find_member`]).
    pub fn find_field<'a>(payload: &'a [u8], field_name: &[u8]) -> Option<&'a [u8]> {
        find_member(payload, field_name).map(|(_, v)| v)
    }

    /// Like [`find_field`], but only for a JSON string value.
    pub fn find_string<'a>(payload: &'a [u8], field_name: &[u8]) -> Option<&'a [u8]> {
        match find_member(payload, field_name)? {
            (Kind::String, v) => Some(v),
            _ => None,
        }
    }

    /// Calls `f(index, kind, element)` for each element of the JSON array in
    /// `arr` (brackets included). Returns the element count, or `None` if the
    /// array is malformed or `f` returns `false`.
    pub fn for_each_element<'a>(
        arr: &'a [u8],
        mut f: impl FnMut(usize, Kind, &'a [u8]) -> bool,
    ) -> Option<usize> {
        let p = arr;
        let mut i = skip_ws(p, 0);
        if p.get(i) != Some(&b'[') {
            return None;
        }
        i = skip_ws(p, i + 1);
        if p.get(i) == Some(&b']') {
            return if skip_ws(p, i + 1) == p.len() { Some(0) } else { None };
        }
        let mut n = 0;
        loop {
            let (kind, start, end) = skip_value(p, i)?;
            let value = if kind == Kind::String { &p[start + 1..end - 1] } else { &p[start..end] };
            if !f(n, kind, value) {
                return None;
            }
            n += 1;
            i = skip_ws(p, end);
            match p.get(i) {
                Some(b',') => i = skip_ws(p, i + 1),
                Some(b']') => {
                    return if skip_ws(p, i + 1) == p.len() { Some(n) } else { None };
                }
                _ => return None,
            }
        }
    }

    /// Extract the `"sequence"` field as a u64.
    /// Returns `None` if the field is missing or malformed.
    pub fn extract_sequence(payload: &[u8]) -> Option<u64> {
        match find_member(payload, b"sequence")? {
            (Kind::Bare, bytes) => parse_u64(bytes),
            _ => None,
        }
    }

    /// Extract the `"op"` field as raw bytes.
    pub fn extract_op(payload: &[u8]) -> Option<&[u8]> {
        find_string(payload, b"op")
    }

    /// Extract the `"governance_version"` field as a u32.
    pub fn extract_governance_version(payload: &[u8]) -> Option<u32> {
        match find_member(payload, b"governance_version")? {
            (Kind::Bare, bytes) => parse_u64(bytes).and_then(|v| u32::try_from(v).ok()),
            _ => None,
        }
    }

    /// Extract the `"nonce"` field as bytes (base64url-encoded bytes32 in the payload).
    /// Returns the raw string bytes inside the quotes, NOT the decoded bytes.
    pub fn extract_nonce_bytes(payload: &[u8]) -> Option<&[u8]> {
        find_string(payload, b"nonce")
    }

    /// Extract the `"deadline_block"` field as a u64.
    pub fn extract_deadline_block(payload: &[u8]) -> Option<u64> {
        match find_member(payload, b"deadline_block")? {
            (Kind::Bare, bytes) => parse_u64(bytes),
            _ => None,
        }
    }

    /// Why a `valid_until` field was refused.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum ExpiryError {
        /// The field is present but is not exactly one shortest-form decimal number.
        Malformed,
        /// The block time is past the field's value.
        Expired,
    }

    /// Read the optional `"valid_until"` field: a unix time in seconds after
    /// which the signed payload must not be accepted (audit D2, 2026-12-13).
    ///
    /// `Ok(None)` if the member is absent. A duplicate or non-numeric member,
    /// or a malformed payload, is `Err(Malformed)`: a field that is there must
    /// be exactly one well-formed number, so it can't be hidden.
    pub fn valid_until(payload: &[u8]) -> Result<Option<u64>, ExpiryError> {
        let mut count = 0usize;
        let mut value: Option<u64> = None;
        let mut bad = false;
        for_each_member(payload, |key, kind, v| {
            if key == b"valid_until" {
                count += 1;
                match (kind, parse_u64(v)) {
                    (Kind::Bare, Some(n)) => value = Some(n),
                    _ => bad = true,
                }
            }
            true
        })
        .ok_or(ExpiryError::Malformed)?;
        if bad || count > 1 {
            return Err(ExpiryError::Malformed);
        }
        Ok(value)
    }

    /// Check `valid_until` against the block time `now`. When `required` is
    /// false an absent field passes. `valid_until == now` is still valid.
    pub fn check_expiry(payload: &[u8], now: u64, required: bool) -> Result<(), ExpiryError> {
        match valid_until(payload)? {
            Some(t) if now > t => Err(ExpiryError::Expired),
            Some(_) => Ok(()),
            None if required => Err(ExpiryError::Malformed),
            None => Ok(()),
        }
    }

    /// Parse a decimal u64 from ASCII bytes.
    fn parse_u64(bytes: &[u8]) -> Option<u64> {
        // Shortest decimal form only: one value, one spelling.
        if bytes.is_empty() || (bytes.len() > 1 && bytes[0] == b'0') {
            return None;
        }
        let mut val: u64 = 0;
        for &b in bytes {
            if b < b'0' || b > b'9' {
                return None;
            }
            val = val.checked_mul(10)?.checked_add((b - b'0') as u64)?;
        }
        Some(val)
    }

    /// Verify that the `"op"` field matches the expected operation name.
    ///
    /// Security invariant: Every write operation must call this check to prevent
    /// cross-operation replay attacks. A valid press signature on a "register_card"
    /// payload must NOT be accepted for an "update_card_head" operation.
    pub fn verify_op(payload: &[u8], expected_op: &[u8]) -> bool {
        match extract_op(payload) {
            Some(op) => op == expected_op,
            None => false,
        }
    }
}

/// Write-gate step 8 (`registry_contract.md §6.1`, E-49 `PAYLOAD_CALLDATA_MISMATCH`):
/// every operation-specific field of a signed payload must equal the calldata.
///
/// Why this exists: the signer of a press payload and the party that submits
/// the transaction can differ. A notary's on-chain key lives inside the
/// enclave, but its host relays every payload the enclave signs. Without
/// these checks, the submitter could pair one valid signature with any
/// card address and CID (ADR-013, decision D5).
///
/// Encoding rules (as the press and the notary build payloads):
/// - `bytes32` values and CIDs are unpadded base64url strings. Equality is
///   checked by encoding the calldata and comparing, so exactly one string is
///   accepted for each value.
/// - DNS `domain` and `path` are plain JSON strings. They must be written
///   without escape sequences and equal the calldata bytes exactly; a value
///   that needs escaping (a quote, a backslash or a control character) is
///   refused.
///
/// Every function returns `true` only if every listed field is present once
/// at the top level of the payload and equals its calldata value.
pub mod calldata_binding {
    use super::payload_parser::{find_member, find_string, for_each_element, Kind};

    const B64URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

    /// True iff `encoded` is exactly the unpadded base64url encoding of `raw`.
    pub fn is_b64url_of(encoded: &[u8], raw: &[u8]) -> bool {
        let full = raw.len() / 3;
        let rem = raw.len() % 3;
        let expected_len = full * 4 + match rem {
            0 => 0,
            1 => 2,
            _ => 3,
        };
        if encoded.len() != expected_len {
            return false;
        }
        let chunk = |n: u32, out: &[u8], count: usize| -> bool {
            (0..count).all(|k| out[k] == B64URL[((n >> (18 - 6 * k)) & 63) as usize])
        };
        for c in 0..full {
            let b = &raw[c * 3..c * 3 + 3];
            let n = (b[0] as u32) << 16 | (b[1] as u32) << 8 | b[2] as u32;
            if !chunk(n, &encoded[c * 4..c * 4 + 4], 4) {
                return false;
            }
        }
        let tail = &raw[full * 3..];
        match rem {
            1 => chunk((tail[0] as u32) << 16, &encoded[full * 4..], 2),
            2 => chunk((tail[0] as u32) << 16 | (tail[1] as u32) << 8, &encoded[full * 4..], 3),
            _ => true,
        }
    }

    /// The string field `name` is the base64url encoding of `raw`.
    pub fn b64_field(payload: &[u8], name: &[u8], raw: &[u8]) -> bool {
        find_string(payload, name).map_or(false, |v| is_b64url_of(v, raw))
    }

    /// The string field `name` is written without escapes and equals `raw`.
    pub fn text_field(payload: &[u8], name: &[u8], raw: &[u8]) -> bool {
        find_string(payload, name).map_or(false, |v| !v.contains(&b'\\') && v == raw)
    }

    /// §6.0 chain and registry binding (step 1.7, decided by David 2026-12-12).
    /// Every payload the contract verifies names the chain (`chain_id`, a JSON
    /// number in shortest decimal form) and the registry (`registry`, the
    /// storage contract's 20-byte address as unpadded base64url). The storage
    /// address is the protocol's permanent identifier, so a logic upgrade
    /// doesn't invalidate signed payloads, but a redeploy or another chain does.
    pub fn deployment(payload: &[u8], chain_id: u64, registry: &[u8]) -> bool {
        num_field(payload, b"chain_id", chain_id) && b64_field(payload, b"registry", registry)
    }

    /// §4.1 RegisterCard.
    pub fn register_card(payload: &[u8], card_address: &[u8], initial_log_cid: &[u8], policy_address: &[u8], press_address: &[u8]) -> bool {
        b64_field(payload, b"card_address", card_address)
            && b64_field(payload, b"initial_log_cid", initial_log_cid)
            && b64_field(payload, b"policy_address", policy_address)
            && b64_field(payload, b"press_address", press_address)
    }

    /// §4.2 UpdateCardHead.
    pub fn update_card_head(payload: &[u8], card_address: &[u8], prev_log_cid: &[u8], new_log_cid: &[u8], press_address: &[u8]) -> bool {
        b64_field(payload, b"card_address", card_address)
            && b64_field(payload, b"prev_log_cid", prev_log_cid)
            && b64_field(payload, b"new_log_cid", new_log_cid)
            && b64_field(payload, b"press_address", press_address)
    }

    /// §4.5 ClaimOpenOffer. `offer_id` names the counter the claim writes.
    pub fn claim_open_offer(payload: &[u8], offer_id: &[u8], card_address: &[u8], initial_log_cid: &[u8], policy_address: &[u8], press_address: &[u8]) -> bool {
        b64_field(payload, b"offer_id", offer_id) && register_card(payload, card_address, initial_log_cid, policy_address, press_address)
    }

    /// §4.15 BatchUpdateCardHeads: same length, same order, every field equal.
    pub fn batch_update_card_heads<A: AsRef<[u8]>, C: AsRef<[u8]>>(
        payload: &[u8],
        policy_address: &[u8],
        press_address: &[u8],
        card_addresses: &[A],
        prev_log_cids: &[C],
        new_log_cids: &[C],
    ) -> bool {
        let n = card_addresses.len();
        if prev_log_cids.len() != n || new_log_cids.len() != n {
            return false;
        }
        if !(b64_field(payload, b"policy_address", policy_address) && b64_field(payload, b"press_address", press_address)) {
            return false;
        }
        let arr = match find_member(payload, b"updates") {
            Some((Kind::Array, arr)) => arr,
            _ => return false,
        };
        let count = for_each_element(arr, |i, kind, item| {
            i < n
                && kind == Kind::Object
                && b64_field(item, b"card_address", card_addresses[i].as_ref())
                && b64_field(item, b"prev_log_cid", prev_log_cids[i].as_ref())
                && b64_field(item, b"new_log_cid", new_log_cids[i].as_ref())
        });
        count == Some(n)
    }

    /// §4.3 RegisterSubCard (press payload).
    pub fn register_sub_card(payload: &[u8], sub_card_address: &[u8], primary_card_address: &[u8], registration_log_head: &[u8], sub_card_doc_cid: &[u8], press_address: &[u8]) -> bool {
        b64_field(payload, b"sub_card_address", sub_card_address)
            && b64_field(payload, b"primary_card_address", primary_card_address)
            && b64_field(payload, b"registration_log_head", registration_log_head)
            && b64_field(payload, b"sub_card_doc_cid", sub_card_doc_cid)
            && b64_field(payload, b"press_address", press_address)
    }

    /// §4.3 `AdminAuthorizeSubCardPayload` (E-47): the op, and the sub-card,
    /// primary card and document the admin signed.
    pub fn admin_authorize_sub_card(payload: &[u8], sub_card_address: &[u8], primary_card_address: &[u8], sub_card_doc_cid: &[u8]) -> bool {
        super::payload_parser::verify_op(payload, b"admin_authorize_sub_card")
            && b64_field(payload, b"sub_card_address", sub_card_address)
            && b64_field(payload, b"primary_card_address", primary_card_address)
            && b64_field(payload, b"sub_card_doc_cid", sub_card_doc_cid)
    }

    /// §4.4 DeregisterSubCard (press payload).
    pub fn deregister_sub_card(payload: &[u8], sub_card_address: &[u8], press_address: &[u8]) -> bool {
        b64_field(payload, b"sub_card_address", sub_card_address) && b64_field(payload, b"press_address", press_address)
    }

    /// §4.13 RegisterAddressForward (the holder payload the press co-signs).
    pub fn register_address_forward(payload: &[u8], old_address: &[u8], new_address: &[u8]) -> bool {
        b64_field(payload, b"old_address", old_address) && b64_field(payload, b"new_address", new_address)
    }

    /// §4.19 SetPolicyAddress.
    #[allow(clippy::too_many_arguments)]
    pub fn set_policy_address(payload: &[u8], domain: &[u8], path: &[u8], policy_card_address: &[u8], admin_card_address: &[u8], sub_card_address: &[u8], press_address: &[u8]) -> bool {
        text_field(payload, b"domain", domain)
            && text_field(payload, b"path", path)
            && b64_field(payload, b"policy_card_address", policy_card_address)
            && b64_field(payload, b"admin_card_address", admin_card_address)
            && b64_field(payload, b"sub_card_address", sub_card_address)
            && b64_field(payload, b"press_address", press_address)
    }

    /// §4.20 RemovePolicyAddress, press path (path A).
    pub fn remove_policy_address(payload: &[u8], domain: &[u8], path: &[u8], card_address: &[u8], press_address: &[u8]) -> bool {
        text_field(payload, b"domain", domain)
            && text_field(payload, b"path", path)
            && b64_field(payload, b"card_address", card_address)
            && b64_field(payload, b"press_address", press_address)
    }

    // ── Numbers (notary step 6.4b) ───────────────────────────────────────────

    /// The largest integer a JavaScript number holds exactly (2^53 − 1).
    pub const JS_SAFE_MAX: u64 = (1u64 << 53) - 1;

    /// True iff `tok` is `v` in shortest decimal form (no sign, no leading zero,
    /// no fraction or exponent), so exactly one token matches each value.
    pub fn is_decimal_of(tok: &[u8], v: u64) -> bool {
        let mut buf = [0u8; 20];
        let mut i = buf.len();
        let mut n = v;
        loop {
            i -= 1;
            buf[i] = b'0' + (n % 10) as u8;
            n /= 10;
            if n == 0 {
                break;
            }
        }
        tok == &buf[i..]
    }

    /// The number field `name` equals `v`.
    pub fn num_field(payload: &[u8], name: &[u8], v: u64) -> bool {
        matches!(find_member(payload, name), Some((Kind::Bare, t)) if is_decimal_of(t, v))
    }

    /// §4.5 W4: `null` stands for the calldata sentinel and nothing else; a
    /// number must equal the calldata, must not be the sentinel, and must not
    /// exceed [`JS_SAFE_MAX`].
    pub fn limit_field(payload: &[u8], name: &[u8], v: u64, sentinel: u64) -> bool {
        match find_member(payload, name) {
            Some((Kind::Bare, b"null")) => v == sentinel,
            Some((Kind::Bare, t)) => v != sentinel && v <= JS_SAFE_MAX && is_decimal_of(t, v),
            _ => false,
        }
    }

    /// §4.5 ClaimOpenOffer with the signed limits (6.4b, W4). Replaces
    /// [`claim_open_offer`] in the contract.
    #[allow(clippy::too_many_arguments)]
    pub fn claim_open_offer_with_limits(
        payload: &[u8],
        offer_id: &[u8],
        max_acceptances: u64,
        expires_at: u64,
        card_address: &[u8],
        initial_log_cid: &[u8],
        policy_address: &[u8],
        press_address: &[u8],
    ) -> bool {
        limit_field(payload, b"max_acceptances", max_acceptances, u64::MAX)
            && limit_field(payload, b"expires_at", expires_at, 0)
            && claim_open_offer(payload, offer_id, card_address, initial_log_cid, policy_address, press_address)
    }

    // ── Governance payloads (§6.2 step 0, notary step 6.4b) ──────────────────
    //
    // Each function checks `op` and every action field of the operation's
    // payload (registry_contract.md §4). `governance_version` and `nonce` are
    // checked by the quorum steps; `timestamp` is not checked.

    fn op(payload: &[u8], name: &[u8]) -> bool {
        super::payload_parser::verify_op(payload, name)
    }

    /// §4.6 RegisterPolicy.
    pub fn gov_register_policy(payload: &[u8], policy_address: &[u8], authorizer_pubkey: &[u8]) -> bool {
        op(payload, b"register_policy")
            && b64_field(payload, b"policy_address", policy_address)
            && b64_field(payload, b"authorizer_pubkey", authorizer_pubkey)
    }

    /// §4.6a DeregisterPolicy.
    pub fn gov_deregister_policy(payload: &[u8], policy_address: &[u8]) -> bool {
        op(payload, b"deregister_policy") && b64_field(payload, b"policy_address", policy_address)
    }

    /// §4.7 AuthorizePress.
    pub fn gov_authorize_press(payload: &[u8], policy_address: &[u8], press_address: &[u8], press_pubkey: &[u8], mldsa44_key_hash: &[u8]) -> bool {
        op(payload, b"authorize_press")
            && b64_field(payload, b"policy_address", policy_address)
            && b64_field(payload, b"press_address", press_address)
            && b64_field(payload, b"press_pubkey", press_pubkey)
            && b64_field(payload, b"mldsa44_key_hash", mldsa44_key_hash)
    }

    /// §4.8 RevokePress.
    pub fn gov_revoke_press(payload: &[u8], policy_address: &[u8], press_address: &[u8]) -> bool {
        op(payload, b"revoke_press")
            && b64_field(payload, b"policy_address", policy_address)
            && b64_field(payload, b"press_address", press_address)
    }

    /// §4.9 RotateAuthorizerKey.
    pub fn gov_rotate_authorizer_key(payload: &[u8], policy_address: &[u8], new_authorizer_key: &[u8]) -> bool {
        op(payload, b"rotate_authorizer_key")
            && b64_field(payload, b"policy_address", policy_address)
            && b64_field(payload, b"new_authorizer_key", new_authorizer_key)
    }

    /// §4.10 RotateGovernanceKeys. `new_keys` is `new_keys_flat` split into
    /// `new_key_count` equal keys, same order.
    pub fn gov_rotate_governance_keys(payload: &[u8], body_id: u8, new_keys_flat: &[u8], new_key_count: u8, new_quorum: u8) -> bool {
        let n = new_key_count as usize;
        if n == 0 || new_keys_flat.len() % n != 0 {
            return false;
        }
        let size = new_keys_flat.len() / n;
        if !(op(payload, b"rotate_governance_keys")
            && num_field(payload, b"body_id", body_id as u64)
            && num_field(payload, b"new_quorum", new_quorum as u64))
        {
            return false;
        }
        let arr = match find_member(payload, b"new_keys") {
            Some((Kind::Array, arr)) => arr,
            _ => return false,
        };
        let count = for_each_element(arr, |i, kind, item| {
            i < n && kind == Kind::String && is_b64url_of(item, &new_keys_flat[i * size..(i + 1) * size])
        });
        count == Some(n)
    }

    /// §4.25 SetProtocolVersion.
    pub fn gov_set_protocol_version(payload: &[u8], new_version: &[u8]) -> bool {
        op(payload, b"set_protocol_version") && text_field(payload, b"new_version", new_version)
    }

    /// §4.16 DisablePolicyDeletePermanently (no calldata: `op` is the binding).
    pub fn gov_disable_policy_delete_permanently(payload: &[u8]) -> bool {
        op(payload, b"disable_policy_delete_permanently")
    }

    /// §4.14 ProposeLogicUpgrade.
    pub fn gov_propose_logic_upgrade(payload: &[u8], new_logic_address: &[u8]) -> bool {
        op(payload, b"propose_logic_upgrade") && b64_field(payload, b"new_logic_address", new_logic_address)
    }

    /// §4.14 ConfirmLogicUpgrade.
    pub fn gov_confirm_logic_upgrade(payload: &[u8], proposed_logic_address: &[u8]) -> bool {
        op(payload, b"confirm_logic_upgrade") && b64_field(payload, b"proposed_logic_address", proposed_logic_address)
    }

    /// §4.14 CancelLogicUpgrade: `pending` is the pending proposal's address.
    pub fn gov_cancel_logic_upgrade(payload: &[u8], pending: &[u8]) -> bool {
        op(payload, b"cancel_logic_upgrade") && b64_field(payload, b"proposed_logic_address", pending)
    }

    /// §4.14a ProposeVerifierUpgrade.
    pub fn gov_propose_verifier_upgrade(payload: &[u8], new_verifier_address: &[u8]) -> bool {
        op(payload, b"propose_verifier_upgrade") && b64_field(payload, b"new_verifier_address", new_verifier_address)
    }

    /// §4.14a ConfirmVerifierUpgrade.
    pub fn gov_confirm_verifier_upgrade(payload: &[u8], proposed_verifier_address: &[u8]) -> bool {
        op(payload, b"confirm_verifier_upgrade") && b64_field(payload, b"proposed_verifier_address", proposed_verifier_address)
    }

    /// §4.14a CancelVerifierUpgrade: `pending` is the pending proposal's address.
    pub fn gov_cancel_verifier_upgrade(payload: &[u8], pending: &[u8]) -> bool {
        op(payload, b"cancel_verifier_upgrade") && b64_field(payload, b"proposed_verifier_address", pending)
    }

    /// §4.17 RegisterDomain.
    pub fn gov_register_domain(payload: &[u8], domain: &[u8], admin_card_address: &[u8], admin_secp256r1_key: &[u8]) -> bool {
        op(payload, b"register_domain")
            && text_field(payload, b"domain", domain)
            && b64_field(payload, b"admin_card_address", admin_card_address)
            && b64_field(payload, b"admin_secp256r1_key", admin_secp256r1_key)
    }

    /// §4.18 DeregisterDomain.
    pub fn gov_deregister_domain(payload: &[u8], domain: &[u8]) -> bool {
        op(payload, b"deregister_domain") && text_field(payload, b"domain", domain)
    }

    /// §4.20 RemovePolicyAddress, governance path (path B).
    pub fn gov_remove_policy_address(payload: &[u8], domain: &[u8], path: &[u8]) -> bool {
        op(payload, b"governance_remove_policy_address")
            && text_field(payload, b"domain", domain)
            && text_field(payload, b"path", path)
    }

    /// §4.21 ClearDomainEntries: same paths, same order.
    pub fn gov_clear_domain_entries<P: AsRef<[u8]>>(payload: &[u8], domain: &[u8], paths: &[P]) -> bool {
        if !(op(payload, b"clear_domain_entries") && text_field(payload, b"domain", domain)) {
            return false;
        }
        let arr = match find_member(payload, b"paths") {
            Some((Kind::Array, arr)) => arr,
            _ => return false,
        };
        let n = paths.len();
        let count = for_each_element(arr, |i, kind, item| {
            i < n && kind == Kind::String && !item.contains(&b'\\') && item == paths[i].as_ref()
        });
        count == Some(n)
    }

    /// §4.22 FlagDomainFraudRisk.
    pub fn gov_flag_domain_fraud_risk(payload: &[u8], domain: &[u8], fraud_risk: u8, suspension_expires_at: u64) -> bool {
        op(payload, b"flag_domain_fraud_risk")
            && text_field(payload, b"domain", domain)
            && num_field(payload, b"fraud_risk", fraud_risk as u64)
            && num_field(payload, b"suspension_expires_at", suspension_expires_at)
    }

    /// §4.23 GovernanceSetPolicyAddress.
    pub fn gov_set_policy_address(payload: &[u8], domain: &[u8], path: &[u8], policy_card_address: &[u8]) -> bool {
        op(payload, b"governance_set_policy_address")
            && text_field(payload, b"domain", domain)
            && text_field(payload, b"path", path)
            && b64_field(payload, b"policy_card_address", policy_card_address)
    }

    /// §4.24 SetDnsGovernancePolicyAddress.
    pub fn gov_set_dns_governance_policy_address(payload: &[u8], new_policy_address: &[u8]) -> bool {
        op(payload, b"set_dns_governance_policy_address") && b64_field(payload, b"new_policy_address", new_policy_address)
    }
}

/// §4.19 path rule (6.4a W6, decided by David 2026-11-19): a DNS path may not
/// contain a character JSON escapes (`"`, `\`, 0x00–0x1F), so it is always
/// written in a payload as-is and step 8 can compare it byte for byte.
pub fn dns_path_chars_ok(path: &[u8]) -> bool {
    !path.iter().any(|&b| b == b'"' || b == b'\\' || b < 0x20)
}

#[cfg(test)]
mod tests {
    extern crate std;

    #[test]
    fn parse_address_hex_accepts_only_20_bytes_of_hex() {
        let a = super::parse_address_hex("0x00000000000000000000000000000000000000ff").unwrap();
        assert_eq!(a[19], 0xff);
        assert!(super::parse_address_hex("00000000000000000000000000000000000000FF").is_some());
        assert!(super::parse_address_hex("0x00").is_none());
        assert!(super::parse_address_hex("0xzz00000000000000000000000000000000000000").is_none());
        assert!(super::parse_address_hex("").is_none());
    }

    use super::calldata_binding as cb;
    use super::payload_parser as pp;
    use std::format;
    use std::string::String;
    use std::vec::Vec;

    /// Reference unpadded base64url encoder (test only).
    fn b64(raw: &[u8]) -> String {
        const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let mut s = String::new();
        for c in raw.chunks(3) {
            let n = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32;
            let k = c.len() + 1;
            for i in 0..k {
                s.push(A[((n >> (18 - 6 * i)) & 63) as usize] as char);
            }
        }
        s
    }

    const CARD: [u8; 32] = [0x11; 32];
    const OTHER: [u8; 32] = [0x22; 32];
    const POLICY: [u8; 32] = [0x33; 32];
    const PRESS: [u8; 32] = [0x44; 32];
    const CID_A: &[u8] = b"bafy-genesis-cid-a";
    const CID_B: &[u8] = b"bafy-next-cid-b";

    fn register_payload() -> String {
        format!(
            r#"{{"card_address":"{}","initial_log_cid":"{}","op":"register_card","policy_address":"{}","press_address":"{}","sequence":7,"timestamp":"2026-11-15T00:00:00.000Z"}}"#,
            b64(&CARD), b64(CID_A), b64(&POLICY), b64(&PRESS)
        )
    }

    #[test]
    fn base64url_matches_reference_for_every_length() {
        for len in 0..70 {
            let raw: Vec<u8> = (0..len).map(|i| (i * 37 + 5) as u8).collect();
            let enc = b64(&raw);
            assert!(cb::is_b64url_of(enc.as_bytes(), &raw), "len {len}");
            // Padded, standard-alphabet and truncated forms are refused.
            assert!(!cb::is_b64url_of(format!("{enc}=").as_bytes(), &raw));
            if !enc.is_empty() {
                assert!(!cb::is_b64url_of(&enc.as_bytes()[1..], &raw));
                let mut flipped = enc.clone().into_bytes();
                flipped[0] = if flipped[0] == b'A' { b'B' } else { b'A' };
                assert!(!cb::is_b64url_of(&flipped, &raw));
            }
        }
        // 0xfb 0xff → "-_8": the URL-safe alphabet, not "+/".
        assert!(cb::is_b64url_of(b"-_8", &[0xfb, 0xff]));
        assert!(!cb::is_b64url_of(b"+/8", &[0xfb, 0xff]));
    }

    #[test]
    fn register_card_binds_every_field() {
        let p = register_payload();
        let p = p.as_bytes();
        assert!(cb::register_card(p, &CARD, CID_A, &POLICY, &PRESS));
        assert!(!cb::register_card(p, &OTHER, CID_A, &POLICY, &PRESS), "card_address");
        assert!(!cb::register_card(p, &CARD, CID_B, &POLICY, &PRESS), "initial_log_cid");
        assert!(!cb::register_card(p, &CARD, CID_A, &OTHER, &PRESS), "policy_address");
        assert!(!cb::register_card(p, &CARD, CID_A, &POLICY, &OTHER), "press_address");
        // A payload missing a field is refused.
        let missing = format!(r#"{{"card_address":"{}","op":"register_card","sequence":7}}"#, b64(&CARD));
        assert!(!cb::register_card(missing.as_bytes(), &CARD, CID_A, &POLICY, &PRESS));
    }

    #[test]
    fn update_card_head_binds_every_field() {
        let p = format!(
            r#"{{"card_address":"{}","new_log_cid":"{}","op":"update_card_head","prev_log_cid":"{}","press_address":"{}","sequence":3,"timestamp":"t"}}"#,
            b64(&CARD), b64(CID_B), b64(CID_A), b64(&PRESS)
        );
        let p = p.as_bytes();
        assert!(cb::update_card_head(p, &CARD, CID_A, CID_B, &PRESS));
        assert!(!cb::update_card_head(p, &OTHER, CID_A, CID_B, &PRESS));
        assert!(!cb::update_card_head(p, &CARD, CID_B, CID_B, &PRESS));
        // The host's attack: same signature, junk head.
        assert!(!cb::update_card_head(p, &CARD, CID_A, b"bafy-junk", &PRESS));
        // Swapping prev and new (rolling the head back) is refused.
        assert!(!cb::update_card_head(p, &CARD, CID_B, CID_A, &PRESS));
    }

    #[test]
    fn claim_open_offer_binds_offer_id() {
        let offer = [0x55u8; 32];
        let p = format!(
            r#"{{"card_address":"{}","initial_log_cid":"{}","offer_id":"{}","op":"claim_open_offer","policy_address":"{}","press_address":"{}","sequence":1,"timestamp":"t"}}"#,
            b64(&CARD), b64(CID_A), b64(&offer), b64(&POLICY), b64(&PRESS)
        );
        let p = p.as_bytes();
        assert!(cb::claim_open_offer(p, &offer, &CARD, CID_A, &POLICY, &PRESS));
        assert!(!cb::claim_open_offer(p, &OTHER, &CARD, CID_A, &POLICY, &PRESS));
        assert!(!cb::claim_open_offer(p, &offer, &CARD, CID_B, &POLICY, &PRESS));
    }

    fn batch_payload(items: &[([u8; 32], &[u8], &[u8])]) -> String {
        let updates: Vec<String> = items
            .iter()
            .map(|(c, prev, new)| format!(r#"{{"card_address":"{}","new_log_cid":"{}","prev_log_cid":"{}"}}"#, b64(c), b64(new), b64(prev)))
            .collect();
        format!(
            r#"{{"op":"batch_update_card_heads","policy_address":"{}","press_address":"{}","sequence":9,"timestamp":"t","updates":[{}]}}"#,
            b64(&POLICY), b64(&PRESS), updates.join(",")
        )
    }

    #[test]
    fn batch_binds_length_order_and_every_item() {
        let items: [([u8; 32], &[u8], &[u8]); 2] = [(CARD, CID_A, CID_B), (OTHER, CID_B, CID_A)];
        let p = batch_payload(&items);
        let p = p.as_bytes();
        let cards = [CARD, OTHER];
        let prevs: [&[u8]; 2] = [CID_A, CID_B];
        let news: [&[u8]; 2] = [CID_B, CID_A];
        assert!(cb::batch_update_card_heads(p, &POLICY, &PRESS, &cards, &prevs, &news));
        // Reordered.
        assert!(!cb::batch_update_card_heads(p, &POLICY, &PRESS, &[OTHER, CARD], &[CID_B, CID_A], &[CID_A, CID_B]));
        // One item changed.
        assert!(!cb::batch_update_card_heads(p, &POLICY, &PRESS, &cards, &prevs, &[CID_B, b"bafy-junk" as &[u8]]));
        // Calldata shorter or longer than the signed list.
        assert!(!cb::batch_update_card_heads(p, &POLICY, &PRESS, &cards[..1], &prevs[..1], &news[..1]));
        let three = [CARD, OTHER, [0x66; 32]];
        assert!(!cb::batch_update_card_heads(p, &POLICY, &PRESS, &three, &[CID_A, CID_B, CID_A], &[CID_B, CID_A, CID_B]));
        // Different policy.
        assert!(!cb::batch_update_card_heads(p, &OTHER, &PRESS, &cards, &prevs, &news));
    }

    #[test]
    fn sub_card_payloads_bind_every_field() {
        let sub = [0x77u8; 32];
        let doc: &[u8] = b"bafy-subcard-doc";
        let p = format!(
            r#"{{"primary_card_address":"{}","op":"register_sub_card","press_address":"{}","registration_log_head":"{}","sequence":2,"sub_card_address":"{}","sub_card_doc_cid":"{}","timestamp":"t"}}"#,
            b64(&CARD), b64(&PRESS), b64(CID_A), b64(&sub), b64(doc)
        );
        assert!(cb::register_sub_card(p.as_bytes(), &sub, &CARD, CID_A, doc, &PRESS));
        assert!(!cb::register_sub_card(p.as_bytes(), &OTHER, &CARD, CID_A, doc, &PRESS));
        assert!(!cb::register_sub_card(p.as_bytes(), &sub, &CARD, CID_A, b"bafy-other-doc", &PRESS));

        let admin = format!(
            r#"{{"primary_card_address":"{}","op":"admin_authorize_sub_card","sub_card_address":"{}","sub_card_doc_cid":"{}","timestamp":"t"}}"#,
            b64(&CARD), b64(&sub), b64(doc)
        );
        assert!(cb::admin_authorize_sub_card(admin.as_bytes(), &sub, &CARD, doc));
        assert!(!cb::admin_authorize_sub_card(admin.as_bytes(), &OTHER, &CARD, doc));
        assert!(!cb::admin_authorize_sub_card(admin.as_bytes(), &sub, &CARD, b"bafy-other-doc"));
        assert!(!cb::admin_authorize_sub_card(admin.as_bytes(), &sub, &OTHER, doc));
        let wrong_op = admin.replace("admin_authorize_sub_card", "something_else");
        assert!(!cb::admin_authorize_sub_card(wrong_op.as_bytes(), &sub, &CARD, doc));

        let d = format!(r#"{{"op":"deregister_sub_card","press_address":"{}","sequence":4,"sub_card_address":"{}","timestamp":"t"}}"#, b64(&PRESS), b64(&sub));
        assert!(cb::deregister_sub_card(d.as_bytes(), &sub, &PRESS));
        assert!(!cb::deregister_sub_card(d.as_bytes(), &OTHER, &PRESS));
    }

    #[test]
    fn address_forward_binds_both_addresses() {
        let p = format!(r#"{{"deadline_block":100,"new_address":"{}","nonce":"n","old_address":"{}","op":"register_address_forward"}}"#, b64(&OTHER), b64(&CARD));
        assert!(cb::register_address_forward(p.as_bytes(), &CARD, &OTHER));
        assert!(!cb::register_address_forward(p.as_bytes(), &CARD, &POLICY));
        assert!(!cb::register_address_forward(p.as_bytes(), &OTHER, &CARD));
    }

    #[test]
    fn dns_payloads_bind_domain_path_and_addresses() {
        let zero = [0u8; 32];
        let p = format!(
            r#"{{"admin_card_address":"{}","domain":"example.org","op":"set_policy_address","path":"staff/reporter","policy_card_address":"{}","press_address":"{}","sequence":0,"sub_card_address":"{}","timestamp":"t"}}"#,
            b64(&CARD), b64(&POLICY), b64(&PRESS), b64(&zero)
        );
        let p = p.as_bytes();
        assert!(cb::set_policy_address(p, b"example.org", b"staff/reporter", &POLICY, &CARD, &zero, &PRESS));
        assert!(!cb::set_policy_address(p, b"example.com", b"staff/reporter", &POLICY, &CARD, &zero, &PRESS));
        assert!(!cb::set_policy_address(p, b"example.org", b"staff", &POLICY, &CARD, &zero, &PRESS));
        assert!(!cb::set_policy_address(p, b"example.org", b"staff/reporter", &OTHER, &CARD, &zero, &PRESS));
        assert!(!cb::set_policy_address(p, b"example.org", b"staff/reporter", &POLICY, &CARD, &OTHER, &PRESS));

        // A path that needs escaping is refused even if it decodes to the calldata.
        let esc = format!(
            r#"{{"card_address":"{}","domain":"example.org","op":"remove_policy_address","path":"a\"b","press_address":"{}","sequence":0}}"#,
            b64(&CARD), b64(&PRESS)
        );
        assert!(!cb::remove_policy_address(esc.as_bytes(), b"example.org", b"a\"b", &CARD, &PRESS));
        let ok = esc.replace(r#"a\"b"#, "ab");
        assert!(cb::remove_policy_address(ok.as_bytes(), b"example.org", b"ab", &CARD, &PRESS));
    }

    #[test]
    fn parser_reads_top_level_members_only() {
        // A caller-chosen string that contains key-shaped text cannot shadow a
        // later top-level field. The old scanner returned "X" here.
        let shadow = format!(
            r#"{{"domain":"example.org","op":"set_policy_address","path":"\",\"policy_card_address\":\"X","policy_card_address":"{}","sequence":5}}"#,
            b64(&POLICY)
        );
        assert_eq!(pp::find_string(shadow.as_bytes(), b"policy_card_address"), Some(b64(&POLICY).as_bytes()));
        assert_eq!(pp::extract_sequence(shadow.as_bytes()), Some(5));

        // Nested members are not top-level members.
        let nested = br#"{"op":"batch_update_card_heads","sequence":1,"updates":[{"card_address":"Y","sequence":99}]}"#;
        assert_eq!(pp::find_field(nested, b"card_address"), None);
        assert_eq!(pp::extract_sequence(nested), Some(1));

        // Duplicate keys, trailing bytes, and non-objects are refused.
        assert_eq!(pp::extract_op(br#"{"op":"a","op":"b"}"#), None);
        assert_eq!(pp::extract_op(br#"{"op":"a"}x"#), None);
        assert_eq!(pp::extract_op(br#"["op","a"]"#), None);
        assert_eq!(pp::extract_op(br#"{"op":"a""#), None);
        assert_eq!(pp::extract_op(b""), None);

        // A quoted number is not a sequence; a number is not an op.
        assert_eq!(pp::extract_sequence(br#"{"sequence":"5"}"#), None);
        assert!(!pp::verify_op(br#"{"op":5}"#, b"5"));

        // Whitespace between tokens is tolerated, as before.
        assert_eq!(pp::extract_sequence(br#"{ "op" : "x" , "sequence" : 12 }"#), Some(12));
        assert!(pp::verify_op(br#"{ "op" : "x" }"#, b"x"));
    }

    #[test]
    fn escaped_quote_inside_value_does_not_end_the_string() {
        let p = br#"{"a":"x\"y","op":"register_card"}"#;
        assert!(pp::verify_op(p, b"register_card"));
        assert_eq!(pp::find_string(p, b"a"), Some(br#"x\"y"# as &[u8]));
    }
}
