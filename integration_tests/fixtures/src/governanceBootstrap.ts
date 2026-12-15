/**
 * Idempotent bootstrap for a fresh local nitro-devnode deployment:
 * - Funds press's gas wallet from the chain's prefunded dev account (it
 *   starts at zero every restart, unlike Sepolia's once-funded account).
 * - RegisterPolicy + AuthorizePress for a given policy/press, using the
 *   genesis governance keypair `deploy-contracts`' bootstrap.sh already
 *   generates and records in `contracts/deployments/local.json`
 *   (`dev_governance_keypair`). That keypair is genesis-seeded as the 1-of-1
 *   keyset for all three governance bodies (Root, PressRegistry, Dns) by
 *   `storage-contract`'s own `initialize()` — see its doc comment — so it's
 *   already authoritative for both operations here without any extra setup.
 *
 * On real Sepolia this bootstrap only ever needed to happen once, by hand
 * (see reports/phase-1-environment-notes.md); nitro-devnode resets all
 * chain state on every restart, so it needs to run automatically on every
 * stack bring-up instead. Safe to call unconditionally — checks on-chain
 * state first and no-ops if the policy/press are already registered.
 *
 * Two of this module's crypto operations are deliberately *not*
 * reimplemented here: canonical governance-payload JSON construction and
 * secp256r1 payload signing. Both already exist as tested Rust binaries
 * (contracts/scripts/build_governance_payload.rs, sign_payload.rs) that
 * `bootstrap.sh` itself shells out to — reusing them via `cargo run`
 * avoids a second, independent (and therefore riskier) implementation of
 * RFC 8785 canonicalization and RFC 6979 deterministic ECDSA signing.
 * Since notary step 6.4b the contract binds every governance payload to its
 * call (`registry_contract.md §6.2` step 0, E-49): `op` and every action
 * field must equal the calldata. Each call below therefore passes the same
 * values to the builder as to the contract.
 */

import { execFileSync } from 'node:child_process';
import { createPublicClient, createWalletClient, http, parseAbi, type Hex } from 'viem';
import { privateKeyToAccount } from 'viem/accounts';
import { arbitrumSepolia } from 'viem/chains';
import { p256 } from '@noble/curves/p256';
import { mlDsa44GetPublicKey, keccak256 } from '@membership-card-protocol/app-sdk';

// The standard prefunded dev account nitro-devnode's `--dev` mode seeds —
// same key contracts/scripts/deploy.sh's "local" case uses to pay gas.
// Only pays transaction fees; carries no governance authority of its own.
const DEV_GAS_PRIVATE_KEY = '0xb6b15c8cb491557369f3c7d2c287b053eb229daa9c22138887752191c9520659';

const ROOT_POLICY_BODY = 0;
const PRESS_REGISTRY_BODY = 1;
const DNS_GOVERNANCE_BODY = 2;

const STORAGE_ABI = parseAbi([
  'function policyExists(bytes32 policy_address) external view returns (bool)',
  'function isPressActive(bytes32 policy_address, bytes32 press_address) external view returns (bool)',
  // uint8[] mixed with static fields needs an explicit outer tuple for the
  // decoder — see bootstrap.sh's doc comment on this exact ABI shape.
  'function getGovernanceKeyset(uint8 body_id) external view returns ((uint8[] keys, uint8 key_count, uint8 quorum, uint32 version, uint8 key_scheme) r)',
  'function getDnsGovernancePolicyAddress() external view returns (bytes32)',
]);

const LOGIC_ABI = parseAbi([
  'function registerPolicy(bytes32 policy_address, uint8[] authorizer_pubkey, uint8[] governance_payload, uint8[][] governance_sigs) external',
  'function authorizePress(bytes32 policy_address, bytes32 press_address, uint8[] press_pubkey, bytes32 mldsa44_key_hash, uint8[] governance_payload, uint8[][] governance_sigs) external',
  'function setDnsGovernancePolicyAddress(bytes32 new_policy_address, uint8[] governance_payload, uint8[][] governance_sigs) external',
  'function registerDomain(uint8[] domain, bytes32 admin_card_address, uint8[] admin_secp256r1_key, uint8[] governance_payload, uint8[][] governance_sigs) external',
  'function flagDomainFraudRisk(uint8[] domain, uint8 fraud_risk, uint64 suspension_expires_at, uint8[] governance_payload, uint8[][] governance_sigs) external',
  'function getDomainRegistration(uint8[] domain) external view returns (bytes32, uint64, uint8, uint64, bool)',
]);

export interface GovernanceKeypair {
  public_key: string;
  private_key: string;
}

export interface EnsureGovernanceBootstrapOptions {
  rpcUrl: string;
  logicAddress: Hex;
  storageAddress: Hex;
  /** 0x-prefixed or not — normalized internally either way. */
  policyAddress: string;
  /** The press's on-chain PressAuthorizations lookup key — press.get.ts's `gas_address` field. */
  pressAddress: Hex;
  /** Raw 32-byte P-256 scalar (0x-prefixed or not) — press's PRESS_SECP256R1_PRIVATE_KEY. */
  pressSecp256r1PrivateKey: string;
  /** Press's ML-DSA-44 secret key — PRESS_MLDSA44_PRIVATE_KEY. */
  pressMlDsa44PrivateKey: Uint8Array;
  governanceKeypair: GovernanceKeypair;
  /**
   * Press's gas wallet — PRESS_GAS_WALLET_PRIVATE_KEY. On Sepolia this
   * account already held real testnet ETH (funded once, by hand); on a
   * fresh local nitro-devnode it starts at zero every restart, so it needs
   * topping up from the chain's own prefunded dev account before press can
   * pay for any on-chain write (RegisterCard, etc).
   */
  pressGasWalletPrivateKey: string;
  /** Path to contracts/scripts, for the cargo-run signing/payload helpers. */
  contractsScriptsDir: string;
}

/** Below this balance, top the account back up to FUND_TARGET_WEI. */
const FUND_THRESHOLD_WEI = 10n ** 16n; // 0.01 ETH
const FUND_TARGET_WEI = 10n ** 18n; // 1 ETH

function normalizeHexKey(key: string): Hex {
  return (key.startsWith('0x') ? key : `0x${key}`) as Hex;
}

function bytesToUint8Array(bytes: Uint8Array): number[] {
  return Array.from(bytes);
}

function hexToBytesArg(hex: string): number[] {
  const clean = hex.startsWith('0x') ? hex.slice(2) : hex;
  const bytes = new Uint8Array(clean.length / 2);
  for (let i = 0; i < bytes.length; i++) {
    bytes[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return bytesToUint8Array(bytes);
}

/**
 * registry_contract.md §6.0: every governance payload names the chain
 * (`chain_id`, read from the RPC, so it follows the local devnode's own chain
 * id) and the registry (`registry`, the STORAGE contract). Without both the
 * contract reverts with E-49.
 */
async function bindingArgs(publicClient: { getChainId(): Promise<number> }, storageAddress: string): Promise<string[]> {
  return ['--chain-id', String(await publicClient.getChainId()), '--registry', storageAddress];
}

/** `fields` are the builder's field flags, e.g. `['--b64', 'policy_address=0x…']`; `binding` is `bindingArgs()`. */
function buildGovernancePayload(
  scriptsDir: string,
  op: 'register_policy' | 'authorize_press' | 'set_dns_governance_policy_address' | 'register_domain' | 'flag_domain_fraud_risk',
  version: number,
  fields: string[],
  binding: string[]
): string {
  return execFileSync(
    'cargo',
    ['run', '--manifest-path', `${scriptsDir}/Cargo.toml`, '--bin', 'build_governance_payload', '--quiet', '--', '--op', op, '--version', String(version), '--valid-for', '600', ...binding, ...fields],
    { encoding: 'utf-8' }
  ).trim();
}

function hexOf(bytes: Uint8Array): string {
  return '0x' + Buffer.from(bytes).toString('hex');
}

function signPayload(scriptsDir: string, privateKeyHex: string, payload: string): string {
  return execFileSync(
    'cargo',
    ['run', '--manifest-path', `${scriptsDir}/Cargo.toml`, '--bin', 'sign_payload', '--quiet', '--', '--key-hex', normalizeHexKey(privateKeyHex), '--payload', payload],
    { encoding: 'utf-8' }
  ).trim();
}

/** Derives the 64-byte (x||y) P-256 public key from a raw 32-byte scalar — the format authorizePress's press_pubkey expects. */
function p256PublicKeyXY(privateKeyHex: string): Uint8Array {
  const raw = new Uint8Array(hexToBytesArg(normalizeHexKey(privateKeyHex)));
  const uncompressed = p256.getPublicKey(raw, false); // 0x04 || x || y (65 bytes)
  return uncompressed.slice(1);
}

export async function ensureGovernanceBootstrap(options: EnsureGovernanceBootstrapOptions): Promise<void> {
  const publicClient = createPublicClient({ chain: arbitrumSepolia, transport: http(options.rpcUrl) });
  const gasAccount = privateKeyToAccount(DEV_GAS_PRIVATE_KEY);
  const walletClient = createWalletClient({ account: gasAccount, chain: arbitrumSepolia, transport: http(options.rpcUrl) });

  const pressGasAddress = privateKeyToAccount(normalizeHexKey(options.pressGasWalletPrivateKey)).address;
  const pressGasBalance = await publicClient.getBalance({ address: pressGasAddress });
  if (pressGasBalance < FUND_THRESHOLD_WEI) {
    const fundHash = await walletClient.sendTransaction({ to: pressGasAddress, value: FUND_TARGET_WEI });
    await publicClient.waitForTransactionReceipt({ hash: fundHash, timeout: 120_000 });
  }

  const policyAddressHex = normalizeHexKey(options.policyAddress) as Hex;

  const policyExists = await publicClient.readContract({
    address: options.storageAddress,
    abi: STORAGE_ABI,
    functionName: 'policyExists',
    args: [policyAddressHex],
  });

  if (!policyExists) {
    const keyset = await publicClient.readContract({
      address: options.storageAddress,
      abi: STORAGE_ABI,
      functionName: 'getGovernanceKeyset',
      args: [ROOT_POLICY_BODY],
    });
    const version = keyset.version;

    const authorizerPubkey = hexToBytesArg(options.governanceKeypair.public_key);
    const payload = buildGovernancePayload(options.contractsScriptsDir, 'register_policy', version, [
      '--b64', `policy_address=${policyAddressHex}`,
      '--b64', `authorizer_pubkey=${normalizeHexKey(options.governanceKeypair.public_key)}`,
    ], await bindingArgs(publicClient, options.storageAddress));
    const sigHex = signPayload(options.contractsScriptsDir, options.governanceKeypair.private_key, payload);

    const hash = await walletClient.writeContract({
      address: options.logicAddress,
      abi: LOGIC_ABI,
      functionName: 'registerPolicy',
      args: [
        policyAddressHex,
        authorizerPubkey,
        Array.from(new TextEncoder().encode(payload)),
        [hexToBytesArg(sigHex)],
      ],
    });
    await publicClient.waitForTransactionReceipt({ hash, timeout: 120_000 });
  }

  const pressActive = await publicClient.readContract({
    address: options.storageAddress,
    abi: STORAGE_ABI,
    functionName: 'isPressActive',
    args: [policyAddressHex, options.pressAddress],
  });

  if (!pressActive) {
    const keyset = await publicClient.readContract({
      address: options.storageAddress,
      abi: STORAGE_ABI,
      functionName: 'getGovernanceKeyset',
      args: [PRESS_REGISTRY_BODY],
    });
    const version = keyset.version;

    const pressPubkeyXY = p256PublicKeyXY(options.pressSecp256r1PrivateKey);
    const mldsa44Pubkey = mlDsa44GetPublicKey(options.pressMlDsa44PrivateKey);
    const mldsa44KeyHash = ('0x' + keccak256(mldsa44Pubkey)) as Hex;

    const payload = buildGovernancePayload(options.contractsScriptsDir, 'authorize_press', version, [
      '--b64', `policy_address=${policyAddressHex}`,
      '--b64', `press_address=${options.pressAddress}`,
      '--b64', `press_pubkey=${hexOf(pressPubkeyXY)}`,
      '--b64', `mldsa44_key_hash=${mldsa44KeyHash}`,
    ], await bindingArgs(publicClient, options.storageAddress));
    const sigHex = signPayload(options.contractsScriptsDir, options.governanceKeypair.private_key, payload);

    const hash = await walletClient.writeContract({
      address: options.logicAddress,
      abi: LOGIC_ABI,
      functionName: 'authorizePress',
      args: [
        policyAddressHex,
        options.pressAddress,
        bytesToUint8Array(pressPubkeyXY),
        mldsa44KeyHash,
        Array.from(new TextEncoder().encode(payload)),
        [hexToBytesArg(sigHex)],
      ],
    });
    await publicClient.waitForTransactionReceipt({ hash, timeout: 120_000 });
  }
}


// ─── Card login: DNS governance (dns_resolution.md §6.1, §7) ──────────────────

export interface DnsGovernanceOptions {
  rpcUrl: string;
  logicAddress: Hex;
  storageAddress: Hex;
  governanceKeypair: GovernanceKeypair;
  contractsScriptsDir: string;
}

function clients(rpcUrl: string) {
  const publicClient = createPublicClient({ chain: arbitrumSepolia, transport: http(rpcUrl) });
  const walletClient = createWalletClient({ account: privateKeyToAccount(DEV_GAS_PRIVATE_KEY), chain: arbitrumSepolia, transport: http(rpcUrl) });
  return { publicClient, walletClient };
}

async function dnsQuorum(options: DnsGovernanceOptions, op: 'set_dns_governance_policy_address' | 'register_domain' | 'flag_domain_fraud_risk', fields: string[]) {
  const { publicClient } = clients(options.rpcUrl);
  const keyset = await publicClient.readContract({ address: options.storageAddress, abi: STORAGE_ABI, functionName: 'getGovernanceKeyset', args: [DNS_GOVERNANCE_BODY] });
  const payload = buildGovernancePayload(options.contractsScriptsDir, op, keyset.version, fields, await bindingArgs(publicClient, options.storageAddress));
  const sigHex = signPayload(options.contractsScriptsDir, options.governanceKeypair.private_key, payload);
  return { payload: Array.from(new TextEncoder().encode(payload)), sigs: [hexToBytesArg(sigHex)] };
}

/**
 * Makes `policyAddress` the global DNS governance policy (if it isn't already).
 * Domain admin cards must be issued under it (RegisterDomain checks
 * card_policy == dns policy). Other suites set their own the same way, so
 * whichever runs last before a RegisterDomain wins — call this right before.
 */
export async function ensureDnsGovernancePolicy(options: DnsGovernanceOptions & { policyAddress: string }): Promise<void> {
  const { publicClient, walletClient } = clients(options.rpcUrl);
  const current = await publicClient.readContract({ address: options.storageAddress, abi: STORAGE_ABI, functionName: 'getDnsGovernancePolicyAddress', args: [] });
  if (BigInt(current) === BigInt(normalizeHexKey(options.policyAddress))) return;
  const { payload, sigs } = await dnsQuorum(options, 'set_dns_governance_policy_address', ['--b64', `new_policy_address=${normalizeHexKey(options.policyAddress)}`]);
  const hash = await walletClient.writeContract({ address: options.logicAddress, abi: LOGIC_ABI, functionName: 'setDnsGovernancePolicyAddress', args: [normalizeHexKey(options.policyAddress) as Hex, payload, sigs] });
  await publicClient.waitForTransactionReceipt({ hash, timeout: 120_000 });
}

/** RegisterDomain with a throwaway secp256r1 admin key (dns_resolution.md §6.1 step 4). */
export async function registerDomain(options: DnsGovernanceOptions & { domain: string; adminCardAddress: string; adminSecp256r1PrivateKey?: Uint8Array }): Promise<void> {
  const { publicClient, walletClient } = clients(options.rpcUrl);
  // A suite that must sign AdminAuthorizeSubCard payloads passes the key; the default is throwaway.
  const adminSecp = p256.getPublicKey(options.adminSecp256r1PrivateKey ?? p256.utils.randomPrivateKey(), false).slice(1);
  const { payload, sigs } = await dnsQuorum(options, 'register_domain', [
    '--str', `domain=${options.domain}`,
    '--b64', `admin_card_address=${normalizeHexKey(options.adminCardAddress)}`,
    '--b64', `admin_secp256r1_key=${hexOf(adminSecp)}`,
  ]);
  const hash = await walletClient.writeContract({
    address: options.logicAddress, abi: LOGIC_ABI, functionName: 'registerDomain',
    args: [Array.from(new TextEncoder().encode(options.domain)), normalizeHexKey(options.adminCardAddress) as Hex, Array.from(adminSecp), payload, sigs],
  });
  await publicClient.waitForTransactionReceipt({ hash, timeout: 120_000 });
}

/** FlagDomainFraudRisk (dns_resolution.md §7). */
export async function flagDomainFraudRisk(options: DnsGovernanceOptions & { domain: string; fraudRisk: 0 | 1 | 2; suspensionExpiresAt: bigint }): Promise<void> {
  const { publicClient, walletClient } = clients(options.rpcUrl);
  const { payload, sigs } = await dnsQuorum(options, 'flag_domain_fraud_risk', [
    '--str', `domain=${options.domain}`,
    '--num', `fraud_risk=${options.fraudRisk}`,
    '--num', `suspension_expires_at=${options.suspensionExpiresAt}`,
  ]);
  const hash = await walletClient.writeContract({
    address: options.logicAddress, abi: LOGIC_ABI, functionName: 'flagDomainFraudRisk',
    args: [Array.from(new TextEncoder().encode(options.domain)), options.fraudRisk, options.suspensionExpiresAt, payload, sigs],
  });
  await publicClient.waitForTransactionReceipt({ hash, timeout: 120_000 });
}

/** Reads DomainRegistrations[domain] through the logic contract. */
export async function readDomainRegistration(rpcUrl: string, logicAddress: Hex, domain: string) {
  const { publicClient } = clients(rpcUrl);
  const [admin, , fraudRisk, suspensionExpiresAt, exists] = (await publicClient.readContract({
    address: logicAddress, abi: LOGIC_ABI, functionName: 'getDomainRegistration', args: [Array.from(new TextEncoder().encode(domain))],
  })) as unknown as [Hex, bigint, number, bigint, boolean];
  return { admin_card_address: admin, fraud_risk: Number(fraudRisk), suspension_expires_at: suspensionExpiresAt, exists };
}
