/**
 * Audit D1 (`plans/wallet-site/1.7-security-audit.md`, F1): `initialize` on the
 * storage and logic contracts accepts only the deployer whose address
 * `deploy.sh` compiled into the WASM (`PROTOCOL_INITIALIZER`), and only once.
 *
 * The stack's own contracts are already initialised, so the suite makes fresh,
 * uninitialised copies of them: a plain CREATE whose init code returns the
 * deployed Stylus bytecode unchanged. A Stylus program is activated by code
 * hash, so a copy runs the same activated WASM (with the same compiled-in
 * initializer) at a new address with empty storage, without a cargo-stylus
 * deploy. On each copy:
 *
 *  - another account's `initialize` is refused (NotInitializer);
 *  - the compiled-in initializer's `initialize` succeeds;
 *  - a second `initialize`, by the initializer or anyone else, is refused.
 *
 * The stack deploys with `deploy.sh local`, which signs (and so compiles in)
 * nitro-devnode's well-known pre-funded dev account; the suite checks that the
 * stack's own wiring transaction came from that account before relying on it.
 * Not covered here: a build with no PROTOCOL_INITIALIZER can never be
 * initialised (that needs a second build; `protocol_types::is_initializer` is
 * `false` for every caller when the variable is absent).
 *
 * Requires the `integration_tests` stack up and
 * `contracts/deployments/local.json` to exist.
 */

import { describe, it, expect, beforeAll } from 'vitest';
import { readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { randomBytes } from 'node:crypto';
import { createPublicClient, createWalletClient, http, parseAbi, encodeFunctionData, keccak256 as viemKeccak, toHex, getAddress, concat, type Hex } from 'viem';
import { privateKeyToAccount, generatePrivateKey } from 'viem/accounts';
import { arbitrumSepolia } from 'viem/chains';
import { p256 } from '@noble/curves/p256';
import { ARBITRUM_RPC_URL } from '../support/liveCard.js';

const REPO_ROOT = join(dirname(fileURLToPath(import.meta.url)), '../../..');

/**
 * nitro-devnode's well-known pre-funded account (OffchainLabs/nitro-devnode's
 * run-dev-node.sh), the default signer of `deploy.sh local`. Public, shared by
 * every `nitro --dev` instance, and used the same way by
 * `fixtures/src/governanceBootstrap.ts`.
 */
const DEV_DEPLOYER_KEY = '0xb6b15c8cb491557369f3c7d2c287b053eb229daa9c22138887752191c9520659' as Hex;

const STORAGE_ABI = parseAbi([
  'function initialize(address initial_logic_address, uint8[] deployer_secp256r1_pubkey) external',
  'function getLogicContract() external view returns (address)',
  'function getGovernanceKeyset(uint8 body_id) external view returns ((uint8[] keys, uint8 key_count, uint8 quorum, uint32 version, uint8 key_scheme) r)',
]);
const LOGIC_ABI = parseAbi([
  'function initialize(address storage_address, address verifier_address) external',
  'function getStorageContract() external view returns (address)',
  'function getVerifierModule() external view returns (address)',
]);

const sel = (sig: string) => viemKeccak(toHex(sig)).slice(0, 10);
/** The logic contract reverts with ABI-style selectors. */
const L_NOT_INITIALIZER = sel('NotInitializer()');
const L_ALREADY_INITIALIZED = sel('AlreadyInitialized()');
/**
 * The storage contract's D1 refusal is the ASCII bytes of "NotInitializer()"
 * (it returns `b"NotInitializer()".to_vec()`, not a 4-byte selector), and a
 * re-initialisation is refused with its E_INVALID_ADDRESS bytes.
 */
const S_NOT_INITIALIZER = toHex(new TextEncoder().encode('NotInitializer()'));
const S_INVALID_ADDRESS = '0xa23f917c';

/** Full revert data anywhere in a viem error chain, lowercased. */
function revertData(err: unknown): string | undefined {
  let e: any = err;
  for (let i = 0; e && i < 10; i++, e = e.cause) {
    const d = typeof e.data === 'string' ? e.data : typeof e.data?.data === 'string' ? e.data.data : undefined;
    if (d && d.startsWith('0x') && d.length >= 10) return d.toLowerCase();
  }
  const m = String((err as Error)?.message ?? '').match(/0x[0-9a-fA-F]{8,}/);
  return m?.[0].toLowerCase();
}

/** Init code that returns `runtime` as the new contract's code: CODECOPY it to memory, RETURN it. */
function cloneInitCode(runtime: Hex): Hex {
  const len = (runtime.length - 2) / 2;
  if (len >= 1 << 24) throw new Error(`runtime too large: ${len} bytes`);
  const l3 = len.toString(16).padStart(6, '0');
  // PUSH3 len, PUSH1 0x10, PUSH1 0, CODECOPY, PUSH3 len, PUSH1 0, RETURN  (16 bytes, so the runtime starts at 0x10)
  const prefix = `0x62${l3}6010600039` + `62${l3}6000f3`;
  if ((prefix.length - 2) / 2 !== 0x10) throw new Error('init code prefix length');
  return concat([prefix as Hex, runtime]);
}

describe('initialize is the compiled-in deployer\'s, once (audit D1) on the devnode', () => {
  const publicClient = createPublicClient({ chain: arbitrumSepolia, transport: http(ARBITRUM_RPC_URL) });
  const deployer = privateKeyToAccount(DEV_DEPLOYER_KEY);
  const walletClient = createWalletClient({ account: deployer, chain: arbitrumSepolia, transport: http(ARBITRUM_RPC_URL) });
  /** An account that never deployed anything (eth_call only, so it needs no funds). */
  const stranger = privateKeyToAccount(generatePrivateKey());
  let live: { storage: Hex; logic: Hex; verifier: Hex };
  let govPubkey: number[];

  /** eth_call `data` to `to` from `from`; resolves to the revert data, or undefined if it would succeed. */
  async function tryCall(from: Hex, to: Hex, data: Hex): Promise<string | undefined> {
    try {
      await publicClient.call({ account: from, to, data });
      return undefined;
    } catch (err) {
      return revertData(err) ?? 'reverted (no data)';
    }
  }

  async function sendAsDeployer(to: Hex, data: Hex) {
    const hash = await walletClient.sendTransaction({ account: deployer, chain: arbitrumSepolia, to, data });
    const receipt = await publicClient.waitForTransactionReceipt({ hash, timeout: 120_000 });
    expect(receipt.status).toBe('success');
  }

  /** A fresh, uninitialised copy of the contract at `source` (same code hash, empty storage). */
  async function cloneOf(source: Hex): Promise<Hex> {
    const code = await publicClient.getCode({ address: source });
    expect(code && code.length > 2, `no code at ${source}`).toBeTruthy();
    const hash = await walletClient.sendTransaction({ account: deployer, chain: arbitrumSepolia, data: cloneInitCode(code!) });
    const receipt = await publicClient.waitForTransactionReceipt({ hash, timeout: 120_000 });
    expect(receipt.status).toBe('success');
    const address = receipt.contractAddress!;
    expect(viemKeccak((await publicClient.getCode({ address }))!)).toBe(viemKeccak(code!));
    return address;
  }

  beforeAll(async () => {
    const local = JSON.parse(readFileSync(join(REPO_ROOT, 'contracts/deployments/local.json'), 'utf-8')) as {
      contracts: { logic_contract: Hex; storage_contract: Hex; verifier_module: Hex };
      wiring_txs: { init_storage: Hex; init_logic: Hex };
      dev_governance_keypair: { public_key: string };
    };
    live = { storage: local.contracts.storage_contract, logic: local.contracts.logic_contract, verifier: local.contracts.verifier_module };
    govPubkey = Array.from(Buffer.from(local.dev_governance_keypair.public_key.replace(/^0x/, ''), 'hex'));
    expect(govPubkey.length).toBe(64);
    // The stack's contracts were initialised by the account deploy.sh compiled in; this suite signs as it.
    for (const tx of [local.wiring_txs.init_storage, local.wiring_txs.init_logic]) {
      const t = await publicClient.getTransaction({ hash: tx });
      expect(getAddress(t.from), 'deploy.sh local signed with the devnode dev account').toBe(deployer.address);
    }
  }, 120_000);

  it('the live deployment cannot be initialised again, by its initializer or anyone else', async () => {
    const storageInit = encodeFunctionData({ abi: STORAGE_ABI, functionName: 'initialize', args: [toHex(randomBytes(20)), govPubkey] });
    const logicInit = encodeFunctionData({ abi: LOGIC_ABI, functionName: 'initialize', args: [toHex(randomBytes(20)), toHex(randomBytes(20))] });
    expect(await tryCall(deployer.address, live.storage, storageInit)).toBe(S_INVALID_ADDRESS);
    expect(await tryCall(stranger.address, live.storage, storageInit)).toBe(S_NOT_INITIALIZER);
    expect(await tryCall(deployer.address, live.logic, logicInit)).toBe(L_ALREADY_INITIALIZED);
    expect(await tryCall(stranger.address, live.logic, logicInit)).toBe(L_NOT_INITIALIZER);
  }, 120_000);

  it('storage: only the compiled-in initializer can initialise a fresh copy, and only once', async () => {
    const storage = await cloneOf(live.storage);
    const logicAddr = toHex(randomBytes(20));
    const init = (logic: Hex) => encodeFunctionData({ abi: STORAGE_ABI, functionName: 'initialize', args: [logic, govPubkey] });
    const attackerKey = Array.from(p256.getPublicKey(p256.utils.randomPrivateKey(), false).slice(1));

    // The F1 front-run: another account installs its own logic contract and governance key. Refused.
    const frontRun = encodeFunctionData({ abi: STORAGE_ABI, functionName: 'initialize', args: [toHex(randomBytes(20)), attackerKey] });
    expect(await tryCall(stranger.address, storage, frontRun)).toBe(S_NOT_INITIALIZER);
    expect(await tryCall(stranger.address, storage, init(logicAddr))).toBe(S_NOT_INITIALIZER);
    expect(await publicClient.readContract({ address: storage, abi: STORAGE_ABI, functionName: 'getLogicContract' })).toBe('0x0000000000000000000000000000000000000000');

    // The initializer: once.
    await sendAsDeployer(storage, init(logicAddr));
    expect(getAddress(await publicClient.readContract({ address: storage, abi: STORAGE_ABI, functionName: 'getLogicContract' }))).toBe(getAddress(logicAddr));
    const ks = (await publicClient.readContract({ address: storage, abi: STORAGE_ABI, functionName: 'getGovernanceKeyset', args: [0] })) as { keys: readonly number[]; key_count: number };
    expect([Array.from(ks.keys), ks.key_count]).toEqual([govPubkey, 1]);

    // A second initialize: refused for the initializer and for anyone else.
    expect(await tryCall(deployer.address, storage, init(toHex(randomBytes(20))))).toBe(S_INVALID_ADDRESS);
    expect(await tryCall(stranger.address, storage, frontRun)).toBe(S_NOT_INITIALIZER);
  }, 240_000);

  it('logic: only the compiled-in initializer can initialise a fresh copy, and only once', async () => {
    const logic = await cloneOf(live.logic);
    const init = (storage: Hex, verifier: Hex) => encodeFunctionData({ abi: LOGIC_ABI, functionName: 'initialize', args: [storage, verifier] });

    // The F1 front-run: another account points the logic contract at an always-true verifier. Refused.
    const evilVerifier = toHex(randomBytes(20));
    expect(await tryCall(stranger.address, logic, init(live.storage, evilVerifier))).toBe(L_NOT_INITIALIZER);
    expect(await tryCall(stranger.address, logic, init(live.storage, live.verifier))).toBe(L_NOT_INITIALIZER);
    expect(await publicClient.readContract({ address: logic, abi: LOGIC_ABI, functionName: 'getVerifierModule' })).toBe('0x0000000000000000000000000000000000000000');

    // The initializer: once.
    await sendAsDeployer(logic, init(live.storage, live.verifier));
    expect(getAddress(await publicClient.readContract({ address: logic, abi: LOGIC_ABI, functionName: 'getStorageContract' }))).toBe(getAddress(live.storage));
    expect(getAddress(await publicClient.readContract({ address: logic, abi: LOGIC_ABI, functionName: 'getVerifierModule' }))).toBe(getAddress(live.verifier));

    // A second initialize: refused for the initializer (even to swap the verifier) and for anyone else.
    expect(await tryCall(deployer.address, logic, init(live.storage, evilVerifier))).toBe(L_ALREADY_INITIALIZED);
    expect(await tryCall(stranger.address, logic, init(live.storage, evilVerifier))).toBe(L_NOT_INITIALIZER);
    expect(getAddress(await publicClient.readContract({ address: logic, abi: LOGIC_ABI, functionName: 'getVerifierModule' }))).toBe(getAddress(live.verifier));
  }, 240_000);
});
