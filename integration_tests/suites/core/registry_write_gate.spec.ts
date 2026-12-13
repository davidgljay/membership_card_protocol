/**
 * Registry write gate, step 8 (`specs/object_specs/registry_contract.md
 * §6.1`; error E-49 `PAYLOAD_CALLDATA_MISMATCH`), against the logic
 * contract deployed on the local nitro-devnode.
 *
 * Step 8: every operation-specific field of the signed payload must equal
 * the calldata. Before it, the gate checked only `op` and `sequence`, so
 * whoever relays a signed payload (a notary's host relays what its enclave
 * signs) could submit it with any card address or CID (ADR-013, D5).
 *
 * The suite uses its own policy and its own press key, authorized by the
 * dev governance keypair, and submits transactions directly, so it doesn't
 * depend on the press service. For each operation it checks that a valid
 * signature with altered calldata reverts with E-49, and that the same
 * signature with the signed calldata succeeds.
 *
 * Requires the `integration_tests` stack up and
 * `contracts/deployments/local.json` to exist.
 */

import { describe, it, expect, beforeAll } from 'vitest';
import { readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { randomBytes } from 'node:crypto';
import { createPublicClient, createWalletClient, http, parseAbi, encodeFunctionData, keccak256 as viemKeccak, toHex, type Hex } from 'viem';
import { privateKeyToAccount } from 'viem/accounts';
import { arbitrumSepolia } from 'viem/chains';
import { p256 } from '@noble/curves/p256';
import { keccak_256 } from '@noble/hashes/sha3';
import { base64UrlToBytes } from '@membership-card-protocol/app-sdk';
import { ensureGovernanceBootstrap, ensureDnsGovernancePolicy, registerDomain, type GovernanceKeypair } from '@membership-card-protocol/integration-fixtures';
import { ARBITRUM_RPC_URL } from '../support/liveCard.js';

const REPO_ROOT = join(dirname(fileURLToPath(import.meta.url)), '../../..');

const LOGIC_ABI = parseAbi([
  'function registerCard(bytes32 card_address, uint8[] initial_log_cid, bytes32 policy_address, bytes32 press_address, uint8[] press_sig_payload, uint8[] press_signature) external',
  'function updateCardHead(bytes32 card_address, uint8[] new_log_cid, uint8[] prev_log_cid, bytes32 press_address, uint8[] press_sig_payload, uint8[] press_signature) external',
  'function batchUpdateCardHeads(bytes32 policy_address, bytes32 press_address, bytes32[] card_addresses, uint8[][] prev_log_cids, uint8[][] new_log_cids, uint8[] press_sig_payload, uint8[] press_signature) external',
  'function claimOpenOffer(bytes32 offer_id, uint64 max_acceptances, uint64 expires_at, bytes32 card_address, uint8[] initial_log_cid, bytes32 policy_address, bytes32 press_address, uint8[] press_sig_payload, uint8[] press_signature) external',
  'function registerSubCard(bytes32 sub_card_address, bytes32 primary_card_address, uint8[] registration_log_head, uint8[] sub_card_doc_cid, bytes32 press_address, uint8[] press_sig_payload, uint8[] press_signature, uint8[] admin_secp_payload, uint8[] admin_secp_signature) external',
  'function deregisterSubCard(bytes32 sub_card_address, bytes32 press_address, uint8[] press_sig_payload, uint8[] press_signature, uint8[] sig_payload, uint8[] signature) external',
  'function registerAddressForward(bytes32 old_address, bytes32 new_address, bytes32 press_address, uint8[] holder_sig_payload, uint8[] holder_signature, uint8[] secp256r1_sig) external',
  'function setPolicyAddress(uint8[] domain, uint8[] path, bytes32 policy_card_address, bytes32 admin_card_address, bytes32 sub_card_address, bytes32 press_address, uint8[] press_sig_payload, uint8[] press_signature) external',
  'function removePolicyAddress(uint8[] domain, uint8[] path, bytes32 card_address, bytes32 press_address, uint8[] press_sig_payload, uint8[] press_signature, uint8[] governance_payload, uint8[][] governance_sigs) external',
  'function lookupPolicyAddress(uint8[] domain, uint8[] path) external view returns (bytes32)',
]);
type WriteFn = Exclude<(typeof LOGIC_ABI)[number]['name'], 'lookupPolicyAddress'>;
const STORAGE_ABI = parseAbi([
  'function getCardEntry(bytes32 card_address) external view returns ((uint8[] log_head_cid, bytes32 policy_address, bytes32 last_press_address, bytes32 forward_to, bool exists) r)',
  'function getPressAuthorization(bytes32 policy_address, bytes32 press_address) external view returns ((uint8[] press_public_key, bytes32 mldsa44_key_hash, uint8 key_scheme, bool active, uint64 next_sequence, uint64 authorized_at, uint64 revoked_at) r)',
]);

/** The 4-byte selector the logic contract reverts with for E-49. */
const sel = (sig: string) => viemKeccak(toHex(sig)).slice(0, 10);
const E49 = sel('PayloadCalldataMismatch()');
/** E-47: the admin payload does not match, or the admin signature is wrong. */
const E47 = sel('InvalidAdminCardSignature()');
const E_STALE_HEAD = sel('StaleRegistrationLogHead()');
const E_FORWARD_SET = sel('ForwardAlreadySet()');
const E_EXPIRED = sel('PayloadExpired()');
const E_INVALID_PAYLOAD = sel('InvalidPayload()');
const E_SUB_NOT_FOUND = sel('SubCardNotFound()');
const utf8 = (s: string) => Array.from(enc.encode(s));
const ZERO32 = `0x${'00'.repeat(32)}` as Hex;

const enc = new TextEncoder();
const b64 = (bytes: Uint8Array) => Buffer.from(bytes).toString('base64url');
const b64h = (h: Hex) => b64(Buffer.from(h.slice(2), 'hex'));
const bytes32 = (): Hex => toHex(randomBytes(32));
const cid = (label: string) => enc.encode(`bafy-write-gate-${label}-${randomBytes(4).toString('hex')}`);

/** RFC 8785 for the flat payloads used here (sorted keys, no whitespace). */
function canonicalize(v: unknown): string {
  if (Array.isArray(v)) return `[${v.map(canonicalize).join(',')}]`;
  if (v !== null && typeof v === 'object') {
    const o = v as Record<string, unknown>;
    return `{${Object.keys(o).sort().map((k) => `${JSON.stringify(k)}:${canonicalize(o[k])}`).join(',')}}`;
  }
  return JSON.stringify(v);
}

function parseDevVars(path: string): Record<string, string> {
  return Object.fromEntries(
    readFileSync(path, 'utf-8')
      .split('\n')
      .filter((l) => l.includes('=') && !l.startsWith('#'))
      .map((l) => [l.slice(0, l.indexOf('=')), l.slice(l.indexOf('=') + 1)])
  );
}

/** Finds revert data anywhere in a viem error chain. */
function revertSelector(err: unknown): string | undefined {
  let e: any = err;
  for (let i = 0; e && i < 10; i++, e = e.cause) {
    const d = typeof e.data === 'string' ? e.data : typeof e.data?.data === 'string' ? e.data.data : undefined;
    if (d && d.startsWith('0x') && d.length >= 10) return d.slice(0, 10).toLowerCase();
  }
  const m = String((err as Error)?.message ?? '').match(/0x[0-9a-fA-F]{8}/);
  return m?.[0].toLowerCase();
}

describe('registry write gate step 8 (E-49) on the devnode', () => {
  const publicClient = createPublicClient({ chain: arbitrumSepolia, transport: http(ARBITRUM_RPC_URL) });
  let walletClient: ReturnType<typeof createWalletClient>;
  let logic: Hex;
  let storage: Hex;
  let deploymentKeypair: GovernanceKeypair;
  const policy = bytes32();
  const press = bytes32();
  const pressKey = p256.utils.randomPrivateKey();
  // §6.0: every signed payload names the chain (the devnode's own chain id, read via
  // eth_chainId) and the registry (the STORAGE contract, base64url). Set in beforeAll.
  let chainId: number;
  let deployment: () => { chain_id: number; registry: string };

  async function nextSequence(): Promise<number> {
    const r = (await publicClient.readContract({ address: storage, abi: STORAGE_ABI, functionName: 'getPressAuthorization', args: [policy, press] })) as { next_sequence: bigint };
    return Number(r.next_sequence);
  }

  /** `bind` overrides chain_id / registry (use `undefined` to drop one) to build a payload for another deployment. */
  async function sign(op: string, fields: Record<string, unknown>, bind: Record<string, unknown> = {}) {
    const body = { op, ...fields, ...deployment(), ...bind, press_address: b64h(press), sequence: await nextSequence(), timestamp: new Date().toISOString() };
    for (const k of Object.keys(body)) if ((body as Record<string, unknown>)[k] === undefined) delete (body as Record<string, unknown>)[k];
    const payload = enc.encode(canonicalize(body));
    const sig = p256.sign(keccak_256(payload), pressKey, { lowS: true, prehash: false }).toCompactRawBytes();
    return { payload: Array.from(payload), sig: Array.from(sig) };
  }

  /** eth_call the write; resolves to the revert selector, or undefined if it would succeed. */
  async function tryCall(functionName: WriteFn, args: readonly unknown[]) {
    try {
      await publicClient.call({ account: walletClient.account!, to: logic, data: encodeFunctionData({ abi: LOGIC_ABI, functionName, args: args as any }) });
      return undefined;
    } catch (err) {
      return revertSelector(err) ?? 'reverted (no data)';
    }
  }

  async function send(functionName: WriteFn, args: readonly unknown[]) {
    const hash = await walletClient.writeContract({ address: logic, abi: LOGIC_ABI, functionName, args: args as any, account: walletClient.account!, chain: arbitrumSepolia });
    const receipt = await publicClient.waitForTransactionReceipt({ hash, timeout: 120_000 });
    expect(receipt.status).toBe('success');
  }

  async function head(card: Hex): Promise<string> {
    const e = (await publicClient.readContract({ address: storage, abi: STORAGE_ABI, functionName: 'getCardEntry', args: [card] })) as { log_head_cid: readonly number[] };
    return Buffer.from(e.log_head_cid).toString();
  }

  beforeAll(async () => {
    const local = JSON.parse(readFileSync(join(REPO_ROOT, 'contracts/deployments/local.json'), 'utf-8')) as {
      contracts: { logic_contract: Hex; storage_contract: Hex };
      dev_governance_keypair: GovernanceKeypair;
    };
    logic = local.contracts.logic_contract;
    storage = local.contracts.storage_contract;
    deploymentKeypair = local.dev_governance_keypair;
    chainId = await publicClient.getChainId();
    deployment = () => ({ chain_id: chainId, registry: b64h(storage) });
    const vars = parseDevVars(join(REPO_ROOT, 'integration_tests/env/press/.dev.vars'));
    const rawGas = vars.PRESS_GAS_WALLET_PRIVATE_KEY!;
    const gasKey = (rawGas.startsWith('0x') ? rawGas : `0x${rawGas}`) as Hex;
    walletClient = createWalletClient({ account: privateKeyToAccount(gasKey), chain: arbitrumSepolia, transport: http(ARBITRUM_RPC_URL) });

    await ensureGovernanceBootstrap({
      rpcUrl: ARBITRUM_RPC_URL,
      logicAddress: logic,
      storageAddress: storage,
      policyAddress: policy,
      pressAddress: press,
      pressSecp256r1PrivateKey: Buffer.from(pressKey).toString('hex'),
      pressMlDsa44PrivateKey: base64UrlToBytes(vars.PRESS_MLDSA44_PRIVATE_KEY!),
      governanceKeypair: local.dev_governance_keypair,
      pressGasWalletPrivateKey: gasKey,
      contractsScriptsDir: join(REPO_ROOT, 'contracts/scripts'),
    });
  }, 300_000);

  const cardA = bytes32();
  const cardB = bytes32();
  const genesisA = cid('genesis-a');
  const genesisB = cid('genesis-b');
  const nextA = cid('next-a');

  it('RegisterCard: a signature for one card cannot register another, or a different genesis CID', async () => {
    const { payload, sig } = await sign('register_card', { card_address: b64h(cardA), initial_log_cid: b64(genesisA), policy_address: b64h(policy) });
    const seq = await nextSequence();

    expect(await tryCall('registerCard', [cardB, Array.from(genesisA), policy, press, payload, sig])).toBe(E49);
    expect(await tryCall('registerCard', [cardA, Array.from(cid('junk')), policy, press, payload, sig])).toBe(E49);

    await send('registerCard', [cardA, Array.from(genesisA), policy, press, payload, sig]);
    expect(await head(cardA)).toBe(Buffer.from(genesisA).toString());
    expect(await nextSequence()).toBe(seq + 1);
  }, 120_000);

  it('RegisterCard: a payload carrying only op and sequence (accepted before step 8) is refused', async () => {
    const seq = await nextSequence();
    const payload = enc.encode(canonicalize({ op: 'register_card', ...deployment(), sequence: seq, timestamp: new Date().toISOString() }));
    const sig = p256.sign(keccak_256(payload), pressKey, { lowS: true, prehash: false }).toCompactRawBytes();
    expect(await tryCall('registerCard', [cardB, Array.from(genesisB), policy, press, Array.from(payload), Array.from(sig)])).toBe(E49);
  }, 120_000);

  it('UpdateCardHead: a relayed signature cannot point the head at junk or roll it back', async () => {
    const { payload, sig } = await sign('update_card_head', { card_address: b64h(cardA), prev_log_cid: b64(genesisA), new_log_cid: b64(nextA) });

    // Junk head, same signature.
    expect(await tryCall('updateCardHead', [cardA, Array.from(cid('junk')), Array.from(genesisA), press, payload, sig])).toBe(E49);

    await send('updateCardHead', [cardA, Array.from(nextA), Array.from(genesisA), press, payload, sig]);
    expect(await head(cardA)).toBe(Buffer.from(nextA).toString());

    // Roll back: a fresh signature for next→genesis is honest; replaying the
    // old signature with swapped CIDs is not (its sequence is spent too, but
    // step 8 refuses it on content with a current sequence as well).
    const fresh = await sign('update_card_head', { card_address: b64h(cardA), prev_log_cid: b64(nextA), new_log_cid: b64(cid('honest')) });
    expect(await tryCall('updateCardHead', [cardA, Array.from(genesisA), Array.from(nextA), press, fresh.payload, fresh.sig])).toBe(E49);
  }, 120_000);

  it('BatchUpdateCardHeads: the calldata list must equal the signed list in length, order and content', async () => {
    {
      const { payload, sig } = await sign('register_card', { card_address: b64h(cardB), initial_log_cid: b64(genesisB), policy_address: b64h(policy) });
      await send('registerCard', [cardB, Array.from(genesisB), policy, press, payload, sig]);
    }
    const newA = cid('batch-a');
    const newB = cid('batch-b');
    const items: { card: Hex; prev: Uint8Array; next: Uint8Array }[] = [
      { card: cardA, prev: nextA, next: newA },
      { card: cardB, prev: genesisB, next: newB },
    ];
    const { payload, sig } = await sign('batch_update_card_heads', {
      policy_address: b64h(policy),
      updates: items.map((u) => ({ card_address: b64h(u.card), prev_log_cid: b64(u.prev), new_log_cid: b64(u.next) })),
    });
    const args = (list: typeof items) => [policy, press, list.map((u) => u.card), list.map((u) => Array.from(u.prev)), list.map((u) => Array.from(u.next)), payload, sig] as const;

    expect(await tryCall('batchUpdateCardHeads', args([items[1]!, items[0]!]))).toBe(E49); // reordered
    expect(await tryCall('batchUpdateCardHeads', args([items[0]!]))).toBe(E49); // shorter
    expect(await tryCall('batchUpdateCardHeads', args([items[0]!, { ...items[1]!, next: cid('junk') }]))).toBe(E49); // one item changed

    await send('batchUpdateCardHeads', args(items));
    expect(await head(cardA)).toBe(Buffer.from(newA).toString());
    expect(await head(cardB)).toBe(Buffer.from(newB).toString());
  }, 180_000);

  // ── More operations (wallet plan step 1.7) ─────────────────────────────────
  //
  // Every case below uses a fresh card, so it doesn't depend on the order of
  // the tests above. A "substituted" call is a simulation (eth_call) of the
  // honest signature and payload with one calldata value changed; the honest
  // call is then sent and must succeed.

  /** Registers a card under this suite's policy with a fresh genesis CID. */
  async function registerFresh(label: string): Promise<{ card: Hex; genesis: Uint8Array }> {
    const card = bytes32();
    const genesis = cid(label);
    const { payload, sig } = await sign('register_card', { card_address: b64h(card), initial_log_cid: b64(genesis), policy_address: b64h(policy) });
    await send('registerCard', [card, Array.from(genesis), policy, press, payload, sig]);
    return { card, genesis };
  }

  it('ClaimOpenOffer: a signature for one offer, card or genesis CID cannot claim another', async () => {
    const offer = bytes32();
    const card = bytes32();
    const genesis = cid('claim');
    const { payload, sig } = await sign('claim_open_offer', {
      offer_id: b64h(offer), card_address: b64h(card), initial_log_cid: b64(genesis), policy_address: b64h(policy),
      max_acceptances: 10, expires_at: null,
    });
    const UINT64_MAX = 18446744073709551615n;
    const args = (o: Hex, c: Hex, g: Uint8Array) => [o, 10n, 0n, c, Array.from(g), policy, press, payload, sig] as const;
    const seq = await nextSequence();

    expect(await tryCall('claimOpenOffer', args(bytes32(), card, genesis))).toBe(E49); // another offer's counter
    expect(await tryCall('claimOpenOffer', args(offer, bytes32(), genesis))).toBe(E49); // another card
    expect(await tryCall('claimOpenOffer', args(offer, card, cid('junk')))).toBe(E49); // another genesis
    // null in the payload is the sentinel only: calldata 10 / 0 is not unlimited, and the reverse.
    expect(await tryCall('claimOpenOffer', [offer, UINT64_MAX, 0n, card, Array.from(genesis), policy, press, payload, sig])).toBe(E49);
    // A future expiry (2096), so the expiry check passes and only the binding can refuse it.
    expect(await tryCall('claimOpenOffer', [offer, 10n, 4_000_000_000n, card, Array.from(genesis), policy, press, payload, sig])).toBe(E49);
    expect(await nextSequence()).toBe(seq);

    await send('claimOpenOffer', args(offer, card, genesis));
    expect(await head(card)).toBe(Buffer.from(genesis).toString());
    expect(await nextSequence()).toBe(seq + 1);
  }, 180_000);

  it('RegisterSubCard: a signature for one sub-card, primary card or document cannot register another', async () => {
    const primary = await registerFresh('primary-sc');
    const other = await registerFresh('other-primary-sc');
    const sub = bytes32();
    const doc = cid('sub-doc');
    const zeroSig = Array(64).fill(0);
    const { payload, sig } = await sign('register_sub_card', {
      sub_card_address: b64h(sub), primary_card_address: b64h(primary.card),
      registration_log_head: b64(primary.genesis), sub_card_doc_cid: b64(doc),
    });
    const args = (o: { sub?: Hex; primary?: Hex; head?: Uint8Array; doc?: Uint8Array }) =>
      [o.sub ?? sub, o.primary ?? primary.card, Array.from(o.head ?? primary.genesis), Array.from(o.doc ?? doc), press, payload, sig, [], zeroSig] as const;
    const seq = await nextSequence();

    expect(await tryCall('registerSubCard', args({ sub: bytes32() }))).toBe(E49); // another sub-card address
    expect(await tryCall('registerSubCard', args({ doc: cid('junk-doc') }))).toBe(E49); // another SubCardDocument
    // Another primary card: its own current head passes step 3, so step 8 is what refuses it.
    expect(await tryCall('registerSubCard', args({ primary: other.card, head: other.genesis }))).toBe(E49);
    // The signed primary's head against another primary: refused (stale head, or step 8), never accepted.
    expect(await tryCall('registerSubCard', args({ primary: other.card }))).toBeDefined();
    // The primary's own head is checked before step 8: a wrong head can't be registered at all.
    expect(await tryCall('registerSubCard', args({ head: cid('wrong-head') }))).toBe(E_STALE_HEAD);
    expect(await nextSequence()).toBe(seq);

    await send('registerSubCard', args({}));
    expect(await nextSequence()).toBe(seq + 1);
    // The same signature again: the sub-card is already active (and the sequence is spent).
    expect(await tryCall('registerSubCard', args({}))).toBeDefined();
  }, 240_000);

  it('DeregisterSubCard: a signature for one sub-card cannot deregister another', async () => {
    const primary = await registerFresh('primary-dsc');
    const subs = [bytes32(), bytes32()];
    const reg = async (sub: Hex) => {
      const doc = cid('dsc-doc');
      const { payload, sig } = await sign('register_sub_card', {
        sub_card_address: b64h(sub), primary_card_address: b64h(primary.card),
        registration_log_head: b64(primary.genesis), sub_card_doc_cid: b64(doc),
      });
      await send('registerSubCard', [sub, primary.card, Array.from(primary.genesis), Array.from(doc), press, payload, sig, [], Array(64).fill(0)]);
    };
    await reg(subs[0]!);
    await reg(subs[1]!);

    const holder = [1, 2, 3]; // the ML-DSA payload and signature are press-side only
    const { payload, sig } = await sign('deregister_sub_card', { sub_card_address: b64h(subs[0]!) });
    const seq = await nextSequence();
    expect(await tryCall('deregisterSubCard', [subs[1]!, press, payload, sig, holder, holder])).toBe(E49); // the other active sub-card
    expect(await nextSequence()).toBe(seq);
    expect(await tryCall('deregisterSubCard', [subs[0]!, press, payload, sig, holder, holder])).toBeUndefined();
    await send('deregisterSubCard', [subs[0]!, press, payload, sig, holder, holder]);
    expect(await nextSequence()).toBe(seq + 1);
    // Deregistered once: the same call is now refused (the sub-card is no longer active).
    expect(await tryCall('deregisterSubCard', [subs[0]!, press, payload, sig, holder, holder])).toBe(E_SUB_NOT_FOUND);
    // The other sub-card is still active: its own signature works.
    const second = await sign('deregister_sub_card', { sub_card_address: b64h(subs[1]!) });
    await send('deregisterSubCard', [subs[1]!, press, second.payload, second.sig, holder, holder]);
  }, 240_000);

  it('RegisterAddressForward: the signed holder payload names the only forward the press co-signature can write', async () => {
    const [oldCard, newCard, otherCard] = [await registerFresh('fwd-old'), await registerFresh('fwd-new'), await registerFresh('fwd-other')];
    // The holder payload (§4.13): the press co-signs it; it carries no sequence or press_address.
    const payload = Array.from(enc.encode(canonicalize({
      op: 'register_address_forward', old_address: b64h(oldCard.card), new_address: b64h(newCard.card), ...deployment(),
      nonce: b64(randomBytes(32)), valid_until: 4_000_000_000,
    })));
    const sig = Array.from(p256.sign(keccak_256(Uint8Array.from(payload)), pressKey, { lowS: true, prehash: false }).toCompactRawBytes());
    const holderSig = [1, 2, 3]; // ML-DSA-44: press-side only
    const args = (o: Hex, n: Hex) => [o, n, press, payload, holderSig, sig] as const;

    expect(await tryCall('registerAddressForward', args(oldCard.card, otherCard.card))).toBe(E49); // forward to another card
    expect(await tryCall('registerAddressForward', args(otherCard.card, newCard.card))).toBe(E49); // forward another card
    expect(await tryCall('registerAddressForward', args(newCard.card, oldCard.card))).toBe(E49); // the forward reversed

    await send('registerAddressForward', args(oldCard.card, newCard.card));
    const entry = (await publicClient.readContract({ address: storage, abi: STORAGE_ABI, functionName: 'getCardEntry', args: [oldCard.card] })) as { forward_to: Hex };
    expect(entry.forward_to.toLowerCase()).toBe(newCard.card.toLowerCase());
    // A forward is set once: replaying the signed payload is refused.
    expect(await tryCall('registerAddressForward', args(oldCard.card, newCard.card))).toBe(E_FORWARD_SET);
  }, 240_000);

  // ── Payload expiry and forward limits (audit 2026-12-13, D2 and D4) ────────

  it('valid_until: a signed press write is refused after its expiry, and a malformed expiry is refused', async () => {
    const card = bytes32();
    const genesis = cid('expiry');
    const fields = { card_address: b64h(card), initial_log_cid: b64(genesis), policy_address: b64h(policy) };
    const args = (p: number[], g: number[]) => [card, Array.from(genesis), policy, press, p, g] as const;
    const seq = await nextSequence();
    const past = await sign('register_card', fields, { valid_until: 1 });
    expect(await tryCall('registerCard', args(past.payload, past.sig))).toBe(E_EXPIRED);
    const bad = await sign('register_card', fields, { valid_until: 'soon' });
    expect(await tryCall('registerCard', args(bad.payload, bad.sig))).toBe(E_INVALID_PAYLOAD);
    expect(await nextSequence()).toBe(seq);
    const future = await sign('register_card', fields, { valid_until: 4_000_000_000 });
    await send('registerCard', args(future.payload, future.sig));
    expect(await nextSequence()).toBe(seq + 1);
  }, 240_000);

  it('RegisterAddressForward: needs a nonce and a live valid_until, and refuses a self-forward', async () => {
    const [oldCard, newCard] = [await registerFresh('fwd-exp-old'), await registerFresh('fwd-exp-new')];
    const forward = (o: Hex, n: Hex, extra: Record<string, unknown>) => {
      const body: Record<string, unknown> = { op: 'register_address_forward', old_address: b64h(o), new_address: b64h(n), ...deployment(), ...extra };
      for (const k of Object.keys(body)) if (body[k] === undefined) delete body[k];
      const payload = Uint8Array.from(enc.encode(canonicalize(body)));
      const sig = Array.from(p256.sign(keccak_256(payload), pressKey, { lowS: true, prehash: false }).toCompactRawBytes());
      return [o, n, press, Array.from(payload), [1, 2, 3], sig] as const;
    };
    const good = { nonce: b64(randomBytes(32)), valid_until: 4_000_000_000 };
    expect(await tryCall('registerAddressForward', forward(oldCard.card, newCard.card, { ...good, valid_until: 1 }))).toBe(E_EXPIRED);
    expect(await tryCall('registerAddressForward', forward(oldCard.card, newCard.card, { ...good, valid_until: undefined }))).toBe(E_INVALID_PAYLOAD);
    expect(await tryCall('registerAddressForward', forward(oldCard.card, newCard.card, { ...good, nonce: undefined }))).toBe(E_INVALID_PAYLOAD);
    expect(await tryCall('registerAddressForward', forward(oldCard.card, oldCard.card, good))).toBe(E_INVALID_PAYLOAD);
    expect(await tryCall('registerAddressForward', forward(oldCard.card, newCard.card, good))).toBeUndefined();
  }, 240_000);

  // ── Chain and registry binding (registry_contract.md §6.0) ─────────────────
  //
  // Every payload the contract verifies names the chain and the storage contract. A signature made for
  // Sepolia, for mainnet, for an abandoned deployment, or naming the logic contract by mistake must
  // authorize nothing here, even when every calldata-bound field is right. Each case is an otherwise
  // honest register_card, simulated first against the wrong binding (E-49), then the honest one is sent.

  it('RegisterCard: a payload for another chain or another registry is refused with E-49, and the honest one lands', async () => {
    const card = bytes32();
    const genesis = cid('deploy-bind');
    const fields = { card_address: b64h(card), initial_log_cid: b64(genesis), policy_address: b64h(policy) };
    const call = async (bind: Record<string, unknown>) => {
      const { payload, sig } = await sign('register_card', fields, bind);
      return tryCall('registerCard', [card, Array.from(genesis), policy, press, payload, sig]);
    };
    const seq = await nextSequence();

    // chain_id
    expect(await call({ chain_id: 421614 === chainId ? 42161 : 421614 })).toBe(E49); // Arbitrum Sepolia / One
    expect(await call({ chain_id: chainId + 1 })).toBe(E49); // off by one
    expect(await call({ chain_id: chainId - 1 })).toBe(E49);
    expect(await call({ chain_id: String(chainId) })).toBe(E49); // a string, not a number
    expect(await call({ chain_id: undefined })).toBe(E49); // missing
    // registry
    expect(await call({ registry: b64h(logic) })).toBe(E49); // the LOGIC contract, not the registry
    expect(await call({ registry: b64h(bytes32()).slice(0, 27) })).toBe(E49); // wrong length
    expect(await call({ registry: b64h(storage).toUpperCase() })).toBe(E49); // not the same bytes
    expect(await call({ registry: storage })).toBe(E49); // hex, not base64url
    expect(await call({ registry: `${b64h(storage)}=` })).toBe(E49); // padded
    expect(await call({ registry: undefined })).toBe(E49); // missing
    expect(await call({ chain_id: chainId + 1, registry: b64h(logic) })).toBe(E49); // both wrong
    expect(await nextSequence()).toBe(seq);

    // The honest binding: same everything else.
    expect(await call({})).toBeUndefined();
    const { payload, sig } = await sign('register_card', fields);
    await send('registerCard', [card, Array.from(genesis), policy, press, payload, sig]);
    expect(await nextSequence()).toBe(seq + 1);
  }, 240_000);

  it('every other press operation refuses a payload for another chain or registry (E-49)', async () => {
    const a = await registerFresh('deploy-a');
    const other = [{ chain_id: chainId + 1 }, { registry: b64h(logic) }];
    // A real sub-card, so DeregisterSubCard's existence check passes and only the binding refuses.
    const liveSub = bytes32();
    const liveDoc = cid('deploy-live-doc');
    const liveReg = await sign('register_sub_card', { sub_card_address: b64h(liveSub), primary_card_address: b64h(a.card), registration_log_head: b64(a.genesis), sub_card_doc_cid: b64(liveDoc) });
    await send('registerSubCard', [liveSub, a.card, Array.from(a.genesis), Array.from(liveDoc), press, liveReg.payload, liveReg.sig, [], Array(64).fill(0)]);
    const next = cid('deploy-next');
    for (const bind of other) {
      const upd = await sign('update_card_head', { card_address: b64h(a.card), prev_log_cid: b64(a.genesis), new_log_cid: b64(next) }, bind);
      expect(await tryCall('updateCardHead', [a.card, Array.from(next), Array.from(a.genesis), press, upd.payload, upd.sig])).toBe(E49);

      const batch = await sign('batch_update_card_heads', { policy_address: b64h(policy), updates: [{ card_address: b64h(a.card), prev_log_cid: b64(a.genesis), new_log_cid: b64(next) }] }, bind);
      expect(await tryCall('batchUpdateCardHeads', [policy, press, [a.card], [Array.from(a.genesis)], [Array.from(next)], batch.payload, batch.sig])).toBe(E49);

      const offer = bytes32();
      const card = bytes32();
      const genesis = cid('deploy-claim');
      const claim = await sign('claim_open_offer', { offer_id: b64h(offer), card_address: b64h(card), initial_log_cid: b64(genesis), policy_address: b64h(policy), max_acceptances: 10, expires_at: null }, bind);
      expect(await tryCall('claimOpenOffer', [offer, 10n, 0n, card, Array.from(genesis), policy, press, claim.payload, claim.sig])).toBe(E49);

      const sub = bytes32();
      const doc = cid('deploy-doc');
      const reg = await sign('register_sub_card', { sub_card_address: b64h(sub), primary_card_address: b64h(a.card), registration_log_head: b64(a.genesis), sub_card_doc_cid: b64(doc) }, bind);
      expect(await tryCall('registerSubCard', [sub, a.card, Array.from(a.genesis), Array.from(doc), press, reg.payload, reg.sig, [], Array(64).fill(0)])).toBe(E49);

      const dereg = await sign('deregister_sub_card', { sub_card_address: b64h(liveSub) }, bind);
      expect(await tryCall('deregisterSubCard', [liveSub, press, dereg.payload, dereg.sig, [1, 2, 3], [1, 2, 3]])).toBe(E49);
    }
    // SetPolicyAddress and RemovePolicyAddress need a registered domain: see the DNS block below.
  }, 300_000);

  it('RegisterAddressForward: a holder payload for another chain or registry cannot be co-signed into a forward (E-49)', async () => {
    const [oldCard, newCard] = [await registerFresh('fwd-bind-old'), await registerFresh('fwd-bind-new')];
    const forward = (bind: Record<string, unknown>) => {
      const body: Record<string, unknown> = {
        op: 'register_address_forward', old_address: b64h(oldCard.card), new_address: b64h(newCard.card), ...deployment(), ...bind,
        nonce: b64(randomBytes(32)), valid_until: 4_000_000_000,
      };
      for (const k of Object.keys(body)) if (body[k] === undefined) delete body[k];
      const payload = Uint8Array.from(enc.encode(canonicalize(body)));
      const sig = Array.from(p256.sign(keccak_256(payload), pressKey, { lowS: true, prehash: false }).toCompactRawBytes());
      return [oldCard.card, newCard.card, press, Array.from(payload), [1, 2, 3], sig] as const;
    };
    expect(await tryCall('registerAddressForward', forward({ chain_id: chainId + 1 }))).toBe(E49);
    expect(await tryCall('registerAddressForward', forward({ registry: b64h(logic) }))).toBe(E49);
    expect(await tryCall('registerAddressForward', forward({ chain_id: undefined }))).toBe(E49);
    expect(await tryCall('registerAddressForward', forward({ registry: undefined }))).toBe(E49);
    expect(await tryCall('registerAddressForward', forward({}))).toBeUndefined();
  }, 240_000);

  describe('DNS operations and the admin payload (own domain, own admin key)', () => {
    const adminKey = p256.utils.randomPrivateKey();
    const domain = `write-gate-${randomBytes(4).toString('hex')}.test`;
    let admin: { card: Hex; genesis: Uint8Array };

    beforeAll(async () => {
      admin = await registerFresh('dns-admin');
      const dns = { rpcUrl: ARBITRUM_RPC_URL, logicAddress: logic, storageAddress: storage, governanceKeypair: deploymentKeypair, contractsScriptsDir: join(REPO_ROOT, 'contracts/scripts') };
      // Other suites set their own DNS governance policy the same way; the last one before RegisterDomain wins.
      await ensureDnsGovernancePolicy({ ...dns, policyAddress: policy });
      await registerDomain({ ...dns, domain, adminCardAddress: admin.card, adminSecp256r1PrivateKey: adminKey });
    }, 300_000);

    const lookup = (path: string) => publicClient.readContract({ address: logic, abi: LOGIC_ABI, functionName: 'lookupPolicyAddress', args: [utf8(domain), utf8(path)] });

    it('SetPolicyAddress: domain, path and every address are the signed ones', async () => {
      const target = await registerFresh('dns-target');
      const other = await registerFresh('dns-other-target');
      const { payload, sig } = await sign('set_policy_address', {
        domain, path: '/members', policy_card_address: b64h(target.card), admin_card_address: b64h(admin.card), sub_card_address: b64h(ZERO32),
      });
      const args = (o: { domain?: string; path?: string; target?: Hex }) =>
        [utf8(o.domain ?? domain), utf8(o.path ?? '/members'), o.target ?? target.card, admin.card, ZERO32, press, payload, sig] as const;
      const seq = await nextSequence();

      expect(await tryCall('setPolicyAddress', args({ path: '/other' }))).toBe(E49); // another path
      expect(await tryCall('setPolicyAddress', args({ path: '/members/' }))).toBe(E49); // trailing slash
      expect(await tryCall('setPolicyAddress', args({ path: '/MEMBERS' }))).toBe(E49); // case
      expect(await tryCall('setPolicyAddress', args({ target: other.card }))).toBe(E49); // another policy card
      expect(await nextSequence()).toBe(seq);

      await send('setPolicyAddress', args({}));
      expect((await lookup('/members')).toLowerCase()).toBe(target.card.toLowerCase());
      expect(await nextSequence()).toBe(seq + 1);
    }, 240_000);

    it('SetPolicyAddress and RemovePolicyAddress refuse a payload for another chain or registry (§6.0, E-49)', async () => {
      const target = await registerFresh('dns-deploy-target');
      const path = '/deploy-bind';
      const set = (bind: Record<string, unknown> = {}) =>
        sign('set_policy_address', { domain, path, policy_card_address: b64h(target.card), admin_card_address: b64h(admin.card), sub_card_address: b64h(ZERO32) }, bind);
      const setArgs = (p: { payload: unknown; sig: unknown }) => [utf8(domain), utf8(path), target.card, admin.card, ZERO32, press, p.payload, p.sig] as const;
      for (const bind of [{ chain_id: chainId + 1 }, { registry: b64h(logic) }]) {
        expect(await tryCall('setPolicyAddress', setArgs(await set(bind)))).toBe(E49);
      }
      await send('setPolicyAddress', setArgs(await set()));
      for (const bind of [{ chain_id: chainId + 1 }, { registry: b64h(logic) }]) {
        const rem = await sign('remove_policy_address', { domain, path, card_address: b64h(admin.card) }, bind);
        expect(await tryCall('removePolicyAddress', [utf8(domain), utf8(path), admin.card, press, rem.payload, rem.sig, [], []])).toBe(E49);
      }
    }, 300_000);

    it('RemovePolicyAddress (press path): the signed domain, path and card are the only ones removed', async () => {
      const target = await registerFresh('dns-rm-target');
      for (const path of ['/a', '/b']) {
        const { payload, sig } = await sign('set_policy_address', {
          domain, path, policy_card_address: b64h(target.card), admin_card_address: b64h(admin.card), sub_card_address: b64h(ZERO32),
        });
        await send('setPolicyAddress', [utf8(domain), utf8(path), target.card, admin.card, ZERO32, press, payload, sig]);
      }
      const { payload, sig } = await sign('remove_policy_address', { domain, path: '/a', card_address: b64h(admin.card) });
      const args = (path: string, card: Hex) => [utf8(domain), utf8(path), card, press, payload, sig, [], []] as const;
      const seq = await nextSequence();

      expect(await tryCall('removePolicyAddress', args('/b', admin.card))).toBe(E49); // another existing entry
      expect(await tryCall('removePolicyAddress', args('/a', target.card))).toBe(E49); // another authorizing card
      expect(await nextSequence()).toBe(seq);

      await send('removePolicyAddress', args('/a', admin.card));
      expect(await lookup('/a')).toBe(ZERO32);
      expect((await lookup('/b')).toLowerCase()).toBe(target.card.toLowerCase());
    }, 300_000);

    it('RegisterSubCard (DNS admin primary): an admin authorization for sub-card X cannot register Y, another document or another primary (E-47)', async () => {
      const sub = bytes32();
      const doc = cid('admin-doc');
      const adminPayload = (o: { op?: string; sub?: Hex; primary?: Hex; doc?: Uint8Array; bind?: Record<string, unknown> }) => {
        const body: Record<string, unknown> = {
          op: o.op ?? 'admin_authorize_sub_card', sub_card_address: b64h(o.sub ?? sub), primary_card_address: b64h(o.primary ?? admin.card),
          sub_card_doc_cid: b64(o.doc ?? doc), ...deployment(), ...o.bind, timestamp: new Date().toISOString(),
        };
        for (const k of Object.keys(body)) if (body[k] === undefined) delete body[k];
        const bytes = enc.encode(canonicalize(body));
        const signature = p256.sign(keccak_256(bytes), adminKey, { lowS: true, prehash: false }).toCompactRawBytes();
        return { payload: Array.from(bytes), sig: Array.from(signature) };
      };
      const pressPayload = (subAddr: Hex, docCid: Uint8Array) =>
        sign('register_sub_card', { sub_card_address: b64h(subAddr), primary_card_address: b64h(admin.card), registration_log_head: b64(admin.genesis), sub_card_doc_cid: b64(docCid) });
      const call = async (subAddr: Hex, docCid: Uint8Array, a: { payload: number[]; sig: number[] }, fn: 'tryCall' | 'send' = 'tryCall') => {
        const { payload, sig } = await pressPayload(subAddr, docCid);
        const args = [subAddr, admin.card, Array.from(admin.genesis), Array.from(docCid), press, payload, sig, a.payload, a.sig] as const;
        return fn === 'send' ? send('registerSubCard', args) : tryCall('registerSubCard', args);
      };

      const forX = adminPayload({});
      const seq = await nextSequence();
      // The admin authorized X; the submitter (a compromised press) asks for Y with a perfectly valid signature.
      expect(await call(bytes32(), doc, forX)).toBe(E47);
      expect(await call(sub, cid('other-doc'), forX)).toBe(E47); // same sub-card, another document
      // An authorization written for a different primary card, or as a different operation.
      expect(await call(sub, doc, adminPayload({ primary: bytes32() }))).toBe(E47);
      expect(await call(sub, doc, adminPayload({ op: 'register_sub_card' }))).toBe(E47);
      // §6.0: an authorization signed for another chain or another registry (the logic contract's address is
      // not the registry) or without either field authorizes nothing here, even with every other field right.
      expect(await call(sub, doc, adminPayload({ bind: { chain_id: chainId + 1 } }))).toBe(E47);
      expect(await call(sub, doc, adminPayload({ bind: { chain_id: 421614 === chainId ? 42161 : 421614 } }))).toBe(E47);
      expect(await call(sub, doc, adminPayload({ bind: { registry: b64h(logic) } }))).toBe(E47);
      expect(await call(sub, doc, adminPayload({ bind: { registry: b64h(bytes32()) } }))).toBe(E47);
      expect(await call(sub, doc, adminPayload({ bind: { chain_id: undefined } }))).toBe(E47);
      expect(await call(sub, doc, adminPayload({ bind: { registry: undefined } }))).toBe(E47);
      // No admin payload at all for a DNS admin primary.
      expect(await call(sub, doc, { payload: [], sig: Array(64).fill(0) })).toBe(E47);
      // The admin's own signature over bytes the attacker edited does not verify.
      const edited = adminPayload({});
      const at = edited.payload.length - 3;
      edited.payload[at] = (edited.payload[at] ?? 0) ^ 1;
      expect(await call(sub, doc, edited)).toBe(E47);
      expect(await nextSequence()).toBe(seq);

      await call(sub, doc, forX, 'send');
      expect(await nextSequence()).toBe(seq + 1);
    }, 300_000);
  });

  it('front-running: a relayed signature with substituted calldata reverts on-chain with E-49, consumes no sequence, and the honest transaction still lands', async () => {
    const attacker = privateKeyToAccount(toHex(randomBytes(32)));
    const attackerClient = createWalletClient({ account: attacker, chain: arbitrumSepolia, transport: http(ARBITRUM_RPC_URL) });
    const fund = await walletClient.sendTransaction({ account: walletClient.account!, chain: arbitrumSepolia, to: attacker.address, value: 10n ** 16n });
    await publicClient.waitForTransactionReceipt({ hash: fund, timeout: 120_000 });

    const honestCard = bytes32();
    const evilCard = bytes32();
    const genesis = cid('front-run');
    const { payload, sig } = await sign('register_card', { card_address: b64h(honestCard), initial_log_cid: b64(genesis), policy_address: b64h(policy) });
    const seq = await nextSequence();

    // The attacker saw the payload and signature in the mempool and submits them first, for a card of their choice.
    // A fixed gas limit lets the reverting transaction be mined instead of failing at estimation.
    const attack = async (card: Hex, g: Uint8Array) => {
      const data = encodeFunctionData({ abi: LOGIC_ABI, functionName: 'registerCard', args: [card, Array.from(g), policy, press, payload, sig] });
      const hash = await attackerClient.sendTransaction({ to: logic, data, gas: 8_000_000n });
      return publicClient.waitForTransactionReceipt({ hash, timeout: 120_000 });
    };
    expect((await attack(evilCard, genesis)).status).toBe('reverted'); // another card, same CID
    expect((await attack(honestCard, cid('junk'))).status).toBe('reverted'); // the signed card, another CID
    expect(await tryCall('registerCard', [evilCard, Array.from(genesis), policy, press, payload, sig])).toBe(E49);

    // Nothing was written and the press's sequence number is still unspent.
    expect(await nextSequence()).toBe(seq);
    const evil = (await publicClient.readContract({ address: storage, abi: STORAGE_ABI, functionName: 'getCardEntry', args: [evilCard] })) as { exists: boolean };
    expect(evil.exists).toBe(false);

    // The honest transaction, same signature and payload, now succeeds, and a relay by the attacker of the honest calldata is harmless.
    expect((await attack(honestCard, genesis)).status).toBe('success');
    expect(await head(honestCard)).toBe(Buffer.from(genesis).toString());
    expect(await nextSequence()).toBe(seq + 1);
  }, 300_000);
});
