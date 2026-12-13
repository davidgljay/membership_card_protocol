/**
 * registry_contract.md §6.0: every payload the press signs names the chain
 * (`chain_id`, a JSON number) and the registry (`registry`, the STORAGE
 * contract's 20-byte address, unpadded base64url). The contract refuses a
 * payload that doesn't with E-49, so a signature made for Sepolia or for an
 * abandoned deployment can't be replayed.
 *
 * The test drives the real registry client with viem's clients stubbed, and
 * reads the `press_sig_payload` bytes it hands to the contract.
 */
import { describe, it, expect, vi, beforeEach } from 'vitest';

const writes: { functionName: string; args: unknown[] }[] = [];

vi.mock('viem', async (importOriginal) => {
  const actual = await importOriginal<typeof import('viem')>();
  return {
    ...actual,
    createPublicClient: () => ({
      // A superset of every read the write paths make (press authorization, card entry, sub-card entry).
      readContract: async () => ({
        press_public_key: [], mldsa44_key_hash: '0x' + '00'.repeat(32), key_scheme: 0, active: true,
        next_sequence: 7n, authorized_at: 1n, revoked_at: 0n,
        log_head_cid: [1], policy_address: '0x' + '03'.repeat(32), last_press_address: '0x' + '00'.repeat(32),
        forward_to: '0x' + '00'.repeat(32), exists: true,
      }),
      waitForTransactionReceipt: async () => ({ status: 'success' }),
    }),
    createWalletClient: () => ({
      writeContract: async (req: { functionName: string; args: unknown[] }) => {
        writes.push({ functionName: req.functionName, args: req.args });
        return '0x' + 'ab'.repeat(32);
      },
    }),
  };
});

const { createRegistryClient, deploymentBinding } = await import('../../src/chain/registry.js');

const STORAGE = '0x9272a5123a3a773d67d909f774fb88e4b260ce82';
const LOGIC = '0xc6bf998e1c8dd989b296405af9c5d07cc833f938';
const b64url = (hex: string) => Buffer.from(hex.slice(2), 'hex').toString('base64url');

function config(overrides: Record<string, unknown> = {}) {
  return {
    PRESS_GAS_WALLET_PRIVATE_KEY: '0x' + '11'.repeat(32),
    PRESS_SECP256R1_PRIVATE_KEY: '0x' + '22'.repeat(32),
    EXPECTED_CHAIN_ID: 412346,
    ARBITRUM_RPC_URL: 'http://localhost:8547',
    ARBITRUM_LOGS_RPC_URL: 'http://localhost:8547',
    REGISTRY_CONTRACT_ADDRESS: LOGIC,
    STORAGE_CONTRACT_ADDRESS: STORAGE,
    ...overrides,
  } as never;
}

/** The signed payload of the first write, as JSON. */
function signedPayload(): Record<string, unknown> {
  const args = writes[0]!.args;
  const bytes = args.find((a) => Array.isArray(a) && a.length > 64 && a.every((n) => typeof n === 'number')) as number[];
  return JSON.parse(Buffer.from(bytes).toString('utf-8'));
}

describe('press payloads bind the chain and the storage contract (§6.0)', () => {
  beforeEach(() => { writes.length = 0; });

  it('deploymentBinding: a JSON number and the 20-byte storage address in unpadded base64url', () => {
    const b = deploymentBinding(421614, STORAGE as never);
    expect(b).toEqual({ chain_id: 421614, registry: b64url(STORAGE) });
    expect(typeof b.chain_id).toBe('number');
    expect(b.registry).not.toMatch(/[=+/]/);
    expect(Buffer.from(b.registry, 'base64url')).toHaveLength(20);
    expect(b.registry).not.toBe(b64url(LOGIC));
    expect(() => deploymentBinding(1, ('0x' + '00'.repeat(32)) as never)).toThrow(/20-byte/);
  });

  it('registerCard signs chain_id (EXPECTED_CHAIN_ID) and registry (the STORAGE contract, not the logic contract)', async () => {
    const client = createRegistryClient(config());
    await client.registerCard({ cardAddress: ('0x' + '01'.repeat(32)) as never, initialLogCid: new Uint8Array([1, 2, 3]), policyAddress: ('0x' + '02'.repeat(32)) as never });
    const p = signedPayload();
    expect(p['op']).toBe('register_card');
    expect(p['chain_id']).toBe(412346);
    expect(p['registry']).toBe(b64url(STORAGE));
    expect(p['registry']).not.toBe(b64url(LOGIC));
    expect(p['sequence']).toBe(7);
  });

  it('every write operation carries both fields, on whichever chain the press is configured for', async () => {
    const client = createRegistryClient(config({ EXPECTED_CHAIN_ID: 421614 }));
    const addr = ('0x' + '03'.repeat(32)) as never;
    await client.updateCardHead({ cardAddress: addr, prevLogCid: new Uint8Array([1]), newLogCid: new Uint8Array([2]) });
    await client.batchUpdateCardHeads({ policyAddress: addr, updates: [{ card_address: addr, prev_log_cid: new Uint8Array([1]), new_log_cid: new Uint8Array([2]) }] });
    await client.registerSubCard({ subCardAddress: addr, primaryCardAddress: addr, registrationLogHead: new Uint8Array([1]), subCardDocCid: new Uint8Array([2]) });
    expect(writes.map((w) => w.functionName)).toEqual(['updateCardHead', 'batchUpdateCardHeads', 'registerSubCard']);
    for (const w of writes) {
      const bytes = w.args.find((a) => Array.isArray(a) && a.length > 64 && a.every((n) => typeof n === 'number')) as number[];
      const p = JSON.parse(Buffer.from(bytes).toString('utf-8'));
      expect(p.chain_id, w.functionName).toBe(421614);
      expect(p.registry, w.functionName).toBe(b64url(STORAGE));
    }
  });
});
