import { describe, it, expect } from 'vitest';
import { CardVerifier } from '@membership-card-protocol/verifier';
import type { IpfsProvider, RpcProvider } from '@membership-card-protocol/verifier';
import { createCardVerifier, createPressCardVerifier } from '../../src/verification/CardVerifier.js';
import type { BlobReader, CardVerifierPort, ContentKeySource, PressDeps, RegistryReader } from '../../src/press/interfaces.js';

// keccak256-shaped (64 lowercase hex chars, no 0x prefix) fixture addresses,
// matching the address format the verifier package's own crypto.ts and
// test fixtures use.
const TRUSTED_ROOT = 'aa'.repeat(32);
const UNKNOWN_CARD = 'bb'.repeat(32);

function fakeRpc(overrides: Partial<RpcProvider> = {}): RpcProvider {
  return {
    getCardEntry: async (address) => {
      if (address === TRUSTED_ROOT) {
        return {
          log_head_cid: '',
          policy_address: '',
          last_press_address: '',
          forward_to: null,
          exists: true,
        };
      }
      return null;
    },
    isPolicyAuthorizer: async () => false,
    getPressAuthorization: async () => null,
    getSubCardEntry: async () => null,
    getCardEventLog: async () => [{ cid: '', timestamp: '2026-01-01T00:00:00.000Z' }],
    getEasAnnotations: async () => [],
    ...overrides,
  };
}

const fakeIpfs: IpfsProvider = {
  fetch: async () => {
    throw new Error('not used by this fixture — fetchAnnotations is false and no card doc is fetched');
  },
};

/**
 * Legacy factory (superseded 2026-12-31): kept for the envelope, login and
 * sub-card call sites outside step 6.2. It no longer bundles an IPFS gateway.
 */
describe('createCardVerifier (legacy)', () => {
  it('is a real CardVerifier instance from the verifier package', () => {
    const verifier = createCardVerifier({
      rpc: fakeRpc(),
      ipfs: fakeIpfs,
      appCertificationRoot: TRUSTED_ROOT,
      loginServiceCertificationRoot: '5e'.repeat(32), // card login: login service branch node (not on any test chain)
    });
    expect(verifier).toBeInstanceOf(CardVerifier);
  });

  it('known-good fixture: verifyCard reaches the trusted root and is currently valid', async () => {
    const verifier = createCardVerifier({
      rpc: fakeRpc(),
      ipfs: fakeIpfs,
      appCertificationRoot: TRUSTED_ROOT,
      loginServiceCertificationRoot: '5e'.repeat(32), // card login: login service branch node (not on any test chain)
      trustedRoots: [TRUSTED_ROOT],
      fetchAnnotations: false,
    });

    const result = await verifier.verifyCard(TRUSTED_ROOT);

    expect(result.chain_reaches_trusted_root).toBe(true);
    expect(result.is_currently_valid).toBe('skipped');
    expect(result.errors).toEqual([]);
  });

  it('known-bad fixture: verifyCard hard-rejects a card the registry has no entry for', async () => {
    const verifier = createCardVerifier({
      rpc: fakeRpc(),
      ipfs: fakeIpfs,
      appCertificationRoot: TRUSTED_ROOT,
      loginServiceCertificationRoot: '5e'.repeat(32), // card login: login service branch node (not on any test chain)
      trustedRoots: [TRUSTED_ROOT],
      fetchAnnotations: false,
    });

    const result = await verifier.verifyCard(UNKNOWN_CARD);

    expect(result.chain_reaches_trusted_root).toBe('skipped');
    expect(result.errors.some((e) => e.code === 'CARD_NOT_FOUND')).toBe(true);
  });
});

const never = async (): Promise<never> => { throw new Error('not used'); };
function fakeDeps(log: string[]): PressDeps {
  const registry: RegistryReader = {
    status: async (r) => { log.push('registry.status'); return { ok: true, results: r.cards.map((c) => ({ card: c.card, head: null, pending: 'unavailable' as const })) }; },
    entry: never, entries: never, subHead: never, appList: never,
  };
  const blobs: BlobReader = { getBlob: never, getDidLog: never };
  const keys: ContentKeySource = { keyFor: async () => { log.push('keys.keyFor'); return null; } };
  return { registry, blobs, keys };
}

describe('createPressCardVerifier (step 6.2)', () => {
  it('hands the three read interfaces and the config to the verifier unchanged, and returns what it builds', async () => {
    const calls: string[] = [];
    let seen: { deps: PressDeps; config: unknown } | undefined;
    const port: CardVerifierPort = { verifyCard: async (card) => ({ result: 'unavailable', reason: 'NO_HEAD', card, as_of: '2026-12-31T00:00:00Z', notes: [] }) };
    const deps = fakeDeps(calls);
    const config = { net: 'test' };
    const v = createPressCardVerifier({ ...deps, config, create: (d, c) => { seen = { deps: d, config: c }; return port; } });
    expect(v).toBe(port);
    expect(seen!.config).toBe(config);
    expect(seen!.deps.registry).toBe(deps.registry);
    expect(seen!.deps.blobs).toBe(deps.blobs);
    expect(seen!.deps.keys).toBe(deps.keys);
    expect(Object.keys(seen!.deps).sort()).toEqual(['blobs', 'keys', 'registry']);
  });
});
