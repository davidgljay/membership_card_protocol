import { describe, it, expect } from 'vitest';
import { readFileSync, existsSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import { getPressReaders, resetPressReaders, PRESS_NOT_CONFIGURED } from '../src/press/readers.js';

const root = join(__dirname, '..');
const strip = (s: string) => s.replace(/\/\*[\s\S]*?\*\//g, '').replace(/^\s*\/\/.*$/gm, '');
const code = (rel: string) => strip(readFileSync(join(root, rel), 'utf8'));

const CHANGED = [
  'src/auth/subcard-uuid-signature.ts',
  'src/auth/subcard-deregistration-signature.ts',
  'src/matrix/room-discovery.ts',
  'src/federation/binding.ts',
  'src/press/ids.ts',
  'src/press/readers.ts',
  'server/routes/matrix/discover-rooms.post.ts',
];

describe('wallet-service press adapters (matrix rows 271-274)', () => {
  it('computes no card id as keccak256(pubkey) in the adapted call sites', () => {
    for (const f of CHANGED) expect(code(f), f).not.toMatch(/keccak256?\([^)]*pub/i);
  });

  it('has no IPFS gateway or chain registry access in the adapted call sites', () => {
    for (const f of CHANGED) expect(code(f), f).not.toMatch(/ipfs|gateway|arbitrum|viem|ethers/i);
    expect(existsSync(join(root, 'src/chain/subcard-registry.ts'))).toBe(false);
    expect(existsSync(join(root, 'src/ipfs/fetch-subcard-document.ts'))).toBe(false);
    expect(code('src/config.ts')).not.toMatch(/ARBITRUM_RPC_URL|REGISTRY_CONTRACT_ADDRESS|IPFS_GATEWAY_URL/);
  });

  it('opens no plaintext proxy and no direct fetch in the adapters', () => {
    for (const f of CHANGED) expect(code(f), f).not.toMatch(/\bfetch\(/);
  });

  it('renames wallet routes named {card_hash} to {wallet_id}', () => {
    for (const dir of ['server/routes/accounts', 'server/routes/details', 'server/routes/cards']) {
      const names = readdirSync(join(root, dir));
      expect(names.filter((n) => n.includes('[card_hash]')), dir).toEqual([]);
    }
  });

  it('answers PRESS_NOT_CONFIGURED when no press readers are wired', () => {
    resetPressReaders();
    expect(getPressReaders({} as never)).toBeNull();
    expect(PRESS_NOT_CONFIGURED).toBe('PRESS_NOT_CONFIGURED');
  });
});

describe('press readers over HTTP (step 6.3)', () => {
  it('builds readers from PRESS_URL, shares them while the URL is the same, and keeps the ports set at startup', async () => {
    const { setPressPorts, resetPressReaders: reset } = await import('../src/press/readers.js');
    reset();
    expect(getPressReaders({ PRESS_URL: undefined } as never)).toBeNull();
    const a = getPressReaders({ PRESS_URL: 'http://press.invalid' } as never);
    expect(a).not.toBeNull();
    expect(getPressReaders({ PRESS_URL: 'http://press.invalid' } as never)).toBe(a);
    expect(a!.opener).toBeUndefined();
    const opener = { open: async () => ({ code: 'X' }) };
    setPressPorts({ opener });
    expect(getPressReaders({ PRESS_URL: 'http://press.invalid' } as never)!.opener).toBe(opener);
    expect(await getPressReaders({ PRESS_URL: 'http://press.invalid' } as never)!.keys.keyFor('a')).toBeNull();
    reset();
  });
  it('a press that cannot be reached answers a code, not an exception', async () => {
    const { HttpPress } = await import('../src/press/http-client.js');
    const dead = new HttpPress({ baseUrl: 'http://press.invalid', fetch: (async () => { throw new Error('down'); }) as never });
    expect(await dead.status({ cards: [{ card: 'ab'.repeat(32) }] })).toEqual({ ok: false, code: 'PRESS_UNREACHABLE' });
    expect(await dead.reportNonCompliance({})).toEqual({ ok: false });
  });
});
