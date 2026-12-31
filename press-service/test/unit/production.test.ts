// SPDX-License-Identifier: Apache-2.0
// C7, C8 (code review): the production press refuses the public test keys and refuses to serve without governance, an outside clock, a backup and a timer.
import { describe, it, expect } from 'vitest';
import { randomBytes, hex, sigKeygen } from '../../../press-core/src/index.js';
import { NodePress } from '../../adapters/node.js';
import { SEEDS } from '../world.js';
import { genesis } from '../govworld.js';
import { readFileSync } from 'node:fs';

const real = () => ({ ...SEEDS, PRESS_ID: 'press-real', NET: 'mcp-net', PRESS_CERT_SEED: hex(randomBytes(32)), PRESS_ATTEST_SEED: hex(randomBytes(32)), PRESS_SEAL_SEED: hex(randomBytes(32)), PRESS_STORAGE_KEY: hex(randomBytes(32)) });
const code = (r: unknown) => (r as { ok: boolean; code?: string }).ok ? 'OK' : (r as { code: string }).code;
const G = () => genesis({ presses: [], holderPk: sigKeygen().publicKey });
const shipper = { ship: async () => true };

describe('C7: no public test keys outside tests', () => {
  it('a production press built from the repeated-byte test seeds throws, for each seed', () => {
    expect(() => new NodePress(SEEDS)).toThrow(/PUBLIC_TEST_SEED/);
    for (const k of ['PRESS_CERT_SEED', 'PRESS_ATTEST_SEED', 'PRESS_SEAL_SEED', 'PRESS_STORAGE_KEY'] as const) expect(() => new NodePress({ ...real(), [k]: '0a'.repeat(32) })).toThrow(/PUBLIC_TEST_SEED/);
  });
  it('the deployable wrangler config holds no seed and no test net', () => {
    const text = readFileSync(new URL('../../wrangler.jsonc', import.meta.url), 'utf8');
    expect(text).not.toMatch(/SEED|STORAGE_KEY|0a0a0a|mcp-test-net/);
  });
});

describe('C8: a production press serves only with its safety controls', () => {
  const all = () => ({ genesis: G(), outside: () => [Date.now()], backup: shipper, tickMs: 3_600_000 });
  it('without genesis, an outside clock, a backup or a timer every call except the public keys answers PRESS_NOT_CONFIGURED', async () => {
    for (const drop of ['genesis', 'outside', 'backup', 'tickMs'] as const) {
      const ctl = all(); delete (ctl as Record<string, unknown>)[drop]; if (drop === 'tickMs') (ctl as Record<string, unknown>).tickMs = 0;
      const p = new NodePress(real(), ':memory:', undefined, undefined, undefined, false, ctl);
      try {
        expect(code(await p.getStatus({ cards: [] })), drop).toBe('PRESS_NOT_CONFIGURED');
        expect(code(await p.submitUpdate({} as never)), drop).toBe('PRESS_NOT_CONFIGURED');
        expect(p.publicKeys().press).toBe('press-real');
        expect(p.configGaps().length).toBe(1);
      } finally { p.stop(); }
    }
  });
  it('with all four it serves, and the timer is running', async () => {
    const p = new NodePress(real(), ':memory:', undefined, undefined, undefined, false, all());
    try { expect(code(await p.getStatus({ cards: [] }))).toBe('OK'); expect(p.configGaps()).toEqual([]); } finally { p.stop(); }
  });
});
