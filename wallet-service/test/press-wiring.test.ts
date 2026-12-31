// SPDX-License-Identifier: Apache-2.0
// Step 6.2 follow-up: the press ports are wired at startup. A card_migration needs a card key resolver (src/federation/binding.ts); nothing set one
// outside tests, so the real service refused every migration. These tests pin the wiring and its fail-closed behaviour.
import { describe, it, expect, beforeEach, vi } from 'vitest';
import { wirePressPorts, resetPressWiring } from '../src/press/wiring.js';
import { getPressReaders, resetPressReaders } from '../src/press/readers.js';
import { parsePressPins } from '../src/config.js';
import { verifyAnnouncementEnvelope, type AnnouncementEnvelope } from '../src/federation/binding.js';

const b64u = (b: Uint8Array) => Buffer.from(b).toString('base64url');
const PINS = { net: 'mcp-test-net', id: 'press-alpha-1', cert: new Uint8Array(32).fill(1), attest: new Uint8Array(32).fill(2) };
const cfg = (over: Record<string, unknown> = {}) => ({ PRESS_URL: 'http://press.invalid', PRESS_PINS: PINS, ...over }) as never;
const log = () => ({ info: vi.fn<(m: string) => void>(), error: vi.fn<(m: string) => void>() });

/** A migration whose wallet_service signature is valid is not needed: only the resolver gate is under test, so a structurally complete envelope is refused for the signature first unless the resolver gate is reached. */
const unsigned = { payload: { type: 'card_migration', card_hash: 'ab'.repeat(32), wallet_service_id: '0x00', endpoint: 'x', timestamp: '', nonce: '' }, signatures: [] } as unknown as AnnouncementEnvelope;

beforeEach(() => { resetPressReaders(); resetPressWiring(); });

describe('wirePressPorts (startup)', () => {
  it('wires a card key resolver when PRESS_URL and the pinned press keys are set', () => {
    const l = log();
    const r = wirePressPorts(cfg(), { log: l });
    expect(r).toEqual({ wired: true });
    const readers = getPressReaders(cfg());
    expect(readers?.cardKeys).toBeDefined();
    expect(typeof readers?.cardKeys?.signingKey).toBe('function');
    expect(l.info).toHaveBeenCalledWith(expect.stringMatching(/card migrations are accepted/i));
    expect(l.error).not.toHaveBeenCalled();
  });

  it('fails closed with a clear log when PRESS_URL is not set: no resolver, migrations are refused', async () => {
    const l = log();
    const r = wirePressPorts(cfg({ PRESS_URL: undefined }), { log: l });
    expect(r).toMatchObject({ wired: false, reason: 'PRESS_URL_NOT_SET' });
    expect(l.error).toHaveBeenCalledWith(expect.stringMatching(/PRESS_URL is not set.*card migrations are refused/i));
    expect(getPressReaders(cfg({ PRESS_URL: undefined }))).toBeNull();
    expect(getPressReaders(cfg({ PRESS_URL: undefined }))?.cardKeys).toBeUndefined();
    expect(await verifyAnnouncementEnvelope(unsigned, undefined)).toMatchObject({ ok: false });
  });

  it('fails closed when PRESS_URL is set but the governance-pinned press keys are not', () => {
    const l = log();
    const r = wirePressPorts(cfg({ PRESS_PINS: undefined }), { log: l });
    expect(r).toMatchObject({ wired: false, reason: 'PRESS_PINS_NOT_SET' });
    expect(l.error).toHaveBeenCalledWith(expect.stringMatching(/PRESS_ID.*PRESS_CERT_KEY.*PRESS_ATTEST_KEY.*card migrations are refused/is));
    // the readers still exist (registry reads work) but carry no resolver, so binding.ts refuses a migration
    expect(getPressReaders(cfg({ PRESS_PINS: undefined }))?.cardKeys).toBeUndefined();
  });

  it('is idempotent: a second call keeps the same resolver', () => {
    wirePressPorts(cfg(), { log: log() });
    const first = getPressReaders(cfg())!.cardKeys;
    expect(wirePressPorts(cfg(), { log: log() })).toEqual({ wired: true });
    expect(getPressReaders(cfg())!.cardKeys).toBe(first);
  });

  it('a wired resolver whose press is unreachable gives no key (the migration is then refused, never accepted)', async () => {
    wirePressPorts(cfg(), { log: log(), fetch: (async () => { throw new Error('down'); }) as never });
    expect(await getPressReaders(cfg())!.cardKeys!.signingKey('ab'.repeat(32), undefined, { scid: 'x' })).toBeNull();
  });
});

describe('PRESS_ID, PRESS_NET, PRESS_CERT_KEY, PRESS_ATTEST_KEY (pinned press keys)', () => {
  const env = { PRESS_NET: 'n', PRESS_ID: 'p', PRESS_CERT_KEY: b64u(PINS.cert), PRESS_ATTEST_KEY: b64u(PINS.attest) };
  it('all four set: parsed; none set: undefined; some set: startup error naming what is missing', () => {
    expect(parsePressPins(env)).toEqual({ net: 'n', id: 'p', cert: PINS.cert, attest: PINS.attest });
    expect(parsePressPins({})).toBeUndefined();
    expect(() => parsePressPins({ ...env, PRESS_ATTEST_KEY: undefined })).toThrow(/PRESS_ATTEST_KEY/);
    expect(() => parsePressPins({ ...env, PRESS_CERT_KEY: '!!not base64url!!' })).toThrow(/PRESS_CERT_KEY/);
  });
});
