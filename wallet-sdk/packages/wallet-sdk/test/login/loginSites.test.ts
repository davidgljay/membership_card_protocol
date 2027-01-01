// The committee-signed login-site list (login-requester-binding.md, option A): fetch the governance record chain and
// the login list, verify with the card-verifier's governance code (press-core rules: 2-of-3 committee on each record, the
// record's login-site key on the list, holder receipts, expiry), and fail closed. Fixtures are press-service's govworld.
import { describe, it, expect, vi } from 'vitest';
import {
  DAY_MS, sigKeygen, signLoginList, signListWitness, loginListHash, recordHash, type GovRecord, type LoginList,
} from '../../../../../press-core/src/index.js';
import { genesis, nextRecord, pressEntry, committee, loginKey } from '../../../../../press-service/test/govworld.js';
import { governanceView, usableLoginSites } from '../../../../../card-verifier/src/governance.js';
import { createLoginSitesProvider, createHttpLoginSitesSource, type LoginSitesSource } from '../../src/login/loginSites.js';

const kit = { governanceView, usableLoginSites } as never;
const holder = sigKeygen();
const NOW = Date.parse('2027-01-01T12:00:00Z');
const press = sigKeygen();
const pressA = pressEntry('press-a', { cert: press.publicKey, attest: press.publicKey });
const ORIGIN = 'https://login.forum.example';
const DID = 'forumServerDid01';
const KEY = 'c2VydmVyLWtleS1ib2d1cw';
const SITE = { origin: ORIGIN, added_at: '2026-12-01T00:00:00Z', requester_did: DID, requester_pubkey: KEY };

const rec1 = genesis({ presses: [pressA], holderPk: holder.publicKey, notBefore: NOW - 10 * DAY_MS, days: 90 });
const list = (over: Partial<Omit<LoginList, 'signature'>> = {}, sk = loginKey.secretKey, rec: GovRecord = rec1): LoginList =>
  signLoginList({ v: 1, net: rec.net, list_version: 2, gov_version: rec.version, prev: null, sites: [SITE], expires_at: new Date(NOW + 20 * DAY_MS).toISOString().replace('.000Z', 'Z'), ...over }, sk);
const receipt = (l: LoginList, seenAt = NOW - 2 * DAY_MS) => signListWitness(l.net, 'login', l.list_version, loginListHash(l), seenAt, holder.secretKey);

function source(over: { chain?: unknown[]; current?: unknown; history?: unknown[]; reachable?: boolean } = {}): LoginSitesSource & { fetchGovernance: ReturnType<typeof vi.fn>; fetchLoginLists: ReturnType<typeof vi.fn> } {
  const l = list();
  return {
    fetchGovernance: vi.fn(async () => ({ chain: over.chain ?? [{ record: rec1, witness: [] }] })),
    fetchLoginLists: vi.fn(async () => ({ current: over.current ?? { list: l, witness: receipt(l) }, history: over.history ?? [], holderReachable: over.reachable ?? true })),
  } as never;
}
const make = (src: LoginSitesSource, extra: Record<string, unknown> = {}) =>
  createLoginSitesProvider({ kit, genesisHash: recordHash(rec1), builtInThrough: 1, source: src, now: () => new Date(NOW), ...extra } as never);

describe('createLoginSitesProvider: the verified list, by origin', () => {
  it('a listed site with a seen-for-24-hours receipt yields its {origin, requester_did, requester_pubkey} entry', async () => {
    expect(await make(source())(ORIGIN)).toEqual([{ origin: ORIGIN, requester_did: DID, requester_pubkey: KEY }]);
  });
  it('another origin gets no entry', async () => {
    expect(await make(source())('https://other.example')).toEqual([]);
  });
  it('a site without requester_did and requester_pubkey cannot bind a request and is dropped', async () => {
    const l = list({ sites: [{ origin: ORIGIN, added_at: '2026-12-01T00:00:00Z' }] });
    expect(await make(source({ current: { list: l, witness: receipt(l) } }))(ORIGIN)).toEqual([]);
  });
  it('the unchanged-origin list applies across a record renewal signed by 2 of 3 committee members', async () => {
    const r2 = nextRecord(rec1, { not_before: new Date(NOW - DAY_MS).toISOString().replace('.000Z', 'Z'), expires_at: new Date(NOW + 89 * DAY_MS).toISOString().replace('.000Z', 'Z') });
    const l = list({ gov_version: 2 }, loginKey.secretKey, r2);
    expect(await make(source({ chain: [{ record: rec1, witness: [] }, { record: r2, witness: [] }], current: { list: l, witness: receipt(l) } }))(ORIGIN)).toHaveLength(1);
  });
});

describe('fails closed: no entries, and the cause goes to onError', () => {
  const closed = async (src: LoginSitesSource, extra: Record<string, unknown> = {}) => {
    const errors: unknown[] = [];
    const out = await make(src, { onError: (e: unknown) => errors.push(e), ...extra })(ORIGIN);
    return { out, errors };
  };
  it('a record signed by only one committee member is refused', async () => {
    const bad = nextRecord(rec1, { not_before: new Date(NOW - DAY_MS).toISOString().replace('.000Z', 'Z'), expires_at: new Date(NOW + 80 * DAY_MS).toISOString().replace('.000Z', 'Z') }, committee.slice(0, 1));
    const r = await closed(source({ chain: [{ record: rec1, witness: [] }, { record: bad, witness: [] }] }));
    expect(r.out).toEqual([]);
    expect(String((r.errors[0] as Error).message)).toContain('GOV_TOO_FEW_SIGNATURES');
  });
  it('a record signed by a key outside the committee is refused', async () => {
    const stranger = { key_id: committee[0]!.key_id, secretKey: sigKeygen().secretKey };
    const bad = nextRecord(rec1, { not_before: new Date(NOW - DAY_MS).toISOString().replace('.000Z', 'Z') }, [stranger, { key_id: committee[1]!.key_id, secretKey: sigKeygen().secretKey }]);
    expect((await closed(source({ chain: [{ record: rec1, witness: [] }, { record: bad, witness: [] }] }))).out).toEqual([]);
  });
  it('a chain that does not start at the built-in genesis hash is refused', async () => {
    const other = genesis({ presses: [pressA], holderPk: holder.publicKey, notBefore: NOW - 10 * DAY_MS, days: 90, over: { protocol_version: 'other' } });
    const r = await closed(source({ chain: [{ record: other, witness: [] }] }));
    expect(r.out).toEqual([]);
    expect(String((r.errors[0] as Error).message)).toContain('GOV_GENESIS_MISMATCH');
  });
  it('a list not signed by the record\'s login-site key is refused', async () => {
    const l = list({}, sigKeygen().secretKey);
    const r = await closed(source({ current: { list: l, witness: receipt(l) } }));
    expect(r.out).toEqual([]);
    expect(String((r.errors[0] as Error).message)).toContain('LIST_SIGNATURE');
  });
  it('an expired list is refused', async () => {
    const l = list({ expires_at: new Date(NOW - 1000).toISOString().replace('.000Z', 'Z') });
    const r = await closed(source({ current: { list: l, witness: receipt(l) } }));
    expect(r.out).toEqual([]);
    expect(String((r.errors[0] as Error).message)).toContain('LIST_EXPIRED');
  });
  it('an expired governance record adds no login site (trust-adding use after expiry)', async () => {
    const r = await closed(source(), { now: () => new Date(NOW + 100 * DAY_MS) });
    expect(r.out).toEqual([]);
    expect(String((r.errors[0] as Error).message)).toContain('governance_expired');
  });
  it('a site the holder saw less than 24 hours ago is not usable yet', async () => {
    const l = list();
    const r = await closed(source({ current: { list: l, witness: receipt(l, NOW - 3_600_000) } }));
    expect(r.out).toEqual([]);
  });
  it('a site with no holder receipt at all is not usable', async () => {
    const l = list();
    expect((await closed(source({ current: { list: l, witness: null } }))).out).toEqual([]);
  });
  it('a receipt not signed by the holder named in the record is not counted', async () => {
    const l = list();
    const forged = signListWitness(l.net, 'login', 2, loginListHash(l), NOW - 5 * DAY_MS, sigKeygen().secretKey);
    expect((await closed(source({ current: { list: l, witness: forged } }))).out).toEqual([]);
  });
  it('a failing source (network down) returns no entries and reports the error', async () => {
    const src = source();
    src.fetchGovernance.mockRejectedValueOnce(new Error('offline'));
    const r = await closed(src);
    expect(r.out).toEqual([]);
    expect(String((r.errors[0] as Error).message)).toContain('offline');
  });
  it('malformed source output returns no entries', async () => {
    const src = source();
    src.fetchLoginLists.mockResolvedValueOnce({ nonsense: true } as never);
    expect((await closed(src)).out).toEqual([]);
  });
});

describe('the record chain from the wallet\'s clock', () => {
  it('a record adding trust waits its delay: a login-site key swap in an unwitnessed record is not used before 21 days from first sight', async () => {
    const newKey = sigKeygen();
    const nb = new Date(NOW - DAY_MS).toISOString().replace('.000Z', 'Z');
    const r2 = nextRecord(rec1, { not_before: nb, login_sites: { ...rec1.login_sites, key: { alg: 'ML-DSA-44', public_key: Buffer.from(newKey.publicKey).toString('base64url') } } });
    const l = list({ gov_version: 2 }, newKey.secretKey, r2);
    const out = await make(source({ chain: [{ record: rec1, witness: [] }, { record: r2, witness: [] }], current: { list: l, witness: receipt(l) } }), { onError: () => undefined })(ORIGIN);
    expect(out).toEqual([]); // record 2 is still pending: the active record's login-site key (the old one) does not verify a list signed by the new key
  });
});

describe('caching', () => {
  it('fetches once within the ttl and verifies on every call', async () => {
    const src = source();
    const p = make(src, { ttlMs: 60_000 });
    await p(ORIGIN);
    await p(ORIGIN);
    expect(src.fetchGovernance).toHaveBeenCalledTimes(1);
  });
});

describe('createHttpLoginSitesSource', () => {
  it('reads GET /v1/governance for the chain and the list URL for the lists, through the supplied fetchJson', async () => {
    const l = list();
    const fetchJson = vi.fn(async (url: string) =>
      url === 'https://press.example/v1/governance' ? { chain: [{ record: rec1, witness: [] }], adopted: 1 } : { current: { list: l, witness: receipt(l) }, history: [] });
    const src = createHttpLoginSitesSource({ pressUrl: 'https://press.example/', listUrl: 'https://holder.example/v1/login-list', fetchJson });
    expect(await make(src)(ORIGIN)).toHaveLength(1);
    expect(fetchJson.mock.calls.map((c) => c[0])).toEqual(['https://press.example/v1/governance', 'https://holder.example/v1/login-list']);
  });
});
