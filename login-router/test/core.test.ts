// login_router.md — router logic (§3, §4, §5, §6, §7, §8). Browser behavior
// (forwarding, fragment removal, no network) is covered by test/e2e/.
import { describe, it, expect } from 'vitest';
import { ml_dsa44 } from '@noble/post-quantum/ml-dsa.js';
import { canonicalize } from '@membership-card-protocol/verifier';
import { readFileSync } from 'node:fs';
import {
  parseStorage,
  withoutDelisted,
  parseLoginFragment,
  decideLogin,
  parseRegisterFragment,
  validateToken,
  registerWallet,
  setDefault,
  removeWallet,
  addressLookupUrl,
  walletsForPlatform,
  listedWallets,
  needsHandoff,
  parseOfferFragment,
  decideOffer,
  type CertifiedWallet,
  type RouteOptions,
  type WalletRegistrationToken,
  type WalletRegistrationTokenBody,
} from '../src/core.js';

const ROUTER = 'https://router.example.com';
const NOW = new Date('2026-11-09T12:00:00Z');
const b64 = (u: Uint8Array) => Buffer.from(u).toString('base64url');
const kp = (b: number) => ml_dsa44.keygen(new Uint8Array(32).fill(b));
const W1 = kp(1);
const W2 = kp(2);
const ROGUE = kp(3);
const addr = (k: { publicKey: Uint8Array }) => b64(k.publicKey).slice(0, 8);

const certified: CertifiedWallet[] = [W1, W2].map((k, i) => ({
  app_card: addr(k), app_card_pubkey: b64(k.publicKey), name: `Wallet ${i + 1}`, handler_url: `https://w${i + 1}.example.net/login`, platforms: ['web'],
}));

function token(k: ReturnType<typeof kp>, over: Partial<WalletRegistrationTokenBody> = {}, signer = k): WalletRegistrationToken {
  const body: WalletRegistrationTokenBody = {
    app_card: addr(k), app_card_pubkey: b64(k.publicKey), expires_at: '2027-06-01T00:00:00Z', handler_url: `https://${addr(k)}.example.net/login`,
    issued_at: '2026-11-01T00:00:00Z', name: `Wallet ${addr(k)}`, router_origin: ROUTER, version: '1', ...over,
  };
  return { token: body, signature: b64(ml_dsa44.sign(canonicalize(body), signer.secretKey)) };
}
const fragmentFor = (t: WalletRegistrationToken, next?: string) =>
  '#' + new URLSearchParams({ token: b64(canonicalize(t)), ...(next ? { next } : {}) }).toString();
const REQ = 'https://forum.example.org/login/r/abc';

describe('§5 token validation (shared login-conformance vector + local cases)', () => {
  const vectors = JSON.parse(readFileSync(new URL('../../specs/login-conformance.json', import.meta.url), 'utf-8'));
  for (const c of vectors.signatures.filter((x: { kind: string }) => x.kind === 'WalletRegistrationToken')) {
    it(`${c.id}: ${c.description}`, () => {
      const list: CertifiedWallet[] = [{ app_card: c.object.token.app_card, app_card_pubkey: c.public_key, name: 'x', handler_url: 'https://x.example', platforms: ['web'] }];
      const r = validateToken(c.object, list, c.object.token.router_origin === 'https://router.example.com' ? 'https://router.example.com' : 'https://router.example.com', NOW);
      expect(r.ok).toBe(c.expected_valid);
    });
  }
  it('accepts a valid token from a certified wallet', () => expect(validateToken(token(W1), certified, ROUTER, NOW).ok).toBe(true));
  it.each([
    ['login_router §AC: wallet not on the certified list', () => token(ROGUE)],
    ['login_router §AC: wrong router_origin', () => token(W1, { router_origin: 'https://other-router.example.com' })],
    ['login_router §AC: expired', () => token(W1, { expires_at: '2026-11-01T00:00:00Z' })],
    ['login_router §AC: bad signature', () => token(W1, {}, ROGUE)],
    ['lifetime over one year', () => token(W1, { issued_at: '2025-01-01T00:00:00Z' })],
    ['handler_url with a fragment', () => token(W1, { handler_url: 'https://w.example.net/login#x' })],
    ['pubkey differs from the certified list', () => token(W1, { app_card_pubkey: b64(W2.publicKey) }, W2)],
  ])('rejects: %s', (_l, make) => expect(validateToken(make(), certified, ROUTER, NOW).ok).toBe(false));
});

describe('§4 /register — add-only', () => {
  it('login_router §AC: first registration becomes the default', () => {
    const s = registerWallet(parseStorage(null), token(W1).token, NOW);
    expect(s.default).toBe(addr(W1));
    expect(s.wallets).toHaveLength(1);
  });
  it('login_router §AC: a second wallet is added without replacing the default', () => {
    const s = registerWallet(registerWallet(parseStorage(null), token(W1).token, NOW), token(W2).token, NOW);
    expect(s.default).toBe(addr(W1));
    expect(s.wallets.map((w) => w.app_card)).toEqual([addr(W1), addr(W2)]);
  });
  it('re-registering updates details only with a newer token, and never moves the default', () => {
    const base = registerWallet(registerWallet(parseStorage(null), token(W1).token, NOW), token(W2).token, NOW);
    const older = registerWallet(base, token(W2, { name: 'Old name', issued_at: '2026-10-01T00:00:00Z' }).token, NOW);
    expect(older.wallets[1]!.name).toBe(`Wallet ${addr(W2)}`);
    const newer = registerWallet(base, token(W2, { name: 'New name', issued_at: '2026-11-05T00:00:00Z' }).token, NOW);
    expect(newer.wallets[1]!.name).toBe('New name');
    expect(newer.default).toBe(addr(W1));
  });
  it('parses token and next from the fragment; drops non-https next', () => {
    const t = token(W1);
    expect(parseRegisterFragment(fragmentFor(t, 'https://issuer.example.org/done'))).toEqual({ token: t, next: 'https://issuer.example.org/done' });
    expect(parseRegisterFragment(fragmentFor(t, 'javascript:alert(1)'))).toEqual({ token: t });
  });
});

const NO_DEFAULT: RouteOptions = { listed: certified, defaultWallet: null, platform: 'web' };

describe('§3 /login — choosing a wallet', () => {
  const one = registerWallet(parseStorage(null), token(W1).token, NOW);
  const two = registerWallet(one, token(W2).token, NOW);
  const params = (extra: Record<string, string> = {}) => {
    const p = parseLoginFragment('#' + new URLSearchParams({ request_uri: REQ, ...extra }).toString());
    if ('error' in p) throw new Error('bad');
    return p;
  };
  it('login_router §AC: one wallet → forward to handler_url#request_uri=…', () => {
    const d = decideLogin(params(), one, NO_DEFAULT);
    expect(d).toMatchObject({ kind: 'forward' });
    if (d.kind === 'forward') expect(new URLSearchParams(new URL(d.url).hash.slice(1)).get('request_uri')).toBe(REQ);
  });
  it('login_router §AC: two wallets → picker with the default first; wallet_hint bypasses it', () => {
    const d = decideLogin(params(), setDefault(two, addr(W2)), NO_DEFAULT);
    expect(d.kind === 'picker' && d.wallets.map((w) => w.app_card)).toEqual([addr(W2), addr(W1)]);
    expect(decideLogin(params({ wallet_hint: addr(W1) }), two, NO_DEFAULT)).toMatchObject({ kind: 'forward', wallet: { app_card: addr(W1) } });
  });
  it('login_router §AC: no wallet and no default wallet in the build → recovery; "use my phone" only with fallback_uri', () => {
    expect(decideLogin(params(), parseStorage(null), NO_DEFAULT)).toEqual({ kind: 'recovery', showUseMyPhone: false });
    expect(decideLogin(params({ fallback_uri: 'https://forum.example.org/qr' }), parseStorage(null), NO_DEFAULT)).toEqual({ kind: 'recovery', showUseMyPhone: true });
  });
  it('a missing or non-https request_uri is a broken link', () => {
    expect(parseLoginFragment('')).toEqual({ error: 'broken_link' });
    expect(parseLoginFragment('#request_uri=http%3A%2F%2Fx.org')).toEqual({ error: 'broken_link' });
  });
  it('login_router §AC: a wallet removed from the certified list is no longer offered', () => {
    const pruned = withoutDelisted(two, certified.filter((c) => c.app_card !== addr(W1)));
    expect(pruned.wallets.map((w) => w.app_card)).toEqual([addr(W2)]);
    expect(pruned.default).toBeUndefined();
  });
});

describe('§7 storage and §8 settings', () => {
  it('unparseable or unknown-version storage is discarded', () => {
    expect(parseStorage('{nope')).toEqual({ version: 1, wallets: [] });
    expect(parseStorage(JSON.stringify({ version: 2, wallets: [] }))).toEqual({ version: 1, wallets: [] });
  });
  it('login_router §AC: the default changes only through setDefault (the settings page)', () => {
    const two = registerWallet(registerWallet(parseStorage(null), token(W1).token, NOW), token(W2).token, NOW);
    expect(setDefault(two, addr(W2)).default).toBe(addr(W2));
    expect(setDefault(two, 'unknown').default).toBe(addr(W1));
    expect(removeWallet(two, addr(W1))).toMatchObject({ default: addr(W2), wallets: [{ app_card: addr(W2) }] });
  });
});

describe('§6 recovery helpers', () => {
  it('address lookup builds the .well-known URL and rejects junk', () => {
    expect(addressLookupUrl(' https://MyWallet.example/path ')).toBe('https://mywallet.example/.well-known/membership-wallet');
    expect(addressLookupUrl('not a domain')).toBeNull();
  });
  it('wallet list is filtered to the platform (web wallets always shown)', () => {
    const list: CertifiedWallet[] = [
      { app_card: 'a', app_card_pubkey: 'p', name: 'iOS only', handler_url: 'https://a.example', platforms: ['ios'] },
      { app_card: 'b', app_card_pubkey: 'p', name: 'Web', handler_url: 'https://b.example', platforms: ['web'] },
    ];
    expect(walletsForPlatform(list, 'android').map((w) => w.name)).toEqual(['Web']);
    expect(walletsForPlatform(list, 'ios').map((w) => w.name)).toEqual(['iOS only', 'Web']);
  });
});

// ─── 2026-12-13 (step 1.8): default wallet (§5a, D8), choose=1, hand-off (§3b) ─

const DEF_KP = kp(9);
const DEFAULT_WALLET: CertifiedWallet = {
  app_card: addr(DEF_KP), app_card_pubkey: b64(DEF_KP.publicKey), name: 'My Cards', handler_url: 'https://my.example.io/login', platforms: ['web', 'ios', 'android'],
};
const withDefault = (platform: RouteOptions['platform'] = 'web'): RouteOptions => ({
  listed: listedWallets(certified, DEFAULT_WALLET), defaultWallet: DEFAULT_WALLET, platform,
});
const QR = 'https://forum.example.org/qr';

describe('§5a default wallet', () => {
  const lp = (extra: Record<string, string> = {}) => {
    const p = parseLoginFragment('#' + new URLSearchParams({ request_uri: REQ, ...extra }).toString());
    if ('error' in p) throw new Error('bad');
    return p;
  };
  const one = registerWallet(parseStorage(null), token(W1).token, NOW);

  it('login_router §AC: /login with no stored wallet forwards to the default wallet, passing fallback_uri', () => {
    const d = decideLogin(lp({ fallback_uri: QR }), parseStorage(null), withDefault());
    expect(d).toMatchObject({ kind: 'forward', wallet: { app_card: DEFAULT_WALLET.app_card }, handoff: false });
    if (d.kind !== 'forward') throw new Error('expected forward');
    expect(d.url.startsWith(DEFAULT_WALLET.handler_url + '#')).toBe(true);
    const f = new URLSearchParams(new URL(d.url).hash.slice(1));
    expect(f.get('request_uri')).toBe(REQ);
    expect(f.get('fallback_uri')).toBe(QR);
  });

  it('omits fallback_uri when the site gave none, and drops a non-https one', () => {
    for (const extra of [{}, { fallback_uri: 'http://forum.example.org/qr' }] as Record<string, string>[]) {
      const d = decideLogin(lp(extra), parseStorage(null), withDefault());
      if (d.kind !== 'forward') throw new Error('expected forward');
      expect(new URLSearchParams(new URL(d.url).hash.slice(1)).has('fallback_uri')).toBe(false);
    }
  });

  it('a stored wallet always wins over the default wallet, and never receives fallback_uri', () => {
    const d = decideLogin(lp({ fallback_uri: QR }), one, withDefault());
    expect(d).toMatchObject({ kind: 'forward', wallet: { app_card: addr(W1) } });
    if (d.kind === 'forward') expect(new URLSearchParams(new URL(d.url).hash.slice(1)).has('fallback_uri')).toBe(false);
  });

  it('login_router §AC: choose=1 never forwards: recovery when none stored, picker when any is', () => {
    expect(decideLogin(lp({ choose: '1', fallback_uri: QR }), parseStorage(null), withDefault())).toEqual({ kind: 'recovery', showUseMyPhone: true });
    expect(decideLogin(lp({ choose: '1' }), one, withDefault())).toMatchObject({ kind: 'picker', wallets: [{ app_card: addr(W1) }] });
    expect(decideLogin(lp({ choose: '1', wallet_hint: addr(W1) }), one, withDefault()).kind).toBe('picker');
  });

  it('login_router §AC: /register accepts a valid token from the default wallet, which is not in wallets.json', () => {
    const t = token(DEF_KP);
    expect(validateToken(t, certified, ROUTER, NOW).ok).toBe(false);
    expect(validateToken(t, listedWallets(certified, DEFAULT_WALLET), ROUTER, NOW).ok).toBe(true);
  });

  it('a registered default wallet survives the delisting check; a forged pubkey for it is still rejected', () => {
    const s = registerWallet(parseStorage(null), token(DEF_KP).token, NOW);
    expect(withoutDelisted(s, listedWallets(certified, DEFAULT_WALLET)).wallets).toHaveLength(1);
    expect(withoutDelisted(s, certified).wallets).toHaveLength(0);
    const forged = token(DEF_KP, { app_card_pubkey: b64(ROGUE.publicKey) }, ROGUE);
    expect(validateToken(forged, listedWallets(certified, DEFAULT_WALLET), ROUTER, NOW).ok).toBe(false);
  });

  it('registration stays add-only: registering the default wallet never replaces a stored default', () => {
    const s = registerWallet(one, token(DEF_KP).token, NOW);
    expect(s.default).toBe(addr(W1));
  });

  it('listedWallets puts the default wallet first, once, and a certified entry for it wins', () => {
    expect(listedWallets(certified, DEFAULT_WALLET).map((w) => w.app_card)).toEqual([DEFAULT_WALLET.app_card, ...certified.map((c) => c.app_card)]);
    expect(listedWallets(certified, null)).toBe(certified);
    const certifiedDefault = { ...DEFAULT_WALLET, name: 'Certified name' };
    expect(listedWallets([certifiedDefault], DEFAULT_WALLET)).toEqual([certifiedDefault]);
  });
});

describe('§3a /offer', () => {
  const frag = (extra: Record<string, string> = {}) => '#' + new URLSearchParams({ o: 'offer-123', p: 'https://press.example.org', ...extra }).toString();
  const op = (extra: Record<string, string> = {}) => {
    const p = parseOfferFragment(frag(extra));
    if ('error' in p) throw new Error('bad');
    return p;
  };
  const one = registerWallet(parseStorage(null), token(W1).token, NOW);
  const two = registerWallet(one, token(W2).token, NOW);
  const offerOf = (url: string) => new URLSearchParams(decodeURIComponent(new URL(url).hash.replace(/^#offer=/, '')));

  it('a missing o or a non-https p is a broken link', () => {
    expect(parseOfferFragment('#p=https%3A%2F%2Fpress.example.org')).toEqual({ error: 'broken_link' });
    expect(parseOfferFragment('#o=x&p=http%3A%2F%2Fpress.example.org')).toEqual({ error: 'broken_link' });
  });

  it('login_router §AC: one stored wallet → forward with #offer=, even when wallet_hint names another', () => {
    const d = decideOffer(op({ wallet_hint: certified[1]!.app_card }), one, withDefault());
    expect(d).toMatchObject({ kind: 'forward', wallet: { app_card: addr(W1) } });
    if (d.kind !== 'forward') throw new Error('expected forward');
    expect(d.url.startsWith(`https://${addr(W1)}.example.net/login#offer=`)).toBe(true);
    expect(offerOf(d.url).get('o')).toBe('offer-123');
    expect(offerOf(d.url).get('p')).toBe('https://press.example.org');
  });

  it('two stored wallets → picker', () => {
    expect(decideOffer(op(), two, withDefault()).kind).toBe('picker');
  });

  it('login_router §AC: none stored → a certified wallet_hint, else the default wallet, else recovery without "use my phone"', () => {
    const hinted = decideOffer(op({ wallet_hint: certified[1]!.app_card }), parseStorage(null), withDefault());
    expect(hinted).toMatchObject({ kind: 'forward', wallet: { app_card: certified[1]!.app_card } });
    const unknownHint = decideOffer(op({ wallet_hint: 'nope' }), parseStorage(null), withDefault());
    expect(unknownHint).toMatchObject({ kind: 'forward', wallet: { app_card: DEFAULT_WALLET.app_card } });
    expect(decideOffer(op(), parseStorage(null), NO_DEFAULT)).toEqual({ kind: 'recovery', showUseMyPhone: false });
  });

  it('login_router §AC: choose=1 never forwards, and is stripped from the forwarded offer', () => {
    expect(decideOffer(op({ choose: '1' }), parseStorage(null), withDefault())).toEqual({ kind: 'recovery', showUseMyPhone: false });
    expect(decideOffer(op({ choose: '1' }), one, withDefault()).kind).toBe('picker');
    const p = op({ choose: '1', w: 'https://wallet-service.example.org' });
    expect(new URLSearchParams(p.fragment).has('choose')).toBe(false);
    expect(new URLSearchParams(p.fragment).get('w')).toBe('https://wallet-service.example.org');
  });
});

describe('§3b hand-off page', () => {
  const lp = () => {
    const p = parseLoginFragment('#' + new URLSearchParams({ request_uri: REQ }).toString());
    if ('error' in p) throw new Error('bad');
    return p;
  };
  const nativeOnly: CertifiedWallet = { ...certified[0]!, platforms: ['ios'] };
  const opts = (platform: RouteOptions['platform'], listed = [nativeOnly, certified[1]!]): RouteOptions => ({ listed, defaultWallet: null, platform });
  const one = registerWallet(parseStorage(null), token(W1).token, NOW);

  it('login_router §AC: a wallet whose entry lists the current mobile platform gets the hand-off page', () => {
    expect(decideLogin(lp(), one, opts('ios'))).toMatchObject({ kind: 'forward', handoff: true });
  });

  it('login_router §AC: a web-only wallet, or any wallet on desktop, still forwards silently', () => {
    expect(decideLogin(lp(), one, opts('android'))).toMatchObject({ kind: 'forward', handoff: false });
    expect(decideLogin(lp(), one, opts('web'))).toMatchObject({ kind: 'forward', handoff: false });
    expect(decideLogin(lp(), one, opts('ios', certified))).toMatchObject({ kind: 'forward', handoff: false });
  });

  it('the default wallet gets the hand-off page on a platform its entry lists', () => {
    expect(decideLogin(lp(), parseStorage(null), withDefault('ios'))).toMatchObject({ kind: 'forward', handoff: true });
    expect(decideLogin(lp(), parseStorage(null), withDefault('web'))).toMatchObject({ kind: 'forward', handoff: false });
  });

  it('needsHandoff is false for a wallet with no listed entry', () => {
    expect(needsHandoff({ app_card: 'unlisted' }, opts('ios'))).toBe(false);
  });
});
