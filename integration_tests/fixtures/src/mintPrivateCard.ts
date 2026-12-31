/**
 * Mints a card of the private card format on the stack's press-service (the Node adapter, `env/press-service/server.ts`) and returns what a test
 * needs to act as its holder: the scid, the card id the scid hashes to, and the ML-DSA-44 card key.
 *
 * The press holds the card for real: its DID log, registry head and certificate are served by press-service's own `/v1` routes, which is what a
 * wallet service's card key resolver (card-verifier over `PRESS_URL`) reads. The minting itself is a stack-only route (`POST /test/mint`, outside
 * `/v1/`): it registers a member card under a policy card the way a wallet would (press-service `World`/card-verifier `scene`, run inside the
 * stack's press container), because a press never gives out card keys. `legacyOffer` and `mintCard` are the legacy press's equivalents.
 */

export interface MintPrivateCardOptions {
  /** Base URL of the stack's press-service, e.g. `http://localhost:3003` (default: `SUITE_PRESS_SERVICE_URL`, else that). */
  pressServiceUrl?: string;
  /** Injected for tests. */
  fetch?: typeof fetch;
}

/** A bundle entry: the card's DID identifier, version, the hash of its proof blob and the content key that opens it (`bundle.issuer_chain[n]`, `policy_chain[n]`). */
export interface PrivateBundleEntry { scid: string; version: number; blob: string; key: string }

/** The trusted root issuer the stack's policy names: what a targeted offer under that policy is signed by, with its bundle entry. */
export interface PrivateRootIssuer extends PrivateBundleEntry {
  card: string;
  keyRef: string;
  publicKey: Uint8Array;
  secretKey: Uint8Array;
  kemPublicKey: Uint8Array;
  recoveryReceivingKey: Uint8Array;
}

export interface MintedPrivateCard {
  /** the DID identifier of the card (what a card_migration announcement signs as `scid`) */
  scid: string;
  /** the card id, lowercase hex: the hash of the scid (`card_hash` of an announcement) */
  address: string;
  publicKey: Uint8Array;
  secretKey: Uint8Array;
  /** the key reference of the card key in the card's DID log */
  keyRef: string;
  /** the head version, and what a bundle entry for this card needs: the proof blob hash (hex), its header, and the content key (base64url) */
  version: number;
  blob: string;
  header: string;
  key: string;
  kemPublicKey: Uint8Array;
  recoveryReceivingKey: Uint8Array;
  epoch: number;
  /** the policy the card was issued under */
  policy: { scid: string; version: number };
  /** the issuer the policy names (and the stack's verifiers trust as a root), with its bundle entry */
  root: PrivateRootIssuer;
  /** the policy card's bundle entry */
  policyCard: PrivateBundleEntry;
  /** the policy's key recipients: a card made under the policy is sealed to each */
  keyRecipients: { card: string; kemPublicKey: Uint8Array }[];
}

export const DEFAULT_PRESS_SERVICE_URL = 'http://localhost:3003';

// no Node Buffer: the harnesses load this in a browser page too
const fromB64u = (s: string): Uint8Array => {
  const b = atob(s.replace(/-/g, '+').replace(/_/g, '/'));
  return Uint8Array.from(b, (c) => c.charCodeAt(0));
};

export async function mintPrivateCard(options: MintPrivateCardOptions = {}): Promise<MintedPrivateCard> {
  const base = (options.pressServiceUrl ?? process.env['SUITE_PRESS_SERVICE_URL'] ?? DEFAULT_PRESS_SERVICE_URL).replace(/\/$/, '');
  const f = options.fetch ?? fetch;
  const res = await f(`${base}/test/mint`, { method: 'POST' });
  if (!res.ok) throw new Error(`mintPrivateCard: press-service answered ${res.status}: ${await res.text()}`);
  const b = (await res.json()) as Record<string, any>;
  const entry = (e: any): PrivateBundleEntry | null => (e && typeof e.scid === 'string' && Number.isInteger(e.version) && typeof e.blob === 'string' && typeof e.key === 'string' ? { scid: e.scid, version: e.version, blob: e.blob, key: e.key } : null);
  const str = (v: unknown): v is string => typeof v === 'string' && v.length > 0;
  const r = b['root'], pc = entry(b['policyCard']), re = entry(r);
  const ok = str(b['scid']) && str(b['card']) && str(b['publicKey']) && str(b['secretKey']) && str(b['keyRef']) && Number.isInteger(b['version']) && str(b['blob']) && str(b['header']) && str(b['key'])
    && str(b['kemPublicKey']) && str(b['recoveryReceivingKey']) && Number.isInteger(b['epoch']) && b['policy'] && str(b['policy'].scid) && pc && re && r && str(r.card) && str(r.keyRef) && str(r.publicKey)
    && str(r.secretKey) && str(r.kemPublicKey) && str(r.recoveryReceivingKey) && Array.isArray(b['keyRecipients']) && b['keyRecipients'].every((k: any) => str(k?.card) && str(k?.kemPublicKey));
  if (!ok || !pc || !re) throw new Error(`mintPrivateCard: unexpected answer ${JSON.stringify(b).slice(0, 200)}`);
  return {
    scid: b['scid'], address: b['card'], publicKey: fromB64u(b['publicKey']), secretKey: fromB64u(b['secretKey']), keyRef: b['keyRef'], version: b['version'], blob: b['blob'], header: b['header'], key: b['key'],
    kemPublicKey: fromB64u(b['kemPublicKey']), recoveryReceivingKey: fromB64u(b['recoveryReceivingKey']), epoch: b['epoch'], policy: { scid: b['policy'].scid, version: b['policy'].version },
    root: { ...re, card: r.card, keyRef: r.keyRef, publicKey: fromB64u(r.publicKey), secretKey: fromB64u(r.secretKey), kemPublicKey: fromB64u(r.kemPublicKey), recoveryReceivingKey: fromB64u(r.recoveryReceivingKey) },
    policyCard: pc, keyRecipients: b['keyRecipients'].map((k: any) => ({ card: k.card, kemPublicKey: fromB64u(k.kemPublicKey) })),
  };
}

/** What a wallet service or verifier pins about the stack's press (what governance pins in production): `GET /test/trust`. */
export async function privateCardTrust(options: MintPrivateCardOptions = {}): Promise<{ net: string; id: string; cert: Uint8Array; attest: Uint8Array }> {
  const base = (options.pressServiceUrl ?? process.env['SUITE_PRESS_SERVICE_URL'] ?? DEFAULT_PRESS_SERVICE_URL).replace(/\/$/, '');
  const res = await (options.fetch ?? fetch)(`${base}/test/trust`);
  if (!res.ok) throw new Error(`privateCardTrust: press-service answered ${res.status}: ${await res.text()}`);
  const b = (await res.json()) as { net?: string; id?: string; cert?: string; attest?: string };
  if (!b.net || !b.id || !b.cert || !b.attest) throw new Error(`privateCardTrust: unexpected answer ${JSON.stringify(b).slice(0, 200)}`);
  return { net: b.net, id: b.id, cert: fromB64u(b.cert), attest: fromB64u(b.attest) };
}

/** Puts apps on the stack press's governance app list (`POST /test/app-list`, stack only): a device sub-card needs its app on the `wallet` branch. */
export async function registerPrivateApps(apps: { scid: string; key: string; branch: 'app' | 'wallet' | 'login' }[], options: MintPrivateCardOptions = {}): Promise<void> {
  const base = (options.pressServiceUrl ?? process.env['SUITE_PRESS_SERVICE_URL'] ?? DEFAULT_PRESS_SERVICE_URL).replace(/\/$/, '');
  const res = await (options.fetch ?? fetch)(`${base}/test/app-list`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ apps }) });
  if (!res.ok) throw new Error(`registerPrivateApps: press-service answered ${res.status}: ${await res.text()}`);
}
