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

export interface MintedPrivateCard {
  /** the DID identifier of the card (what a card_migration announcement signs as `scid`) */
  scid: string;
  /** the card id, lowercase hex: the hash of the scid (`card_hash` of an announcement) */
  address: string;
  publicKey: Uint8Array;
  secretKey: Uint8Array;
}

export const DEFAULT_PRESS_SERVICE_URL = 'http://localhost:3003';

const fromB64u = (s: string): Uint8Array => new Uint8Array(Buffer.from(s, 'base64url'));

export async function mintPrivateCard(options: MintPrivateCardOptions = {}): Promise<MintedPrivateCard> {
  const base = (options.pressServiceUrl ?? process.env['SUITE_PRESS_SERVICE_URL'] ?? DEFAULT_PRESS_SERVICE_URL).replace(/\/$/, '');
  const f = options.fetch ?? fetch;
  const res = await f(`${base}/test/mint`, { method: 'POST' });
  if (!res.ok) throw new Error(`mintPrivateCard: press-service answered ${res.status}: ${await res.text()}`);
  const b = (await res.json()) as { scid?: string; card?: string; publicKey?: string; secretKey?: string };
  if (!b.scid || !b.card || !b.publicKey || !b.secretKey) throw new Error(`mintPrivateCard: unexpected answer ${JSON.stringify(b).slice(0, 200)}`);
  return { scid: b.scid, address: b.card, publicKey: fromB64u(b.publicKey), secretKey: fromB64u(b.secretKey) };
}
