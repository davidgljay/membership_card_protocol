/**
 * Wallet side of card login: receiving and validating a request, matching held
 * cards, and the wallet-initiated shortcut (wallet_sdk.md §7a.1–7a.3,
 * process_specs/card_login.md Phases 2–4 and 7).
 */
import {
  type CardVerifier,
  requestHash,
  httpsOrigin,
  signingBytes,
  mlDsa44Verify,
  readCardFields,
  matchMcardQuery,
  type AuthenticationRequest,
  type ChainContext,
  type ServerCardVerificationResult,
} from '@membership-card-protocol/verifier';
import { base64UrlToBytes, bytesToBase64Url, cardIdFromScid } from '@membership-card-protocol/app-sdk';
import { fetchLoginSiteJson, type LoginSiteFetchOptions } from './siteFetch.js';

/**
 * A login request as issued under option A of `login-requester-binding.md`:
 * it names the server card by its DID identifier. `requester_staple` is
 * reserved for the later stapled-proof option and is ignored today.
 */
export type LoginAuthenticationRequest = AuthenticationRequest & { requester_did: string; requester_staple?: string };

/** One entry of the committee-signed login-site list in the governance record (alpha). */
export interface LoginSiteEntry {
  origin: string;
  /** The server card's DID identifier (never a full DID). */
  requester_did: string;
  /** base64url ML-DSA-44 key the request signature must verify against. */
  requester_pubkey: string;
}

/**
 * The committee-signed list of login sites, or a lookup over it by origin.
 * The list's own signature is checked by whatever supplies it; this module
 * only reads entries. No network call happens at request time.
 */
export type LoginSiteList = readonly LoginSiteEntry[] | ((origin: string) => readonly LoginSiteEntry[] | Promise<readonly LoginSiteEntry[]>);

export type LoginHandoff = { requestUri: string; via: 'router' | 'deeplink' | 'qr' };

const CLOCK_SKEW_MS = 60_000;
const MAX_REQUEST_LIFETIME_MS = 10 * 60_000;

/**
 * §7a.1 — accepts a handler URL with `#request_uri=…` (from the login router),
 * or an `mcard://auth?r=…` link (opened on this device, or scanned as a QR).
 */
export function parseLoginHandoff(input: { url: string; scanned?: boolean }): LoginHandoff | { error: 'LOGIN_REQUEST_MALFORMED' } {
  let requestUri: string | null = null;
  let via: LoginHandoff['via'];
  if (input.url.startsWith('mcard://')) {
    // dns_resolution.md §2: reserved action host `auth`, never parsed as a CID or domain.
    const m = /^mcard:\/\/auth\?(.*)$/.exec(input.url);
    if (!m) return { error: 'LOGIN_REQUEST_MALFORMED' };
    requestUri = new URLSearchParams(m[1]).get('r');
    via = input.scanned ? 'qr' : 'deeplink';
  } else {
    try {
      requestUri = new URLSearchParams(new URL(input.url).hash.slice(1)).get('request_uri');
    } catch {
      return { error: 'LOGIN_REQUEST_MALFORMED' };
    }
    via = 'router';
  }
  if (!requestUri || !requestUri.startsWith('https://')) return { error: 'LOGIN_REQUEST_MALFORMED' };
  return { requestUri, via };
}

export type ValidatedLoginRequest = {
  valid: true;
  request: LoginAuthenticationRequest;
  requestHash: string;
  origin: string;
  serverCard: Extract<ServerCardVerificationResult, { valid: true }>;
  warnings: string[];
};

const reject = (code: string, reason: string) => ({ valid: false as const, code, reason });

/** Shape checks from card_login.md step 11. Returns a reason, or null if well-formed. */
function shapeProblem(r: Partial<LoginAuthenticationRequest>): string | null {
  for (const f of ['dcql_query', 'expires_at', 'nonce', 'purpose', 'request_signature', 'requester_card', 'requester_did', 'requester_pubkey', 'response_mode', 'response_uri', 'state', 'statement', 'version'] as const) {
    if (r[f] === undefined || r[f] === null || r[f] === '') return `missing ${f}`;
  }
  if (r.version !== '2') return `unknown version ${String(r.version)}`;
  if (r.response_mode !== 'form_post' && r.response_mode !== 'mcard_message') return `unknown response_mode ${String(r.response_mode)}`;
  if (!httpsOrigin(r.response_uri!) || new URL(r.response_uri!).port !== '') return 'response_uri must be https, default port, no fragment or userinfo';
  const creds = r.dcql_query?.credentials;
  if (!Array.isArray(creds) || creds.length !== 1) return 'dcql_query must have exactly one credential';
  if (creds[0]!.format !== 'mcard' || !Array.isArray(creds[0]!.meta?.policies) || creds[0]!.meta.policies.length === 0) return 'credential must be format mcard with at least one policy';
  return null;
}

/**
 * §7a.2 — card_login.md steps 10–16. Nothing from a request may be shown to
 * the user unless this returns `valid: true`.
 *
 * Step 10 goes through oblivious fetch (`transport`, the wallet service's
 * gateway `GET /fetch`), so the site never sees this device's IP. `bypass:
 * true` with `fetch` fetches the site directly: tests only.
 */
export async function fetchAndValidateLoginRequest(
  options: {
    handoff: LoginHandoff;
    verifier: CardVerifier;
    /** The committee-signed login-site list: the only source of the requester's key. */
    loginSites: LoginSiteList;
    now?: Date;
  } & LoginSiteFetchOptions
): Promise<ValidatedLoginRequest | { valid: false; code: string; reason: string }> {
  const now = options.now ?? new Date();
  // Step 10 — fetch with no credentials, through oblivious fetch.
  const fetched = await fetchLoginSiteJson<LoginAuthenticationRequest>(options.handoff.requestUri, options);
  if (!fetched.ok) return reject('LOGIN_REQUEST_UNAVAILABLE', fetched.reason);
  const request = fetched.value;
  if (!request || typeof request !== 'object' || Array.isArray(request)) return reject('LOGIN_REQUEST_MALFORMED', 'request is not a JSON object');
  // Step 11 — shape and expiry.
  const problem = shapeProblem(request);
  if (problem) return reject('LOGIN_REQUEST_MALFORMED', problem);
  const expires = Date.parse(request.expires_at);
  if (Number.isNaN(expires) || expires <= now.getTime() || expires > now.getTime() + MAX_REQUEST_LIFETIME_MS + CLOCK_SKEW_MS) {
    return reject('LOGIN_REQUEST_EXPIRED', 'request is expired or expires too far in the future');
  }
  // Step 12 — binding and signature (login-requester-binding.md, option A).
  // The card id is the hash of the DID identifier; the origin and DID must be on
  // the committee-signed list; the signature verifies against the LISTED key.
  const origin = httpsOrigin(request.response_uri)!;
  let expectedCard: string;
  try {
    expectedCard = cardIdFromScid(request.requester_did);
  } catch {
    return reject('LOGIN_REQUESTER_BINDING_MISMATCH', 'requester_did is not a DID identifier');
  }
  if (expectedCard !== request.requester_card.toLowerCase().replace(/^0x/, '')) {
    return reject('LOGIN_REQUESTER_BINDING_MISMATCH', 'requester_card is not the card id of requester_did');
  }
  const sites = typeof options.loginSites === 'function' ? await options.loginSites(origin) : options.loginSites;
  const listed = sites.find((e) => e.origin === origin && e.requester_did === request.requester_did);
  if (!listed) return reject('LOGIN_REQUESTER_BINDING_MISMATCH', 'origin and requester_did are not on the login-site list');
  if (listed.requester_pubkey !== request.requester_pubkey) {
    return reject('LOGIN_REQUESTER_BINDING_MISMATCH', 'requester_pubkey is not the listed key');
  }
  let sigOk = false;
  try {
    sigOk = mlDsa44Verify(base64UrlToBytes(listed.requester_pubkey), signingBytes(request, 'request_signature'), base64UrlToBytes(request.request_signature));
  } catch {
    sigOk = false;
  }
  if (!sigOk) return reject('LOGIN_REQUEST_SIGNATURE_INVALID', 'request_signature does not verify');
  // Steps 13–16 — server card, login service card, domain binding, warnings.
  const serverCard = await options.verifier.verifyServerCard(request.requester_pubkey, { origin, now: now.toISOString() });
  if (!serverCard.valid) return reject(serverCard.code, serverCard.reason);
  return { valid: true, request, requestHash: requestHash(request), origin, serverCard, warnings: [...serverCard.warnings] };
}

/** A card the wallet holds, by public key. */
export interface HeldCard {
  pubkey: string;
}

/** §7a.3 — protocol-objects.md §8.1 against every held card. */
export async function matchLoginCredentials(options: {
  request: AuthenticationRequest;
  heldCards: HeldCard[];
  chain: ChainContext;
}): Promise<{ card: string; pubkey: string; matchedPolicy: string }[]> {
  const query = options.request.dcql_query.credentials[0]!;
  const out: { card: string; pubkey: string; matchedPolicy: string }[] = [];
  for (const held of options.heldCards) {
    const card = await readCardFields(held.pubkey, options.chain);
    if (!card) continue;
    const m = await matchMcardQuery(card.fields, query, options.chain, card.address);
    if (m.matched) out.push({ card: card.address, pubkey: held.pubkey, matchedPolicy: m.policy });
  }
  return out;
}

// ─── Wallet-initiated logins (card_login.md Phase 7, step 18) ───────────────

export interface PendingWalletLogin {
  origin: string;
  walletNonce: string;
  expiresAt: string;
  card?: string;
}

export interface PendingWalletLoginStore {
  create(entry: PendingWalletLogin): Promise<void>;
  /** Atomically consumes a matching, unexpired entry. */
  consumeIfMatch(walletNonce: string, origin: string, now: Date): Promise<PendingWalletLogin | null>;
}

export function createInMemoryPendingWalletLoginStore(): PendingWalletLoginStore {
  const entries = new Map<string, PendingWalletLogin>();
  return {
    async create(entry) {
      entries.set(entry.walletNonce, entry);
    },
    async consumeIfMatch(walletNonce, origin, now) {
      const e = entries.get(walletNonce);
      if (!e) return null;
      entries.delete(walletNonce);
      if (e.origin !== origin || Date.parse(e.expiresAt) <= now.getTime()) return null;
      return e;
    },
  };
}

export const PENDING_WALLET_LOGIN_TTL_MS = 2 * 60_000;

/** Steps 29–30: records the pending login and returns the URL to open. */
export async function startWalletInitiatedLogin(options: {
  startUrl: string;
  store: PendingWalletLoginStore;
  walletAppCard: string;
  card?: string;
  now?: Date;
}): Promise<{ openUrl: string; walletNonce: string }> {
  const now = options.now ?? new Date();
  const u = new URL(options.startUrl);
  if (u.protocol !== 'https:') throw new Error('startWalletInitiatedLogin: start_url must be https');
  const bytes = crypto.getRandomValues(new Uint8Array(16));
  const walletNonce = bytesToBase64Url(bytes);
  await options.store.create({
    origin: u.origin,
    walletNonce,
    expiresAt: new Date(now.getTime() + PENDING_WALLET_LOGIN_TTL_MS).toISOString(),
    ...(options.card ? { card: options.card } : {}),
  });
  u.searchParams.set('wallet_nonce', walletNonce);
  u.searchParams.set('wallet_hint', options.walletAppCard);
  return { openUrl: u.toString(), walletNonce };
}

/**
 * Step 18: skip the prompt only when the request echoes a pending
 * wallet-initiated login for the same origin, nothing raised a warning, and
 * exactly one card applies (or the pending login named a matching card).
 */
export async function shouldSkipPrompt(options: {
  validated: ValidatedLoginRequest;
  matches: { card: string }[];
  store: PendingWalletLoginStore;
  now?: Date;
}): Promise<{ skip: true; card: string } | { skip: false }> {
  const { request, origin, warnings } = options.validated;
  if (!request.wallet_nonce || warnings.length > 0) return { skip: false };
  const pending = await options.store.consumeIfMatch(request.wallet_nonce, origin, options.now ?? new Date());
  if (!pending) return { skip: false };
  if (pending.card) {
    const m = options.matches.find((x) => x.card === pending.card);
    return m ? { skip: true, card: m.card } : { skip: false };
  }
  return options.matches.length === 1 ? { skip: true, card: options.matches[0]!.card } : { skip: false };
}
