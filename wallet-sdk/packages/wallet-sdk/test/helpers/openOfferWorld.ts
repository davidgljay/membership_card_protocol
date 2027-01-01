// A stand-in world for the open-offer acceptance tests: a wallet service and a press behind one transport (the wallet service is wallet.md 0.3's, the press
// answers `/v1/offer/claim` and records the claims), a real offer built with press-core, and a verifier port that answers what card-verifier would for it.
// The builders under test's kit are press-core's own; what is faked is only what lives on a server.
import { vi } from 'vitest';
import { base64UrlToBytes, bytesToBase64Url, keccak256, mlDsa44GenerateKeypair, mlDsa44Sign } from '@membership-card-protocol/app-sdk';
import type {
  ObliviousDestination, ObliviousProtocolTransport, ObliviousResponse, PasskeyProvider, RequestOptions, SecureKeyProvider, StorageProvider,
} from '@membership-card-protocol/app-sdk';
import {
  b64u, cardIdHex, createDidLog, detailsHash, formatOfferLink, genRecipient, newCardSecrets, offerId, offerObj, openOfferHolderKit, signOfferCore,
  type OfferBundle, type OfferDetails,
} from '../../../../../press-core/src/index.js';
import { fakeAttestationObject } from './webauthn.js';
import { parseOfferLink, type FetchedOpenOffer } from '../../src/offers/fetchOpenOffer.js';
import type { OpenOfferVerifierPort, OpenOfferVerdict } from '../../src/offers/offerVerification.js';
import type { OpenOfferKit } from '../../src/offers/claimOpenOffer.js';

export const jsonResponse = (status: number, body: unknown): ObliviousResponse => ({ status, headers: {}, body: new TextEncoder().encode(JSON.stringify(body)) });
export const readJsonBody = (o: RequestOptions): Record<string, unknown> => (o.body ? (JSON.parse(new TextDecoder().decode(o.body)) as Record<string, unknown>) : {});

export const PRESS_URL = 'https://press.example';
export const PRESS_ID = 'press-1';
export const GOVERNANCE_PRESSES = [{ press_id: PRESS_ID, url: PRESS_URL }];
export const NET = 'mcp-test-net';
const T0 = Date.parse('2026-12-31T12:00:00Z');
export const NOW = () => T0;

export function makeStorage(): StorageProvider & { store: Map<string, Uint8Array> } {
  const store = new Map<string, Uint8Array>();
  return {
    store,
    get: vi.fn(async (key: string) => store.get(key)),
    set: vi.fn(async (key: string, value: Uint8Array) => { store.set(key, value); }),
    delete: vi.fn(async (key: string) => { store.delete(key); }),
  };
}

export function makeSecureKeyProvider(): SecureKeyProvider {
  const secretKeys = new Map<string, Uint8Array>(), publicKeys = new Map<string, Uint8Array>();
  return {
    generateKey: vi.fn(async (id: string) => { const k = mlDsa44GenerateKeypair(); publicKeys.set(id, k.publicKey); secretKeys.set(id, k.secretKey); return k.publicKey; }),
    sign: vi.fn(async (id: string, m: Uint8Array) => { const sk = secretKeys.get(id); if (!sk) throw new Error('no key'); return mlDsa44Sign(sk, m); }),
    getPublicKey: vi.fn(async (id: string) => publicKeys.get(id)),
    delete: vi.fn(),
  };
}

export function makePasskeyProvider(prf: Uint8Array, credentialId: Uint8Array): PasskeyProvider {
  let n = 0;
  return {
    register: vi.fn(async () => {
      n += 1;
      if (n === 1) return { credentialId, attestationObject: fakeAttestationObject(credentialId), clientDataJSON: new TextEncoder().encode('x'), prfOutput: prf };
      const id = new TextEncoder().encode(`synced-credential-${n}`);
      return { credentialId: id, attestationObject: fakeAttestationObject(id), clientDataJSON: new TextEncoder().encode('x'), prfOutput: new TextEncoder().encode('synced-prf-output') };
    }),
    assert: vi.fn(),
  };
}

export interface WorldOptions {
  /** the press's answers to claims, in order (the last repeats); default: accepted */
  claimAnswers?: Array<{ status: number; body: unknown } | 'down'>;
  /** fail the keyring PUTs that carry no device (the card's, not setup's) */
  refuseCardKeyring?: { on: boolean };
}
export function makeWorld(o: WorldOptions = {}) {
  const state = {
    accounts: new Map<string, { keyringId: string; serviceSecret: Uint8Array; deviceWrapper?: string; deviceCredentialId?: string }>(),
    keyringBlobsById: new Map<string, string>(),
    claims: [] as Array<{ baseUrl: string; body: Record<string, unknown> }>,
    claimAttempts: 0,
    challengeCounter: 0,
  };
  const nextChallenge = () => { state.challengeCounter += 1; return bytesToBase64Url(new TextEncoder().encode(`challenge-${state.challengeCounter}`.padEnd(32, '.'))); };
  const accepted = { status: 200, body: { ok: true, certificate: { time: '2026-12-31T12:00:01Z', recertified: false }, attestation: { as_of: '2026-12-31T12:00:01Z' }, receipt: { net: NET, offer_id: 'ee'.repeat(32), card_obj: 'ff'.repeat(32), claim_no: 1, signature: 'sig' } } };
  const transport: ObliviousProtocolTransport = {
    request: vi.fn(async (destination: ObliviousDestination, r: RequestOptions) => {
      const { method, path } = r;
      if (destination.kind === 'press') {
        if (method === 'POST' && path === '/v1/offer/claim') {
          const attempt = state.claimAttempts++;
          const list = o.claimAnswers ?? [accepted];
          const answer = list[Math.min(attempt, list.length - 1)]!;
          if (answer === 'down') throw new Error('relay down');
          state.claims.push({ baseUrl: destination.baseUrl, body: readJsonBody(r) });
          return jsonResponse(answer.status, answer.body);
        }
        throw new Error(`stub press: unhandled ${method} ${path}`);
      }
      if (method === 'POST' && path === '/accounts/challenge') return jsonResponse(200, { challenge: nextChallenge(), expires_at: new Date(Date.now() + 300_000).toISOString() });
      if (method === 'POST' && path === '/accounts') {
        const body = readJsonBody(r);
        const serviceSecret = crypto.getRandomValues(new Uint8Array(32));
        const keyringId = keccak256(base64UrlToBytes(body.encrypted_keyring_blob as string));
        state.keyringBlobsById.set(keyringId, body.encrypted_keyring_blob as string);
        state.accounts.set(body.wallet_id as string, { keyringId, serviceSecret });
        return jsonResponse(200, { service_secret: bytesToBase64Url(serviceSecret), account_id: 'account-1', keyring_id: keyringId, session_token: 'session-token-1', expires_at: new Date(Date.now() + 900_000).toISOString() });
      }
      if (method === 'POST' && /^\/accounts\/[^/]+\/keyring\/challenge$/.test(path)) return jsonResponse(200, { challenge: nextChallenge(), expires_at: new Date(Date.now() + 300_000).toISOString() });
      const put = path.match(/^\/accounts\/([^/]+)\/keyring$/);
      if (method === 'PUT' && put) {
        const walletId = put[1]!, body = readJsonBody(r);
        if (o.refuseCardKeyring?.on && body.device === undefined) return jsonResponse(503, { error: 'unavailable' });
        const newBlob = body.new_encrypted_keyring_blob as string, newId = keccak256(base64UrlToBytes(newBlob));
        const rotate = body.rotate_service_secret !== false, existing = state.accounts.get(walletId);
        const serviceSecret = rotate ? crypto.getRandomValues(new Uint8Array(32)) : existing!.serviceSecret;
        state.keyringBlobsById.set(newId, newBlob);
        const device = body.device as { device_wrapper: string; webauthn_credential_id: string } | undefined;
        state.accounts.set(walletId, {
          keyringId: newId, serviceSecret,
          ...((device ? device.device_wrapper : rotate ? undefined : existing?.deviceWrapper) ? { deviceWrapper: device ? device.device_wrapper : existing!.deviceWrapper! } : {}),
          ...((device ? device.webauthn_credential_id : rotate ? undefined : existing?.deviceCredentialId) ? { deviceCredentialId: device ? device.webauthn_credential_id : existing!.deviceCredentialId! } : {}),
        });
        return jsonResponse(200, { service_secret: bytesToBase64Url(serviceSecret), keyring_id: newId });
      }
      const backups = path.match(/^\/accounts\/([^/]+)\/backups$/);
      if (method === 'POST' && backups) return jsonResponse(200, { backup_id: (readJsonBody(r) as { backup_id?: string }).backup_id ?? 'backup-1' });
      throw new Error(`stub wallet service: unhandled ${method} ${path}`);
    }),
  };
  return { transport, state };
}

/** A real open offer (press-core objects, signed by an issuer key), as `verifyOfferPackage` would open it, and the port that answers for it. */
export function makeOffer(o: { recipients?: 'ok' | 'fail'; verdict?: 'ok' | { code: string }; frozen?: boolean; expired?: boolean } = {}) {
  const issuer = newCardSecrets();
  const log = createDidLog({ host: 'example.com', path: ['c', 'a1'], keys: issuer.keys, nextDaily: issuer.nextDaily, recovery: issuer.recovery, versionTime: T0 });
  const moderator = newCardSecrets();
  const modLog = createDidLog({ host: 'example.com', path: ['c', 'a2'], keys: moderator.keys, nextDaily: moderator.nextDaily, recovery: moderator.recovery, versionTime: T0 });
  const policy = { scid: 'QmPolicy0001', version: 0 };
  const details: OfferDetails = { details_salt: b64u(new Uint8Array(16).fill(5)), proposed_fields: { tier: 'silver' }, redirect_url: 'https://example.com/welcome' };
  const core = signOfferCore({
    v: 2, net: NET, offer_type: 'open', issuer: { scid: log.scid, key_ref: log.log[0]!.versionId }, policy, max_acceptances: 100,
    expires_at: new Date(T0 + (o.expired ? -1000 : 30 * 86_400_000)).toISOString().replace('.000Z', 'Z'), details_hash: detailsHash(details), offer_nonce: b64u(new Uint8Array(16).fill(7)),
  } as never, issuer.keys.card.secretKey, true);
  const bundle: OfferBundle = {
    issuer_chain: [{ scid: log.scid, version: 0, blob: '11'.repeat(32), key: b64u(new Uint8Array(32).fill(1)) }],
    policy_chain: [{ scid: policy.scid, version: 0, blob: '22'.repeat(32), key: b64u(new Uint8Array(32).fill(2)) }],
  };
  const obj = offerObj(offerId(core));
  const k = new Uint8Array(32).fill(8);
  const link = parseOfferLink(formatOfferLink({ router: 'https://login.membershipcard.io', o: obj, k, p: PRESS_URL }))!;
  const fetched: FetchedOpenOffer = { link, pressId: PRESS_ID, package: { header: 'h', ciphertext: 'c', envelopes: [] }, epoch: 1, frozen: o.frozen ?? false };
  const issuerCard = cardIdHex(log.scid);
  const verdict: OpenOfferVerdict = o.verdict && o.verdict !== 'ok'
    ? { ok: false, code: o.verdict.code }
    : { ok: true, core: core as never, details, bundle, issuer: { result: 'valid', card: issuerCard, as_of: '2026-12-31T12:00:00Z', notes: [] } as never, obj, id: offerId(core) };
  const asked: unknown[] = [];
  const verifier: OpenOfferVerifierPort = {
    verifyOfferPackage: async (i) => { asked.push(i); return verdict; },
    claimRecipients: async () => o.recipients === 'fail'
      ? { ok: false, code: 'POLICY_UNREADABLE' }
      : { ok: true, sealTo: [{ card: issuerCard, kem_public_key: b64u(issuer.keys.kemPublicKey) }, { card: cardIdHex(modLog.scid), kem_public_key: b64u(moderator.keys.kemPublicKey) }], issuerRecoveryReceivingKey: b64u(issuer.recovery.receivingPublicKey) },
  };
  return { fetched, verifier, asked, core, details, bundle, obj, issuer, moderator, kit: openOfferHolderKit as unknown as OpenOfferKit, sealingPublicKey: genRecipient().publicKey };
}
