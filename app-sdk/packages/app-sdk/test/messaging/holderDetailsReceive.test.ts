// Plan step 1.11, receive side: holder_details.md §9, §10; card_protocol_spec.md §7 step 9;
// card_login.md step 24a. A bad attachment is discarded and never fails the
// message or the login; a stripped one leaves the message verifying.
import { describe, it, expect, vi } from 'vitest';
import { gcm } from '@noble/ciphers/aes.js';
import { sha256 } from '@noble/hashes/sha2.js';
import type { IpfsProvider, RpcProvider, CardVerifier, LoginVerificationResult } from '@membership-card-protocol/verifier';
import { createCardVerifier } from '../../src/verification/CardVerifier.js';
import { mlDsa44GenerateKeypair, mlDsa44Sign } from '../../src/crypto/mldsa.js';
import { mlKem768GenerateKeypair } from '../../src/crypto/mlkem.js';
import { keccak256 } from '../../src/crypto/hashes.js';
import { bytesToBase64Url } from '../../src/util/base64url.js';
import { canonicalize } from '../../src/crypto/canonicalize.js';
import { buildMessagePayload, signMessageEnvelope, type CardMessageEnvelope, type EnvelopeSigner } from '../../src/messaging/envelope.js';
import { fanOutMessageToSubCards } from '../../src/messaging/fanout.js';
import { handleInboundRoutingEnvelope } from '../../src/messaging/inbound.js';
import {
  signHolderDetails,
  attachHolderDetails,
  detailsMessageId,
  processHolderDetails,
  sanitizeForwardPackage,
  decryptHolderPhoto,
  type HolderDetailsPhoto,
} from '../../src/messaging/holderDetails.js';
import { createInMemoryLoginStore, createLoginRequest, createServerCardRequest, handleFormPost, handleLoginMessage, redeemLoginCode } from '../../src/login/index.js';
import { createDevSecureKeyProvider } from '../../src/testing/index.js';
import type { StorageProvider } from '../../src/providers/StorageProvider.js';

const ROOT = 'aa'.repeat(32);
const fakeIpfs: IpfsProvider = { fetch: async () => { throw new Error('unused'); } };
const rpc = { getCardEntry: async () => null, isPolicyAuthorizer: async () => false, getPressAuthorization: async () => null, getSubCardEntry: async () => null, getLogEntries: async () => [], getEasAnnotations: async () => [] } as unknown as RpcProvider;
const verifier = () => createCardVerifier({ rpc, ipfs: fakeIpfs, appCertificationRoot: ROOT, loginServiceCertificationRoot: '5e'.repeat(32), trustedRoots: [ROOT], fetchAnnotations: false });
const memStorage = (): StorageProvider => { const m = new Map<string, Uint8Array>(); return { get: async (k) => m.get(k), set: async (k, v) => void m.set(k, v), delete: async (k) => void m.delete(k) }; };

const kp = mlDsa44GenerateKeypair();
const signer: EnvelopeSigner = { publicKey: kp.publicKey, sign: (m) => mlDsa44Sign(kp.secretKey, m) };
const RECIPIENT = 'r'.repeat(64);
const FIELDS = { display_name: 'Ana', unit: '4B' };

async function sendable(type: 'text' | 'reaction' = 'text', body = 'hi') {
  const payload = buildMessagePayload({
    type,
    content: (type === 'text' ? { body, format: 'plain', attachments: [] } : { target: 'm', emoji: 'x' }) as never,
    recipients: [RECIPIENT], senders: [keccak256(kp.publicKey)], protocolVersion: '0.1',
  });
  const env = await signMessageEnvelope(payload, [signer]);
  const att = type === 'text' ? await signHolderDetails({ payload, fields: FIELDS, signer }) : null;
  return { payload, env, att };
}

async function receive(envelope: unknown) {
  const sub = mlKem768GenerateKeypair();
  const [routing] = fanOutMessageToSubCards(RECIPIENT, envelope as CardMessageEnvelope, [{ subCardHash: 's0', mlKemPublicKey: sub.publicKey }]);
  return handleInboundRoutingEnvelope({ routingEnvelope: routing!, mlKemSecretKey: sub.secretKey, cardVerifier: verifier(), storage: memStorage() });
}

describe('inbound: holder details after the envelope verifies', () => {
  it('exposes verified details as holder-provided (self_asserted), alongside a verified message', async () => {
    const { env, att } = await sendable();
    const r = await receive(attachHolderDetails(env, att));
    expect(r.accepted).toBe(true);
    if (!r.accepted) return;
    expect(r.holderDetails).toMatchObject({ present: true, verified: true, self_asserted: true, fields: FIELDS });
    expect((r.envelope as { holder_details?: unknown }).holder_details).toBeDefined();
  });

  it('a stripped attachment leaves the message valid and reports present:false', async () => {
    const { env } = await sendable();
    const r = await receive(env);
    expect(r.accepted && r.verification.signatures[0]!.signature_valid).toBe(true);
    expect(r.accepted && r.holderDetails).toEqual({ present: false, verified: false, self_asserted: true, fields: {} });
  });

  it('an attachment replayed from another message is discarded; the message is still accepted', async () => {
    const a = await sendable('text', 'first');
    const b = await sendable('text', 'second');
    const r = await receive({ ...b.env, holder_details: a.att });
    expect(r.accepted).toBe(true);
    if (!r.accepted) return;
    expect(r.holderDetails).toMatchObject({ present: true, verified: false, fields: {}, reason: expect.stringMatching(/message_id/) });
    expect((r.envelope as { holder_details?: unknown }).holder_details).toBeUndefined();
  });

  it('an altered attachment is discarded and removed from the stored envelope; the message is still accepted', async () => {
    const { env, att } = await sendable();
    const r = await receive({ ...env, holder_details: { ...att!, fields: { display_name: 'Union Steward' } } });
    expect(r.accepted).toBe(true);
    if (!r.accepted) return;
    expect(r.holderDetails.verified).toBe(false);
    expect(r.holderDetails.fields).toEqual({});
  });

  it('a hostile sender attaching a perfectly signed attachment to an automated type: discarded for the type, reaction still accepted', async () => {
    const { env } = await sendable('reaction');
    const body = { message_id: detailsMessageId(env.payload), fields: FIELDS, shared_at: '2026-12-13T00:00:00Z', public_key: bytesToBase64Url(kp.publicKey) };
    const forged = { ...body, signature: bytesToBase64Url(mlDsa44Sign(kp.secretKey, canonicalize(body))) };
    const r = await receive({ ...env, holder_details: forged });
    expect(r.accepted).toBe(true);
    if (!r.accepted) return;
    expect(r.holderDetails).toMatchObject({ present: true, verified: false, reason: expect.stringMatching(/must not carry/) });
    expect((r.envelope as { holder_details?: unknown }).holder_details).toBeUndefined();
  });

  it('an attachment signed by a key that did not sign the envelope is discarded', async () => {
    const { env, payload } = await sendable();
    const intruder = mlDsa44GenerateKeypair();
    const att = await signHolderDetails({ payload, fields: FIELDS, signer: { publicKey: intruder.publicKey, sign: (m) => mlDsa44Sign(intruder.secretKey, m) } });
    const r = await receive({ ...env, holder_details: att });
    expect(r.accepted && r.holderDetails.verified).toBe(false);
  });

  it('never fails or changes the verification of a message because of a garbage attachment', async () => {
    const { env } = await sendable();
    for (const junk of [null, 'x', 5, [], {}, { message_id: 1 }]) {
      const r = await receive({ ...env, holder_details: junk });
      expect(r.accepted, JSON.stringify(junk)).toBe(true);
      if (r.accepted && junk !== null) expect(r.holderDetails.verified).toBe(false);
    }
  });
});

describe('processHolderDetails / sanitizeForwardPackage (holder_details.md §10)', () => {
  it('a ForwardPackage never carries original_envelope.holder_details, whether built or received', async () => {
    const orig = await sendable();
    const withDetails = attachHolderDetails(orig.env, orig.att);
    const fwdPayload = buildMessagePayload({ type: 'text', content: { body: 'fyi', format: 'plain', attachments: [] } as never, recipients: ['n'.repeat(64)], senders: [keccak256(kp.publicKey)], protocolVersion: '0.1', forwards: keccak256(new Uint8Array(0)) });
    const fwdEnv = await signMessageEnvelope(fwdPayload, [signer]);
    const fwdAtt = await signHolderDetails({ payload: fwdPayload, fields: { display_name: 'Forwarder' }, signer });
    const pkg = { original_envelope: withDetails, forward_envelope: attachHolderDetails(fwdEnv, fwdAtt) };
    const clean = sanitizeForwardPackage(pkg);
    expect((clean.original_envelope as { holder_details?: unknown }).holder_details).toBeUndefined();
    expect(clean.original_envelope.payload).toEqual(orig.env.payload);
    expect(clean.original_envelope.signatures).toEqual(orig.env.signatures);
    // the forwarder's own details are kept
    expect(processHolderDetails(clean.forward_envelope).result).toMatchObject({ verified: true, fields: { display_name: 'Forwarder' } });
    // idempotent, and the input isn't mutated
    expect(sanitizeForwardPackage(clean)).toEqual(clean);
    expect(withDetails.holder_details).toBeDefined();
  });
});

describe('decryptHolderPhoto', () => {
  const image = new Uint8Array(500).map((_, i) => i % 251);
  const key = crypto.getRandomValues(new Uint8Array(32));
  const nonce = crypto.getRandomValues(new Uint8Array(12));
  const blob = new Uint8Array([...nonce, ...gcm(key, nonce).encrypt(image)]);
  const ref: HolderDetailsPhoto = { url: 'https://ws.example/photos/x', key: bytesToBase64Url(key), sha256: bytesToBase64Url(sha256(image)), type: 'image/jpeg' };

  it('returns the image when key and hash match', () => {
    expect(decryptHolderPhoto(blob, ref)).toEqual(image);
  });
  it('returns null for a swapped blob, wrong key, wrong hash, or truncation (a hosting service cannot substitute an image)', () => {
    const other = crypto.getRandomValues(new Uint8Array(32));
    const swappedImage = new Uint8Array(500).fill(1);
    const n2 = crypto.getRandomValues(new Uint8Array(12));
    const swapped = new Uint8Array([...n2, ...gcm(key, n2).encrypt(swappedImage)]); // valid GCM under the right key, different plaintext
    expect(decryptHolderPhoto(swapped, ref)).toBeNull();
    expect(decryptHolderPhoto(blob, { ...ref, key: bytesToBase64Url(other) })).toBeNull();
    expect(decryptHolderPhoto(blob, { ...ref, sha256: bytesToBase64Url(sha256(new Uint8Array(1))) })).toBeNull();
    expect(decryptHolderPhoto(blob.slice(0, 20), ref)).toBeNull();
    expect(decryptHolderPhoto(new Uint8Array(0), ref)).toBeNull();
  });
});

describe('login: holder_details bound to the AuthenticationResponse (card_login.md step 24a)', () => {
  const ORIGIN = 'https://forum.example.org';
  const NOW = new Date('2026-11-09T12:00:00Z');
  const PRESENTED = 'cc'.repeat(32);
  const SERVICE = 'dd'.repeat(32);
  const ok: LoginVerificationResult = { valid: true, presented_card: PRESENTED, login_service_card: SERVICE, matched_policy: 'p', verification: {} as never };

  async function setupLogin(mode: 'form_post' | 'mcard_message') {
    const keyProvider = createDevSecureKeyProvider();
    const { server } = await createServerCardRequest({ loginServiceCard: SERVICE, loginServiceCardPubkey: 'svc-pk', serverDid: 'serverDidIdentifier01', keyProvider, keyId: 'server' });
    const store = createInMemoryLoginStore();
    const verifierStub = { verifyLoginResponse: vi.fn().mockResolvedValue(ok), verifyEnvelope: vi.fn().mockResolvedValue({ signatures: [{ signature_valid: true }] }) } as unknown as CardVerifier;
    const { state } = await createLoginRequest({ server, keyProvider, store, policies: [{ id: 'aa'.repeat(32), include_children: true }], responseMode: mode, responseUri: `${ORIGIN}/login/cb`, purpose: 'Log in', now: NOW });
    const payload = buildMessagePayload({
      type: 'auth_response', content: { audience: ORIGIN, nonce: 'n', request_hash: 'h', state, statement: 's' },
      recipients: [SERVICE], senders: [PRESENTED], protocolVersion: '0.1', timestamp: '2026-11-09T11:59:58Z',
    });
    const env = await signMessageEnvelope(payload, [signer]);
    return { keyProvider, server, store, verifierStub, state, payload, env };
  }
  const b64 = (o: unknown) => bytesToBase64Url(new TextEncoder().encode(JSON.stringify(o)));

  it('form_post: a valid holder_details field is verified against signed_statement and returned', async () => {
    const t = await setupLogin('form_post');
    const att = await signHolderDetails({ payload: t.payload, fields: FIELDS, signer });
    const r = await handleFormPost({ body: { state: t.state, auth_response: b64(t.env), holder_details: b64(att) }, cookieState: t.state, store: t.store, verifier: t.verifierStub, expectedOrigin: ORIGIN, now: NOW });
    expect(r).toMatchObject({ ok: true, presentedCard: PRESENTED, holderDetails: { present: true, verified: true, self_asserted: true, fields: FIELDS } });
  });

  it('form_post: no holder_details completes normally with present:false', async () => {
    const t = await setupLogin('form_post');
    const r = await handleFormPost({ body: { state: t.state, auth_response: b64(t.env) }, cookieState: t.state, store: t.store, verifier: t.verifierStub, expectedOrigin: ORIGIN, now: NOW });
    expect(r).toMatchObject({ ok: true, holderDetails: { present: false } });
  });

  it('form_post: replayed, altered, unsigned-by-signer or garbage holder_details is discarded and the login still succeeds', async () => {
    const t = await setupLogin('form_post');
    const other = await sendable('text', 'some other message');
    const intruder = mlDsa44GenerateKeypair();
    const intruderAtt = await signHolderDetails({ payload: t.payload, fields: FIELDS, signer: { publicKey: intruder.publicKey, sign: (m) => mlDsa44Sign(intruder.secretKey, m) } });
    const good = await signHolderDetails({ payload: t.payload, fields: FIELDS, signer });
    const cases: Array<[string, string]> = [
      ['replayed from another message', b64(other.att)],
      ['altered', b64({ ...good!, fields: { display_name: 'Admin' } })],
      ['signed by a non-signer', b64(intruderAtt)],
      ['not base64url JSON', '%%%not-json'],
      ['json null', b64(null)],
    ];
    for (const [label, field] of cases) {
      const tt = await setupLogin('form_post');
      const r = await handleFormPost({ body: { state: tt.state, auth_response: b64(tt.env), holder_details: field }, cookieState: tt.state, store: tt.store, verifier: tt.verifierStub, expectedOrigin: ORIGIN, now: NOW });
      expect(r.ok, label).toBe(true);
      expect(r.ok && r.holderDetails, label).toMatchObject({ present: true, verified: false, fields: {} });
    }
  });

  it('mcard_message: details ride the envelope, are verified, and survive to redemption; a bad one is discarded without failing the login', async () => {
    for (const bad of [false, true]) {
      const t = await setupLogin('mcard_message');
      const att = await signHolderDetails({ payload: t.payload, fields: FIELDS, signer });
      const envelope = { ...t.env, holder_details: bad ? { ...att!, fields: { display_name: 'x' } } : att } as unknown as CardMessageEnvelope<'auth_response'>;
      const sent: CardMessageEnvelope<'auth_confirmation'>[] = [];
      const r = await handleLoginMessage({
        envelope, messageId: 'm1', receivedAt: NOW, store: t.store, verifier: t.verifierStub, expectedOrigin: ORIGIN,
        server: t.server, loginServiceCard: SERVICE, keyProvider: t.keyProvider, protocolVersion: '0.1',
        sendConfirmation: async (_to, env) => void sent.push(env),
      });
      expect(r.ok).toBe(true);
      const redeemed = await redeemLoginCode({ code: sent[0]!.payload.content.code, cookieState: t.state, store: t.store, now: NOW });
      expect(redeemed).toMatchObject({ ok: true, presentedCard: PRESENTED, holderDetails: bad ? { present: true, verified: false, fields: {} } : { verified: true, fields: FIELDS } });
    }
  });
});
