// protocol-objects.md §36 HolderDetailsAttachment; holder_details.md §1, §5;
// messaging_protocol.md Common Envelope. Plan step 1.11 done-when: a replayed
// or altered attachment is rejected, a stripped one still verifies the
// message, and automated message types never carry them.
import { describe, it, expect } from 'vitest';
import { mlDsa44GenerateKeypair, mlDsa44Sign, mlDsa44Verify } from '../../src/crypto/mldsa.js';
import { keccak256 } from '../../src/crypto/hashes.js';
import { canonicalize } from '../../src/crypto/canonicalize.js';
import { bytesToBase64Url, base64UrlToBytes } from '../../src/util/base64url.js';
import { buildMessagePayload, signMessageEnvelope, messageId, type EnvelopeSigner, type MessagePayload } from '../../src/messaging/envelope.js';
import {
  signHolderDetails,
  verifyHolderDetails,
  attachHolderDetails,
  stripHolderDetails,
  detailsAllowedFor,
  detailsMessageId,
  holderDetailsFieldsProblem,
  type HolderDetailsAttachment,
} from '../../src/messaging/holderDetails.js';

const signerFrom = (kp: { publicKey: Uint8Array; secretKey: Uint8Array }): EnvelopeSigner => ({
  publicKey: kp.publicKey,
  sign: (m) => mlDsa44Sign(kp.secretKey, m),
});
const holder = mlDsa44GenerateKeypair();
const other = mlDsa44GenerateKeypair();
const HOLDER = signerFrom(holder);

function payload(body = 'hello', type: 'text' | 'reaction' | 'holder_details' = 'text'): MessagePayload {
  const content = type === 'text' ? { body, format: 'plain', attachments: [] } : type === 'reaction' ? { target: 'm', emoji: '👍' } : { reason: 'shared' };
  return buildMessagePayload({
    type, content: content as never, recipients: ['a'.repeat(64)], senders: [keccak256(holder.publicKey)], protocolVersion: '0.1', timestamp: '2026-12-13T00:00:00Z',
  });
}
const FIELDS = { display_name: 'Ana', pronouns: 'she/her', unit: '4B' };

async function signedWithDetails(p = payload(), fields: Record<string, unknown> = FIELDS) {
  const env = await signMessageEnvelope(p, [HOLDER]);
  const att = await signHolderDetails({ payload: p, fields: fields as never, signer: HOLDER, sharedAt: '2026-12-13T00:00:01Z' });
  return attachHolderDetails(env, att);
}

describe('HolderDetailsAttachment (§36)', () => {
  it('signs over canonical JSON of every field but signature, bound to the message by base64url message_id', async () => {
    const env = await signedWithDetails();
    const a = env.holder_details!;
    expect(a.message_id).toBe(bytesToBase64Url(Buffer.from(messageId(env.payload), 'hex')));
    expect(a.public_key).toBe(bytesToBase64Url(holder.publicKey));
    const { signature, ...body } = a;
    expect(mlDsa44Verify(holder.publicKey, canonicalize(body), base64UrlToBytes(signature))).toBe(true);
    expect(verifyHolderDetails(env)).toEqual({ ok: true, fields: FIELDS, sharedAt: '2026-12-13T00:00:01Z', signerPublicKey: a.public_key });
  });

  it('is outside the payload: the message ID and envelope signature are the same with or without it', async () => {
    const env = await signedWithDetails();
    const bare = stripHolderDetails(env);
    expect('holder_details' in bare).toBe(false);
    expect(messageId(bare.payload)).toBe(messageId(env.payload));
    expect(mlDsa44Verify(holder.publicKey, canonicalize(bare.payload), base64UrlToBytes(bare.signatures[0]!.signature))).toBe(true);
    expect(verifyHolderDetails(bare)).toEqual({ ok: false, reason: 'no attachment' });
  });

  it('rejects an attachment replayed onto another message', async () => {
    const first = await signedWithDetails(payload('first'));
    const second = await signMessageEnvelope(payload('second'), [HOLDER]);
    const replayed = { ...second, holder_details: first.holder_details };
    expect(verifyHolderDetails(replayed)).toMatchObject({ ok: false, reason: 'message_id does not match this envelope' });
  });

  it('rejects an attachment whose message_id is rewritten to the new message (signature no longer covers it)', async () => {
    const first = await signedWithDetails(payload('first'));
    const p2 = payload('second');
    const second = await signMessageEnvelope(p2, [HOLDER]);
    const forged = { ...second, holder_details: { ...first.holder_details!, message_id: detailsMessageId(p2) } };
    expect(verifyHolderDetails(forged)).toMatchObject({ ok: false, reason: 'signature does not verify' });
  });

  it('rejects altered fields, shared_at, or an added field', async () => {
    const env = await signedWithDetails();
    const a = env.holder_details!;
    expect(verifyHolderDetails({ ...env, holder_details: { ...a, fields: { ...a.fields, display_name: 'Mallory' } } }).ok).toBe(false);
    expect(verifyHolderDetails({ ...env, holder_details: { ...a, shared_at: '2027-01-01T00:00:00Z' } }).ok).toBe(false);
    expect(verifyHolderDetails({ ...env, holder_details: { ...a, fields: { ...a.fields, 'x-extra': 'y' } } }).ok).toBe(false);
    expect(verifyHolderDetails({ ...env, holder_details: { ...a, extra: 1 } as unknown as HolderDetailsAttachment }).ok).toBe(false);
  });

  it('rejects an attachment signed by a key that did not sign the envelope, even if self-consistent', async () => {
    const p = payload();
    const env = await signMessageEnvelope(p, [HOLDER]);
    const att = (await signHolderDetails({ payload: p, fields: FIELDS, signer: signerFrom(other) }))!;
    expect(() => attachHolderDetails(env, att)).toThrow(/envelope signers/);
    expect(verifyHolderDetails({ ...env, holder_details: att })).toMatchObject({ ok: false, reason: 'not signed by an envelope signer' });
  });

  it('a garbage signature or key is a discard, not a throw', async () => {
    const env = await signedWithDetails();
    const a = env.holder_details!;
    expect(verifyHolderDetails({ ...env, holder_details: { ...a, signature: 'AAAA' } }).ok).toBe(false);
    expect(verifyHolderDetails({ ...env, holder_details: { ...a, signature: '***' } }).ok).toBe(false);
  });
});

describe('message types (holder_details.md §5)', () => {
  it('automated and low-signal types never carry details', () => {
    for (const t of ['reaction', 'read_receipt', 'delete', 'error', 'card_update_notification', 'auth_request', 'auth_confirmation', 'notary_output', 'api.call', 'mcp.tool', 'subcard_sibling_rotated']) {
      expect(detailsAllowedFor(t)).toBe(false);
    }
    for (const t of ['text', 'reply', 'introduction', 'auth_response', 'holder_details', 'card_offer_accepted']) expect(detailsAllowedFor(t)).toBe(true);
  });

  it('refuses to sign for an automated type, and a recipient discards one attached anyway', async () => {
    const p = payload('', 'reaction');
    await expect(signHolderDetails({ payload: p, fields: FIELDS, signer: HOLDER })).rejects.toThrow(/must not carry/);
    // Forge one by signing as if allowed.
    const env = await signMessageEnvelope(p, [HOLDER]);
    const body = { message_id: detailsMessageId(p), fields: FIELDS, shared_at: '2026-12-13T00:00:00Z', public_key: bytesToBase64Url(holder.publicKey) };
    const att = { ...body, signature: bytesToBase64Url(mlDsa44Sign(holder.secretKey, canonicalize(body))) };
    expect(verifyHolderDetails({ ...env, holder_details: att })).toMatchObject({ ok: false });
  });

  it('a holder_details message carries its details the same way', async () => {
    const env = await signedWithDetails(payload('', 'holder_details'));
    expect(verifyHolderDetails(env).ok).toBe(true);
  });

  it('no fields → no attachment', async () => {
    expect(await signHolderDetails({ payload: payload(), fields: {}, signer: HOLDER })).toBeNull();
    const env = await signMessageEnvelope(payload(), [HOLDER]);
    expect('holder_details' in attachHolderDetails(env, null)).toBe(false);
  });
});

describe('field validation (holder_details.md §1)', () => {
  const key = bytesToBase64Url(new Uint8Array(32).fill(7));
  const photo = { url: 'https://wallet.example.org/photos/r4nd0m', key, sha256: key, type: 'image/webp' };
  it('accepts the standard fields and x- custom scalars', () => {
    expect(holderDetailsFieldsProblem({ display_name: 'Ana', photo, phone: '+14155550100', email: 'ana@example.org', note: '', 'x-shift': 'nights', 'x-floor': 3, 'x-ok': true })).toBeNull();
  });
  it('rejects bad values and unknown names', () => {
    const bad: Record<string, unknown>[] = [
      {},
      { display_name: '' },
      { display_name: 'a'.repeat(101) },
      { pronouns: 'a'.repeat(41) },
      { note: 'a'.repeat(501) },
      { phone: '4155550100' },
      { email: 'not an email' },
      { photo: { ...photo, url: 'http://wallet.example.org/p' } },
      { photo: { ...photo, key: bytesToBase64Url(new Uint8Array(16)) } },
      { photo: { ...photo, type: 'image/png' } },
      { photo: { ...photo, extra: 1 } },
      { recipient_pubkey: 'x' },
      { policy_id: 'x' },
      { 'x-obj': { a: 1 } },
      { 'x-Bad': 'y' },
    ];
    for (const f of bad) expect(holderDetailsFieldsProblem(f)).not.toBeNull();
  });
});
