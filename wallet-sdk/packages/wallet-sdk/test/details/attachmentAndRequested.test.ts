// holder_details.md §3, §4, §5, §6; messaging_protocol.md §25; card_protocol_spec.md §4 step 11.
import { describe, it, expect, vi } from 'vitest';
import {
  buildMessagePayload,
  signMessageEnvelope,
  verifyHolderDetails,
  processHolderDetails,
  mlKem768GenerateKeypair,
  decryptRoutingEnvelope,
  type EnvelopeWithDetails,
  type RoutingEnvelope,
} from '@membership-card-protocol/app-sdk';
import {
  buildHolderDetailsAttachment,
  assembleEnvelopeWithDetails,
  canCarryDetails,
  shareSheetDefaults,
  readDetailsRequests,
  fieldsForIssuer,
  sendRequestedDetailsToIssuer,
} from '../../src/index.js';
import { signer, profile, OWN_CARD, ISSUER, PRESS } from './helpers.js';

const msg = (type: 'text' | 'reaction' = 'text', body = 'hi') => buildMessagePayload({
  type, content: (type === 'text' ? { body, format: 'plain', attachments: [] } : { target: 'm', emoji: 'x' }) as never,
  recipients: [ISSUER], senders: [OWN_CARD], protocolVersion: '0.1',
});

describe('buildHolderDetailsAttachment (outgoing)', () => {
  it('carries exactly the chosen fields, signed by the envelope signer and bound to this message', async () => {
    const payload = msg();
    const att = await buildHolderDetailsAttachment({ payload, profile: profile(), chosenFields: ['display_name', 'unit'], signer });
    expect(att!.fields).toEqual({ display_name: 'Ana', unit: '4B' });
    const env = { ...(await signMessageEnvelope(payload, [signer])), holder_details: att! } as EnvelopeWithDetails;
    expect(verifyHolderDetails(env)).toMatchObject({ ok: true, fields: { display_name: 'Ana', unit: '4B' } });
  });

  it('no chosen fields means no attachment at all', async () => {
    expect(await buildHolderDetailsAttachment({ payload: msg(), profile: profile(), chosenFields: [], signer })).toBeNull();
    const env = await assembleEnvelopeWithDetails({ message: { type: 'text', content: { body: 'x', format: 'plain', attachments: [] }, recipients: [ISSUER], senders: [OWN_CARD], protocolVersion: '0.1' }, signer, profile: profile(), chosenFields: [] });
    expect('holder_details' in env).toBe(false);
  });

  it('refuses every automated or low-signal type', async () => {
    const automated = ['reaction', 'read_receipt', 'delete', 'error', 'card_update_notification', 'auth_request', 'auth_confirmation', 'notary_output', 'api.call', 'api.result', 'mcp.tool', 'subcard_sibling_request', 'subcard_sibling_response'];
    for (const type of automated) {
      expect(canCarryDetails(type), type).toBe(false);
      await expect(buildHolderDetailsAttachment({ payload: { ...msg(), type } as never, profile: profile(), chosenFields: ['display_name'], signer }), type).rejects.toThrow(/must not carry/);
    }
    for (const type of ['text', 'reply', 'introduction', 'auth_response', 'holder_details']) expect(canCarryDetails(type), type).toBe(true);
  });

  it('refuses an unknown field name rather than silently dropping it', async () => {
    await expect(buildHolderDetailsAttachment({ payload: msg(), profile: profile(), chosenFields: ['display_name', 'ssn'], signer })).rejects.toThrow(/no field/);
  });

  it('a replay onto another message is rejected, an altered attachment is rejected, and a stripped one leaves the message valid', async () => {
    const a = await assembleEnvelopeWithDetails({ message: { type: 'text', content: { body: 'one', format: 'plain', attachments: [] }, recipients: [ISSUER], senders: [OWN_CARD], protocolVersion: '0.1' }, signer, profile: profile(), chosenFields: ['display_name'] });
    const b = await assembleEnvelopeWithDetails({ message: { type: 'text', content: { body: 'two', format: 'plain', attachments: [] }, recipients: [ISSUER], senders: [OWN_CARD], protocolVersion: '0.1' }, signer });
    expect(verifyHolderDetails(a).ok).toBe(true);
    expect(verifyHolderDetails({ ...b, holder_details: a.holder_details }).ok).toBe(false); // replay
    expect(verifyHolderDetails({ ...a, holder_details: { ...a.holder_details!, fields: { display_name: 'Admin' } } }).ok).toBe(false); // altered
    const { holder_details: _gone, ...stripped } = a;
    expect(stripped.payload).toEqual(a.payload);
    expect(stripped.signatures).toEqual(a.signatures); // message and its signatures untouched
    expect(processHolderDetails(stripped as EnvelopeWithDetails).result.present).toBe(false);
  });
});

describe('shareSheetDefaults (holder_details.md §4, §7)', () => {
  it('on = checked, ask = unchecked and highlighted, off = unchecked', async () => {
    const rows = await shareSheetDefaults(profile({ unit: { value: '4B', share_default: 'on' } }), () => true);
    const by = Object.fromEntries(rows.map((r) => [r.field, r]));
    expect(by['display_name']).toMatchObject({ checked: true, highlight: false });
    expect(by['phone']).toMatchObject({ checked: false, highlight: true });
    expect(by['note']).toMatchObject({ checked: false, highlight: false });
  });
  it('an audience-scoped field is unchecked unless every recipient satisfies it, and unchecked when that cannot be told', async () => {
    const yes = await shareSheetDefaults(profile(), () => true);
    const no = await shareSheetDefaults(profile(), () => false);
    expect(yes.find((r) => r.field === 'unit')).toMatchObject({ checked: true, outsideAudience: false });
    expect(no.find((r) => r.field === 'unit')).toMatchObject({ checked: false, outsideAudience: true });
    expect(no.find((r) => r.field === 'display_name')!.checked).toBe(true); // no audience: unaffected
  });
});

const POLICY = {
  details_requests: [
    { field: 'display_name', purpose: 'So we can greet you', recipients: 'issuer' },
    { field: 'unit', purpose: 'Reach you for repairs', recipients: 'issuer_and_members', audience: { chain_includes: 'building-policy' } },
    { field: 'phone', purpose: 'Emergencies', recipients: 'issuer' },
    { field: 'note', purpose: 'Shown to neighbours', recipients: 'members' },
    { field: 'x-shift', type: 'text', purpose: 'Shift', recipients: 'issuer' },
  ],
};

describe('readDetailsRequests', () => {
  it('reads the policy snapshot and drops malformed entries', () => {
    expect(readDetailsRequests(POLICY)).toHaveLength(5);
    const dirty = { details_requests: [null, 5, { field: 'unit' }, { field: 'unit', purpose: 'p', recipients: 'everyone' }, { field: 'x-a', purpose: 'p', recipients: 'issuer' }, { field: 'unit', purpose: 'p', recipients: 'issuer' }] };
    expect(readDetailsRequests(dirty).map((r) => r.field)).toEqual(['unit']);
    expect(readDetailsRequests({})).toEqual([]);
    expect(readDetailsRequests(null)).toEqual([]);
    expect(readDetailsRequests({ details_requests: 'nope' })).toEqual([]);
  });
});

describe('post-issuance holder_details message (messaging_protocol.md §25)', () => {
  const recipientKem = mlKem768GenerateKeypair();
  const resolveRecipients = async () => [{ subCardHash: 's0', mlKemPublicKey: recipientKem.publicKey }];
  const base = { policy: POLICY, profile: profile({ 'x-shift': { value: 'night', share_default: 'on' } }), ownCard: OWN_CARD, issuerCard: ISSUER, signer, protocolVersion: '0.1', resolveRecipients };

  it('sends only fields requested for the issuer AND chosen: not members-only fields, not unrequested ones, not ask/off fields', async () => {
    const sent: RoutingEnvelope[][] = [];
    // display_name (on), x-shift (on): chosen by default. unit is audience-scoped (no callback -> excluded). phone is ask. note is members-only.
    const r = await sendRequestedDetailsToIssuer({ ...base, send: async (e) => void sent.push(e) });
    expect(r).toMatchObject({ sent: true, fields: ['display_name', 'x-shift'] });
    const delivered = decryptRoutingEnvelope(sent[0]![0]!, recipientKem.secretKey) as EnvelopeWithDetails;
    expect(delivered.payload).toMatchObject({ type: 'holder_details', content: { reason: 'requested_at_setup' }, recipients: [ISSUER], senders: [OWN_CARD] });
    const check = verifyHolderDetails(delivered);
    expect(check.ok && check.fields).toEqual({ display_name: 'Ana', 'x-shift': 'night' });
    expect(JSON.stringify(delivered)).not.toContain('+1415'); // phone (ask) never rode along
    expect(JSON.stringify(delivered)).not.toContain('"hi"'); // note (members only)
    expect(sent).toHaveLength(1);
    expect(sent[0]![0]!.to).toBe(ISSUER);
  });

  it('the holder\'s explicit share-sheet choice wins: it can add an `ask` field and drop an `on` one, but never a field not requested for the issuer', async () => {
    const r = await sendRequestedDetailsToIssuer({ ...base, chosenFields: ['phone', 'note', 'unit'], send: async () => {} });
    expect(r).toMatchObject({ sent: true, fields: ['unit', 'phone'] });
  });

  it('audience-scoped requested fields are included by default only when the issuer meets the audience', async () => {
    const yes = await fieldsForIssuer({ requests: readDetailsRequests(POLICY), profile: base.profile, audienceSatisfied: () => true });
    expect(yes).toContain('unit');
    const no = await fieldsForIssuer({ requests: readDetailsRequests(POLICY), profile: base.profile, audienceSatisfied: () => false });
    expect(no).not.toContain('unit');
  });

  it('sends nothing when the holder declined every requested field (a card with no details completes normally)', async () => {
    const send = vi.fn();
    expect(await sendRequestedDetailsToIssuer({ ...base, chosenFields: [], send })).toEqual({ sent: false, reason: 'no_requested_fields_chosen' });
    expect(await sendRequestedDetailsToIssuer({ ...base, profile: { ...base.profile, fields: {} }, send })).toMatchObject({ sent: false });
    expect(await sendRequestedDetailsToIssuer({ ...base, policy: {}, send })).toMatchObject({ sent: false });
    expect(send).not.toHaveBeenCalled();
  });

  it('never goes to the press', async () => {
    const send = vi.fn();
    await expect(sendRequestedDetailsToIssuer({ ...base, issuerCard: PRESS, pressCard: `0x${PRESS.toUpperCase()}`, send })).rejects.toThrow(/never sent to the press/);
    expect(send).not.toHaveBeenCalled();
  });
});
