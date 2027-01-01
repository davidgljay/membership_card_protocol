// SPDX-License-Identifier: Apache-2.0
// Matrix rows (package ver): 105 (V0), and the e2e row 3 that needs only the verifier (a relay that logs everything learns no content key).
import { describe, it, expect } from 'vitest';
import { b64u, canonBytes, genRecipient, hex, unb64u, type Recipient } from '../../press-core/src/index.js';
import { scene, type CardCtx, type Scene } from './harness.js';
import { buildPresentation, sealKeyFor, openSealedKey, type SealedKey } from '../src/index.js';

const VERIFIER = 'verifier.example';
async function ready() {
  const s = await scene(); const m = await s.member('Alice', 61);
  const recipient = genRecipient();
  const v = s.verifierWith({ recipient, verifierId: VERIFIER });
  const sealFor = (c: CardCtx) => sealKeyFor(recipient.publicKey, { net: 'mcp-test-net', card: c.p.card, version: c.version, nonce: c.head!.proofBlob.header.nonce }, c.K);
  const show = (o: { nonce?: string; verifier?: string; purpose?: string; issuedAt?: number; statement?: unknown; sealed?: SealedKey; net?: string; sk?: Uint8Array; statementSigned?: unknown } = {}) => {
    const sealed = o.sealed ?? sealFor(m);
    const statement = o.statement ?? { type: 'message', holder: m.p.scid, text: 'hello' };
    const p = buildPresentation({ net: o.net ?? 'mcp-test-net', holder: m.p.card, subObj: null, verifier: o.verifier ?? VERIFIER, nonce: o.nonce ?? v.nonces.issue(), purpose: o.purpose ?? 'statement',
      issuedAt: o.issuedAt ?? s.w.now, sealed, statement: o.statementSigned ?? statement, sk: o.sk ?? m.p.sig.secretKey });
    return { presentation: p, statement, scid: m.p.scid, sealed: [sealed] };
  };
  return { s, m, v, recipient, sealFor, show };
}

describe('V0: a presentation is bound to the verifier (PCF 2.2)', () => {
  it('105: a good presentation opens the card with the sealed key and returns valid', async () => {
    const { v, m, show } = await ready();
    const r = await v.verifyStatement(show());
    expect(r.ok).toBe(true); expect(r.card).toBe(m.p.card);
    expect(r.card_result?.result).toBe('valid');
    expect(r.checks.map((c) => c.id)).toEqual(expect.arrayContaining(['V0', 'SIGNATURE']));
  });
  it('105: forwarded to another verifier, a reused or unknown nonce, a wrong net, a wrong key_hash, a stale issued_at, an altered statement are refused', async () => {
    const { v, s, show, sealFor, m } = await ready();
    expect((await v.verifyStatement(show({ verifier: 'someone.else' }))).code).toBe('PRESENTATION_INVALID');
    const once = show(); expect((await v.verifyStatement(once)).ok).toBe(true);
    expect((await v.verifyStatement(once)).code).toBe('NONCE_UNKNOWN');                       // reused
    expect((await v.verifyStatement(show({ nonce: b64u(new Uint8Array(16).fill(1)) }))).code).toBe('NONCE_UNKNOWN');   // unknown
    expect((await v.verifyStatement(show({ net: 'other-net' }))).code).toBe('PRESENTATION_INVALID');
    const other = sealFor(m); const swapped = show({ sealed: other }); swapped.sealed = [{ ...other, env: { ...other.env, sealed: b64u(new Uint8Array(unb64u(other.env.sealed)).fill(7)) } }];
    expect((await v.verifyStatement(swapped)).code).toBe('PRESENTATION_INVALID');          // key_hash does not match the key received
    expect((await v.verifyStatement(show({ issuedAt: s.w.now - 3_600_000 }))).code).toBe('PRESENTATION_INVALID');   // stale
    const tampered = show(); tampered.statement = { type: 'message', holder: m.p.scid, text: 'other' };
    expect((await v.verifyStatement(tampered)).code).toBe('PRESENTATION_INVALID');         // statement_hash
  });
  it('L5: a verifier with no id accepts nothing; a presentation made for another purpose than the one asked for is refused', async () => {
    const { s, show, recipient } = await ready();
    const anon = s.verifierWith({ recipient });                              // no verifierId
    const r = show({ verifier: '' }); r.presentation.nonce = anon.nonces.issue();
    expect((await anon.verifyStatement(r)).code).toBe('PRESENTATION_INVALID');
    const { v: v2, show: show2 } = await ready();
    expect((await v2.verifyStatement({ ...show2({ purpose: 'login' }), purpose: 'statement' })).code).toBe('PRESENTATION_INVALID');
    expect((await v2.verifyStatement({ ...show2({ purpose: 'login' }), purpose: 'login' })).ok).toBe(true);
  });
  it('105: a one-way message with no verifier nonce signs its recipients and is never accepted as live proof', async () => {
    const { v, show } = await ready();
    const r = await v.verifyStatement(show({ verifier: 'multi:' + hex(new Uint8Array(32)) }));
    expect(r.ok).toBe(false); expect(r.code).toBe('PRESENTATION_INVALID');
  });
  it('2.3 step 2: a statement made now must be signed with the card\'s current key; a key from before a key change is refused', async () => {
    const { v, s, m, show } = await ready();
    const oldSk = m.p.sig.secretKey;
    await s.w.advance(1000);
    expect((await s.w.rotateKeys(m)).ok).toBe(true);
    const r = await v.verifyStatement(show({ sk: oldSk }));
    expect(r.ok).toBe(false); expect(r.code).toBe('SIGNATURE_INVALID');
    expect((await v.verifyStatement(show({ sk: m.p.sig.secretKey }))).ok).toBe(true);
  });
  it('2.3 step 1: the holder must equal the card id computed from the DID identifier', async () => {
    const { v, show } = await ready();
    const p = show(); p.scid = 'QmSomeoneElse01';
    expect((await v.verifyStatement(p)).code).toBe('PRESENTATION_INVALID');
  });
  it('3: showing a card through a logging relay leaks no content key: what the relay carried holds neither the key nor anything that opens the card', async () => {
    const { v, m, recipient, show } = await ready();
    const shown = show();
    const relayLog = JSON.stringify(shown);                     // the relay sees the whole message
    for (const needle of [hex(m.K), b64u(m.K), Buffer.from(m.K).toString('base64')]) expect(relayLog).not.toContain(needle);
    // only the recipient's secret opens the sealed key; a stranger's does not
    expect(openSealedKey(genRecipient(), 'mcp-test-net', shown.sealed[0]!)).toBeNull();
    expect(Buffer.from(openSealedKey(recipient, 'mcp-test-net', shown.sealed[0]!)!).equals(Buffer.from(m.K))).toBe(true);
    expect((await v.verifyStatement(shown)).ok).toBe(true);
    void canonBytes;
  });
});
void (null as unknown as Recipient); void (null as unknown as Scene);
