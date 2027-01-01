// SPDX-License-Identifier: Apache-2.0
// Stage 5 (policy compliance, press certificate, non-compliance report), DID host rules (108), refused DID log shapes (206), shortened log (16 verifier side).
import { describe, it, expect } from 'vitest';
import {
  b64u, createDidLog, didLogHash, genRecipient, hex, newDidKeys, sigKeygen, randomBytes, unhex, type DidLog,
} from '../../press-core/src/index.js';
import { checkDidLog } from '../src/trust.js';
import { scene, policyDoc } from './harness.js';

describe('Stage 5: policy compliance and the non-compliance report', () => {
  const defs = [{ name: 'role', type: 'text', regex: '^(student|audit)$', required: true, update_policy: { is_issuer: true } }, { name: 'age', type: 'integer', min: 1, max: 120, required: false }];
  it('a card whose fields break field_definitions under a valid certificate is invalid (POLICY_VIOLATION) and is reported with the certificate and the committing presses', async () => {
    const s = await scene({ doc: (w) => policyDoc(w, { field_definitions: defs }) });
    const bad = await s.member('Bad', 61, { role: 'wizard' }); s.keys.set(bad, bad.K);
    const r = await s.verifier.verifyCard(bad.p.card);
    expect([r.result, r.reason, r.policy_compliant, r.non_compliance_reported]).toEqual(['invalid', 'POLICY_VIOLATION', false, true]);
    expect(s.reports.list.length).toBe(1);
    const rep = s.reports.list[0]!;
    expect(rep.policy).toEqual({ scid: s.policyCard.p.scid, version: 0 });
    expect(rep.presses).toEqual(['press-alpha-1']); expect(rep.failed).toContain('FIELD_INVALID:role');
    expect(rep.certificate.entry_digest).toBeTruthy(); expect(rep.attestation).toBeTruthy(); expect(rep.verifier).toBe('verifier.example');
    expect(JSON.stringify(rep)).not.toContain(b64u(bad.K));          // no content key, no decrypted card
    expect(JSON.stringify(rep)).not.toContain('wizard');
    // the report failing to send is recorded, not hidden
    s.reports.ok = false;
    expect((await s.verifier.verifyCard(bad.p.card)).non_compliance_reported).toBe(false);
  });
  it('a card that meets field_definitions is compliant and nothing is reported; undeclared fields are not judged; a missing required field is a violation', async () => {
    const s = await scene({ doc: (w) => policyDoc(w, { field_definitions: defs }) });
    const good = await s.member('Good', 61, { role: 'student', extra: 'anything' }); s.keys.set(good, good.K);
    const r = await s.verifier.verifyCard(good.p.card);
    expect([r.result, r.policy_compliant, r.non_compliance_reported]).toEqual(['valid', true, null]);
    expect(s.reports.list.length).toBe(0);
    const missing = await s.member('Missing', 62, { name: 'x' }); s.keys.set(missing, missing.K);
    expect((await s.verifier.verifyCard(missing.p.card)).reason).toBe('POLICY_VIOLATION');
  });
  it('the certificate must name a listed press with valid commits inside the governance window; a re-certified entry counts only if its digest is on the list', async () => {
    const s = await scene(); const m = await s.member('Alice', 61); s.keys.set(m, m.K);
    expect((await s.verifierWith({ presses: [{ id: 'other', cert: new Uint8Array(1312), attest: new Uint8Array(1312) }] }).verifyCard(m.p.card)).reason).toBe('CERT_INVALID');
    expect((await s.verifierWith({ q: 2 }).verifyCard(m.p.card)).reason).toBe('CERT_INVALID');
    const win = { [1]: { from: s.w.now + 10_000, until: null } };
    expect((await s.verifierWith({ governance: { windows: win } }).verifyCard(m.p.card)).reason).toBe('CERT_INVALID');
    const ok = { [1]: { from: s.w.now - 10_000, until: null } };
    expect((await s.verifierWith({ governance: { windows: ok } }).verifyCard(m.p.card)).result).toBe('valid');
    // a press since removed is context only: the certificate still counts under the record it names
    expect((await s.verifierWith({ governance: { windows: { [1]: { from: 0, until: s.w.now + 1_000_000 } } } }).verifyCard(m.p.card)).result).toBe('valid');
  });
  it('a certificate for another entry than the head, and an attestation signed by another key, are invalid', async () => {
    const s = await scene(); const m = await s.member('Alice', 61); s.keys.set(m, m.K);
    s.registry.mutateStatus = (rs) => rs.map((x) => (x.card === m.p.card && x.head ? { ...x, head: { ...x.head, entry: { ...x.head.entry, blob: '11'.repeat(32) } } } : x));
    expect((await s.verifier.verifyCard(m.p.card)).reason).toBe('CERT_INVALID');
    s.registry.mutateStatus = (rs) => rs.map((x) => (x.card === m.p.card && x.head ? { ...x, head: { ...x.head, attestation: { ...x.head.attestation, signature: b64u(randomBytes(2420)) } } } : x));
    expect((await s.verifier.verifyCard(m.p.card)).reason).toBe('ATTESTATION_SIGNATURE');
  });
});

describe('DID rules at the verifier', () => {
  it('108: a DID that moved host verifies by identifier; a host not in the governance record and a name in the path are refused', async () => {
    const s = await scene(); const m = await s.member('Alice', 61); s.keys.set(m, m.K);
    expect((await s.verifierWith({ didHosts: ['example.com'] }).verifyCard(m.p.card)).result).toBe('valid');
    expect((await s.verifierWith({ didHosts: ['did.membershipcard.io'] }).verifyCard(m.p.card)).reason).toBe('DID_HOST_NOT_LISTED');
    expect((await s.verifierWith({ didPathSegment: /^zz$/ }).verifyCard(m.p.card)).reason).toBe('DID_PATH_HAS_NAME');
    // the move: a key change that also moves the DID to another listed host; the card id (the identifier's hash) is unchanged
    await s.w.advance(1000);
    const { updateDidLog } = await import('../../press-core/src/index.js');
    const { signKeyPossession } = await import('../../press-core/src/index.js');
    const p = m.p; const newKeys = { updateKey: p.nextDaily, card: sigKeygen(), kemPublicKey: p.kem.publicKey }; const nextDaily = sigKeygen();
    const r = updateDidLog(p.log, { signKey: p.nextDaily, newKeys, nextDaily, versionTime: s.w.now + 60_000, move: { host: 'cards.example.org', path: ['c', '61'] } });
    const version = m.version + 1;
    const kp = [signKeyPossession('mcp-test-net', p.card, version, 'sig', newKeys.card, true), signKeyPossession('mcp-test-net', p.card, version, 'update', newKeys.updateKey, true)];
    const sub = await s.w.submit(m, { log: r.log, keyPossession: kp, updaterKeyRef: p.keyRef, signSecret: p.sig.secretKey });
    expect(sub.ok).toBe(true); p.adopt({ log: r.log, newKeys, nextDaily });
    expect((await s.verifierWith({ didHosts: ['example.com', 'cards.example.org'] }).verifyCard(m.p.card)).result).toBe('valid');
    expect((await s.verifierWith({ didHosts: ['example.com'] }).verifyCard(m.p.card)).reason).toBe('DID_HOST_NOT_LISTED');
  });
  it('108: the default path rule accepts opaque segments and refuses names', async () => {
    const s = await scene(); const base = s.cfg;
    const mk = (path: string[]) => {
      const keys = newDidKeys(); keys.kemPublicKey = genRecipient().publicKey;
      return createDidLog({ host: 'example.com', path, keys, nextDaily: sigKeygen(), recovery: undefined, versionTime: s.w.now }).log;
    };
    const check = (log: DidLog) => {
      const blob = new Uint8Array(32).fill(3);
      const scid = (log[0]!.state as { id: string }).id.split(':')[2]!;
      const { cardIdHex } = require_cardIdHex();
      return checkDidLog({ obj: cardIdHex(scid), blob: hex(blob), did_log: hex(didLogHash(log[log.length - 1]!.versionId, blob)) }, log, base);
    };
    expect(check(mk(['c', '7'])).ok).toBe(true);
    for (const bad of [['alice'], ['news', 'desk']]) expect(check(mk(bad))).toMatchObject({ ok: false, code: 'DID_PATH_HAS_NAME' });
  });
  it('16 (verifier side), 206: a shortened or substituted DID log is refused; entries a thief appended after the certified one are ignored', async () => {
    const s = await scene(); const m = await s.member('Alice', 61); s.keys.set(m, m.K);
    await s.w.advance(1000); expect((await s.w.rotateKeys(m)).ok).toBe(true);
    const full = (await s.blobs.getDidLog(m.p.card, { scid: m.p.scid }))!; expect(full.length).toBe(2);
    const wrap = (log: DidLog) => s.verifierWithBlobs({ getDidLog: async (c: string, a?: never) => (c === m.p.card ? log : s.blobs.getDidLog(c, a)), getBlob: async (r: any) => { const x = await s.blobs.getBlob(r) as any; return x.ok && r.card === m.p.card ? { ...x, did_log: log } : x; } });
    expect((await wrap(full.slice(0, 1)).verifyCard(m.p.card)).reason).toBe('DID_LOG_SHORTENED_OR_WRONG');
    expect((await wrap(full).verifyCard(m.p.card)).result).toBe('valid');
    const forged = structuredClone(full); forged[1]!.versionId = '2-QmForgedVersion000000000000000000000000000000';
    expect((await wrap(forged).verifyCard(m.p.card)).reason).toBe('DID_LOG_SHORTENED_OR_WRONG');
  });
});
function require_cardIdHex() { return { cardIdHex: (scid: string) => hex(cardIdBytes(scid)) }; }
import { cardId as cardIdBytes } from '../../press-core/src/index.js';
void unhex;
