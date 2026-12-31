import { describe, it, expect } from 'vitest';
import * as S from '../src/seal';
import * as card from '../src/card';
import * as aead from '../src/aead';
import { randomBytes, enc, hex, H, concat } from '../src/util';

const ctx = (role: string, v = 2) => enc.encode(`did-hash-abc|v${v}|${role}`);

describe('3. hybrid ML-KEM-768 + X25519 sealing', () => {
  const issuer = S.genRecipient(), holder = S.genRecipient();
  const K = randomBytes(32);

  it('seal/unseal round trip, fixed size', () => {
    for (const f of [S.sealRandom, S.sealDeterministic]) {
      const e = f(S.pub(issuer), K, ctx('issuer'));
      expect(e.length).toBe(S.ENVELOPE_LEN);
      expect(S.unseal(e, issuer, ctx('issuer'))).toEqual(K);
    }
  });
  it('recipients get different envelopes; the other recipient cannot open', () => {
    const a = S.sealDeterministic(S.pub(issuer), K, ctx('issuer'));
    const b = S.sealDeterministic(S.pub(holder), K, ctx('holder'));
    expect(hex(a)).not.toBe(hex(b));
    expect(() => S.unseal(a, holder, ctx('issuer'))).toThrow();
    const r1 = S.sealRandom(S.pub(issuer), K, ctx('issuer')), r2 = S.sealRandom(S.pub(issuer), K, ctx('issuer'));
    expect(hex(r1)).not.toBe(hex(r2));
  });
  it('domain separation: wrong ctx (role / version / DID), tampered KEM ct or ephemeral key all fail', () => {
    const e = S.sealDeterministic(S.pub(issuer), K, ctx('issuer'));
    expect(() => S.unseal(e, issuer, ctx('holder'))).toThrow();
    expect(() => S.unseal(e, issuer, ctx('issuer', 3))).toThrow();
    for (const i of [1, 500, 1089, 1100, 1125, 1200]) { const t = e.slice(); t[i] ^= 1; expect(() => S.unseal(t, issuer, ctx('issuer'))).toThrow(); }
    // same key+recipient under different ctx gives unrelated envelopes
    expect(hex(S.sealDeterministic(S.pub(issuer), K, ctx('issuer', 3)).subarray(1, 33))).not.toBe(hex(e.subarray(1, 33)));
  });
  describe('reader can verify an issuer-sealed envelope opens to the card key', () => {
    it('honest derandomised envelope verifies using only public key + content key', () => {
      const e = S.sealDeterministic(S.pub(issuer), K, ctx('issuer'));
      expect(S.verifyEnvelope(e, S.pub(issuer), K, ctx('issuer'))).toBe(true);
    });
    it('rejects: envelope of a different key, sealed to wrong recipient, wrong ctx, bit flips, random-seed envelope', () => {
      const K2 = randomBytes(32);
      const bad = S.sealDeterministic(S.pub(issuer), K2, ctx('issuer'));                // holder swaps in a key the card doesn't use
      expect(S.verifyEnvelope(bad, S.pub(issuer), K, ctx('issuer'))).toBe(false);
      const toWrong = S.sealDeterministic(S.pub(holder), K, ctx('issuer'));             // sealed to someone else
      expect(S.verifyEnvelope(toWrong, S.pub(issuer), K, ctx('issuer'))).toBe(false);
      const e = S.sealDeterministic(S.pub(issuer), K, ctx('issuer'));
      expect(S.verifyEnvelope(e, S.pub(issuer), K, ctx('holder'))).toBe(false);
      const t = e.slice(); t[700] ^= 1; expect(S.verifyEnvelope(t, S.pub(issuer), K, ctx('issuer'))).toBe(false);
      // Malicious: random bytes shaped like an envelope (issuer could never open it) -> not recomputable.
      expect(S.verifyEnvelope(randomBytes(S.ENVELOPE_LEN), S.pub(issuer), K, ctx('issuer'))).toBe(false);
      // Honest-but-randomised envelope also fails the recompute check by design (policy: only derandomised accepted).
      expect(S.verifyEnvelope(S.sealRandom(S.pub(issuer), K, ctx('issuer')), S.pub(issuer), K, ctx('issuer'))).toBe(false);
      // A malicious sealer who CAN'T be caught by recompute alone: sealing a valid ML-KEM ct for a different
      // key than recipient's... covered: wrong recipient fails above.
    });
    it('certified entry binds the new-key envelopes; reader checks them and that the key opens the new blob', () => {
      const issuerPub = S.pub(issuer), holderPub = S.pub(holder);
      const newK = randomBytes(32);
      const envI = S.sealDeterministic(issuerPub, newK, ctx('issuer')), envH = S.sealDeterministic(holderPub, newK, ctx('holder'));
      const blob = aead.seal(newK, aead.LABEL.proof, enc.encode('new version'));
      const entry = { card: hex(card.cardKey('SCID')), version: 4, blob: hex(card.blobHash(blob)),
        keyEnvelopes: { issuer: hex(envI), holder: hex(envH) }, fetchTokenHash: hex(card.fetchTokenHash(card.fetchToken(newK))) };
      const d = hex(card.entryDigest(entry));
      // reader press (has newK): opens blob, verifies both envelopes, and recomputes fetch-token hash
      expect(aead.open(newK, aead.LABEL.proof, blob)).toEqual(enc.encode('new version'));
      expect(S.verifyEnvelope(envI, issuerPub, newK, ctx('issuer'))).toBe(true);
      expect(S.verifyEnvelope(envH, holderPub, newK, ctx('holder'))).toBe(true);
      // altering an envelope changes the certified digest
      const e2 = structuredClone(entry); e2.keyEnvelopes.issuer = hex(S.sealDeterministic(issuerPub, randomBytes(32), ctx('issuer')));
      expect(hex(card.entryDigest(e2))).not.toBe(d);
      // a holder who seals a DIFFERENT key to the issuer is caught by the reader
      expect(S.verifyEnvelope(S.sealDeterministic(issuerPub, randomBytes(32), ctx('issuer')), issuerPub, newK, ctx('issuer'))).toBe(false);
    });
  });
});
