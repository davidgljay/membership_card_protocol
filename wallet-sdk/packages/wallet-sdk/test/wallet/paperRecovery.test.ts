import { describe, it, expect } from 'vitest';
import { createPublicKey, verify as nodeVerify } from 'node:crypto';
import {
  derivePaperSigningKey,
  derivePaperWrapKey,
  generatePaperSecret,
  paperRecoveryProof,
  paperRecoveryProofMessage,
  paperSecretToWords,
  paperSheet,
  paperVerifier,
  parsePaperQr,
  recoveryIdsFromPaperQr,
  wordsToPaperSecret,
} from '../../src/wallet/paperRecovery.js';
import { accountWordsToRecoveryIds } from '../../src/wallet/recoveryIds.js';

const hex = (b: Uint8Array) => Buffer.from(b).toString('hex');
const secret = () => Uint8Array.from({ length: 16 }, (_, i) => i);
const input = {
  cardHash: '0x' + '11'.repeat(32),
  backupId: '00000000-0000-4000-8000-000000000001',
  credentialId: 'AQIDBA',
  challenge: 'Y2hhbGxlbmdl',
};
const ids = { cardHash: '11'.repeat(32), backupId: '00000000-0000-4000-8000-000000000001' };

/** An Ed25519 check that shares no code with the SDK (node:crypto, not @noble/curves). */
function nodeEd25519Verify(verifierB64: string, message: Uint8Array, proofB64: string): boolean {
  const spki = Buffer.concat([Buffer.from('302a300506032b6570032100', 'hex'), Buffer.from(verifierB64, 'base64url')]);
  return nodeVerify(null, message, createPublicKey({ key: spki, format: 'der', type: 'spki' }), Buffer.from(proofB64, 'base64url'));
}

describe('paper recovery code (wallet_backup_and_recovery.md §Byte Formats, Recovery proof)', () => {
  it('matches the pinned review 4 test vector (Ed25519)', () => {
    expect(hex(derivePaperSigningKey(secret()))).toBe('2322e9ebe7a41e3ba5007c0bcf9ba325c8ce9822289c9a02d63aec2de2cbfcee');
    expect(paperVerifier(secret())).toBe('hE2KLYlo4Tdkt6yW1e8laBvYN0O4T_Jnt5JqCO8yRd4');
    expect(hex(derivePaperWrapKey(secret()))).toBe('8af871cb920ca4c38e745c52eee6e9641e02f8f34f6c446ab4117dc7c2255b69');
    expect(new TextDecoder().decode(paperRecoveryProofMessage(input))).toBe(
      '{"backup_id":"00000000-0000-4000-8000-000000000001","card_hash":"0x1111111111111111111111111111111111111111111111111111111111111111","challenge":"Y2hhbGxlbmdl","purpose":"paper-recovery","webauthn_credential_id":"AQIDBA"}'
    );
    const proof = paperRecoveryProof(secret(), input);
    expect(proof).toBe('aDjxzDdSvXQcPW_XC0YDet7NNIHb7ZwRIhjDF9xQgBCy4i9HJ3g3VV4rRgpr5TUSX4vk8Sh1WM7BWeq4nxAcDg');
    expect(nodeEd25519Verify(paperVerifier(secret()), paperRecoveryProofMessage(input), proof)).toBe(true);
  });

  it('the verifier is a public key: it cannot make a proof, and the proof binds every field', () => {
    const s = secret();
    // The old HMAC design stored the MAC key itself; now the stored value is a public key,
    // distinct from the signing seed and from the wrap key.
    expect(paperVerifier(s)).not.toBe(Buffer.from(derivePaperSigningKey(s)).toString('base64url'));
    expect(hex(derivePaperSigningKey(s))).not.toBe(hex(derivePaperWrapKey(s)));
    const verifier = paperVerifier(s);
    const base = paperRecoveryProof(s, input);
    for (const k of ['cardHash', 'backupId', 'credentialId', 'challenge'] as const) {
      const changed = { ...input, [k]: input[k] + 'x' };
      expect(paperRecoveryProof(s, changed)).not.toBe(base);
      // The pinned proof does not verify over any changed field.
      expect(nodeEd25519Verify(verifier, paperRecoveryProofMessage(changed), base)).toBe(false);
    }
    // Another secret's proof does not verify under this verifier.
    const other = Uint8Array.from({ length: 16 }, (_, i) => 255 - i);
    expect(nodeEd25519Verify(verifier, paperRecoveryProofMessage(input), paperRecoveryProof(other, input))).toBe(false);
  });

  it('round-trips through 12 words and refuses a bad checksum or a 24-word code', () => {
    const s = generatePaperSecret();
    expect(s.length).toBe(16);
    const words = paperSecretToWords(s);
    expect(words).toHaveLength(12);
    const back = wordsToPaperSecret(words.join(' '));
    expect(back.ok && hex(back.entropy)).toBe(hex(s));
    // A 12-word code has a 4-bit checksum, so a random swap slips through about
    // 1 time in 16 (and then fails at the recovery proof). Check the checksum on
    // fixed secrets whose swapped code is known to be caught, not on a random one.
    const codeFor = (fill: number) =>
      paperSecretToWords(new Uint8Array(16).fill(fill).map((b, i) => (b + i * 37) & 0xff));
    for (const fill of [0x02, 0x03, 0x04]) {
      const fixed = codeFor(fill);
      const sw = [...fixed];
      [sw[0], sw[1]] = [sw[1]!, sw[0]!];
      expect(sw[0]).not.toBe(fixed[0]);
      expect(wordsToPaperSecret(sw).ok).toBe(false);
    }
    // Over 64 fixed codes, the swaps that slip through stay near 1 in 16 (5 of 64 today).
    let slips = 0;
    for (let fill = 0; fill < 64; fill++) {
      const c = codeFor(fill);
      const sw = [...c];
      [sw[0], sw[1]] = [sw[1]!, sw[0]!];
      if (sw[0] !== c[0] && wordsToPaperSecret(sw).ok) slips++;
    }
    expect(slips).toBe(5);
    expect(wordsToPaperSecret([...words, ...words])).toMatchObject({ ok: false });
    expect(() => paperSecretToWords(new Uint8Array(32))).toThrow();
  });
});

describe('paper sheet carries card_hash and backup_id (review 4 part 4)', () => {
  it('matches the pinned sheet vector', () => {
    const sheet = paperSheet(secret(), ids);
    expect(sheet.qr).toBe('mcard-recovery:v2:AAECAwQFBgcICQoLDA0ODxERERERERERERERERERERERERERERERERERERERERERAAAAAAAAQACAAAAAAAAAAQ');
    expect(sheet.words.join(' ')).toBe('abandon amount liar amount expire adjust cage candy arch gather drum buyer');
    expect(sheet.accountWords).toHaveLength(36);
    expect(sheet.accountWords.join(' ')).toBe(
      'baby mass dust captain baby mass dust captain baby mass dust captain baby mass dust captain baby mass dust captain baby mass dust cake ' +
        'abandon abandon abandon abandon advice able abandon abandon abandon abandon abandon adapt'
    );
    expect(sheet.ids).toEqual(ids);
  });

  it('the QR gives back the secret and the ids; the account words give back the ids', () => {
    const sheet = paperSheet(secret(), ids);
    const parsed = parsePaperQr(sheet.qr);
    expect(parsed.ok).toBe(true);
    if (!parsed.ok) return;
    expect(hex(parsed.paperSecret)).toBe(hex(secret()));
    expect(parsed.ids).toEqual(ids);
    expect(recoveryIdsFromPaperQr(sheet.qr)).toEqual(ids);
    expect(accountWordsToRecoveryIds(sheet.accountWords.join(' '))).toEqual({ ok: true, ids });
  });

  it('still reads a v1 code (secret only), and refuses anything else', () => {
    const v1 = 'mcard-recovery:v1:' + Buffer.from(secret()).toString('base64url');
    const parsed = parsePaperQr(v1);
    expect(parsed.ok && hex(parsed.paperSecret)).toBe(hex(secret()));
    expect(parsed.ok && parsed.ids).toBeUndefined();
    expect(recoveryIdsFromPaperQr(v1)).toBeNull();
    expect(parsePaperQr('https://example.com')).toEqual({ ok: false, reason: 'not_a_recovery_code' });
    expect(parsePaperQr('mcard-recovery:v2:AAEC')).toEqual({ ok: false, reason: 'malformed' });
    expect(parsePaperQr('mcard-recovery:v1:' + Buffer.alloc(17).toString('base64url'))).toEqual({ ok: false, reason: 'malformed' });
  });

  it('refuses ids that are not in canonical form', () => {
    expect(() => paperSheet(secret(), { ...ids, cardHash: '0x' + ids.cardHash })).toThrow(/no 0x/);
    expect(() => paperSheet(secret(), { ...ids, cardHash: 'AB'.repeat(32) })).toThrow(/lowercase hex/);
    expect(() => paperSheet(secret(), { ...ids, backupId: 'backup-1' })).toThrow(/lowercase UUID/);
  });
});
