import { describe, it, expect } from 'vitest';
import {
  derivePaperRecoveryMacKey,
  derivePaperWrapKey,
  generatePaperSecret,
  paperRecoveryProof,
  paperRecoveryProofMessage,
  paperSecretToWords,
  paperVerifier,
  wordsToPaperSecret,
} from '../../src/wallet/paperRecovery.js';

const hex = (b: Uint8Array) => Buffer.from(b).toString('hex');
const secret = () => Uint8Array.from({ length: 16 }, (_, i) => i);
const input = {
  cardHash: '0x' + '11'.repeat(32),
  backupId: '00000000-0000-4000-8000-000000000001',
  credentialId: 'AQIDBA',
  challenge: 'Y2hhbGxlbmdl',
};

describe('paper recovery code (wallet_backup_and_recovery.md §Byte Formats, Recovery proof)', () => {
  it('matches the pinned test vector', () => {
    expect(hex(derivePaperRecoveryMacKey(secret()))).toBe('801548b20b80ddf56baba5e0644e1bff3f52867b8b8528d0b8bc5088d98330cd');
    expect(paperVerifier(secret())).toBe('gBVIsguA3fVrq6XgZE4b_z9ShnuLhSjQuLxQiNmDMM0');
    expect(hex(derivePaperWrapKey(secret()))).toBe('8af871cb920ca4c38e745c52eee6e9641e02f8f34f6c446ab4117dc7c2255b69');
    expect(new TextDecoder().decode(paperRecoveryProofMessage(input))).toBe(
      '{"backup_id":"00000000-0000-4000-8000-000000000001","card_hash":"0x1111111111111111111111111111111111111111111111111111111111111111","challenge":"Y2hhbGxlbmdl","purpose":"paper-recovery","webauthn_credential_id":"AQIDBA"}'
    );
    expect(paperRecoveryProof(secret(), input)).toBe('eV2tB-D9V50hGR6v_OjLR8BFNcagpe6eK7gw7WptMcA');
  });

  it('the verifier and the wrap key are independent, and the proof binds every field', () => {
    const s = generatePaperSecret();
    expect(s.length).toBe(16);
    expect(hex(derivePaperRecoveryMacKey(s))).not.toBe(hex(derivePaperWrapKey(s)));
    const base = paperRecoveryProof(s, input);
    for (const k of ['cardHash', 'backupId', 'credentialId', 'challenge'] as const) {
      expect(paperRecoveryProof(s, { ...input, [k]: input[k] + 'x' })).not.toBe(base);
    }
  });

  it('round-trips through 12 words and refuses a bad checksum or a 24-word code', () => {
    const s = generatePaperSecret();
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
