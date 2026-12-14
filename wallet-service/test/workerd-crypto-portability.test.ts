/**
 * The wallet-service runs under workerd (Cloudflare Workers, `nodejs_compat`)
 * in deployment and in the integration stack. workerd's node:crypto is backed
 * by BoringSSL, which has no SHA-3: `createHmac('sha3-256', …)` throws
 * "Digest method not supported" there (checked under `wrangler dev` 4), so a
 * wrong paper recovery proof came back as a 500 instead of 401
 * backup_proof_rejected (integration suite, wallet_backup_and_recovery.spec.ts).
 *
 * These tests make node:crypto behave like workerd's (any SHA-3 digest name
 * throws, and, since review 4 part 5, Ed25519 sign/verify is unavailable) and
 * check that the mailbox read proof (HMAC-SHA3-256) and the paper recovery
 * proof (an Ed25519 signature, verified with @noble/curves) still verify and
 * still reject, and that the portable helper agrees with Node's own
 * HMAC-SHA3-256.
 */

import { describe, it, expect, vi } from 'vitest';

const realCrypto = await vi.importActual<typeof import('node:crypto')>('node:crypto');

vi.mock('node:crypto', async (importOriginal) => {
  const actual = await importOriginal<typeof import('node:crypto')>();
  const refuseSha3 = (alg: string): void => {
    if (/sha3|shake|keccak/i.test(alg)) throw new Error('Digest method not supported');
  };
  const wrapped = {
    ...actual,
    createHmac: (alg: string, ...rest: unknown[]) => {
      refuseSha3(alg);
      return (actual.createHmac as (...a: unknown[]) => unknown)(alg, ...rest);
    },
    createHash: (alg: string, ...rest: unknown[]) => {
      refuseSha3(alg);
      return (actual.createHash as (...a: unknown[]) => unknown)(alg, ...rest);
    },
    hkdfSync: (alg: string, ...rest: unknown[]) => {
      refuseSha3(alg);
      return (actual.hkdfSync as (...a: unknown[]) => unknown)(alg, ...rest);
    },
    // Review 4 (part 5): assume no Ed25519 in node:crypto either.
    sign: () => {
      throw new Error('Ed25519 not supported');
    },
    verify: () => {
      throw new Error('Ed25519 not supported');
    },
  };
  return { ...wrapped, default: wrapped };
});

const { createHmac: mockedCreateHmac } = await import('node:crypto');
const { hmacSha3_256 } = await import('../src/crypto.js');
const { verifyMailboxReadProof, mailboxReadMessage } = await import('../src/auth/mailbox-read-proof.js');
const { verifyRecoveryProof, paperRecoveryProofMessage } = await import('../src/auth/recovery-proof.js');
const { issueSecurityChallenge } = await import('../src/auth/security-challenge.js');
const { securityChallengeBinding } = await import('../src/auth/backup-factor.js');

const realHmacSha3 = (key: Uint8Array, msg: Uint8Array): Buffer =>
  realCrypto.createHmac('sha3-256', key).update(msg).digest();

describe('HMAC-SHA3-256 without node:crypto SHA-3 (workerd)', () => {
  it('the simulated runtime refuses SHA-3 the way workerd does', () => {
    expect(() => mockedCreateHmac('sha3-256', Buffer.alloc(32))).toThrow('Digest method not supported');
  });

  it("hmacSha3_256 agrees with Node's createHmac('sha3-256')", () => {
    for (const [keyLen, msgLen] of [[32, 0], [32, 200], [0, 5], [200, 17], [136, 136], [137, 1]] as const) {
      const key = realCrypto.randomBytes(keyLen);
      const msg = realCrypto.randomBytes(msgLen);
      expect(Buffer.from(hmacSha3_256(key, msg))).toEqual(realHmacSha3(key, msg));
    }
  });

  it('a mailbox read proof verifies, and a wrong one is a mismatch, not a throw', () => {
    const key = realCrypto.randomBytes(32);
    const transferId = 'transfer-1';
    const now = 1_800_000_000_000;
    const mac = realHmacSha3(key, mailboxReadMessage(transferId, now)).toString('base64url');
    const check = (m: string) =>
      verifyMailboxReadProof({
        authorizationHeader: `TransferRead ${now}.${m}`,
        transferId,
        readKeyB64: key.toString('base64url'),
        now,
      });
    expect(check(mac)).toEqual({ ok: true });
    const wrong = realHmacSha3(realCrypto.randomBytes(32), mailboxReadMessage(transferId, now)).toString('base64url');
    expect(check(wrong)).toEqual({ ok: false, reason: 'mismatch' });
  });

  it('a paper recovery proof (Ed25519) verifies without node:crypto, and wrong words are rejected, not a throw', async () => {
    const seedOf = (fill: number) => Buffer.alloc(32, fill);
    const keyOf = (seed: Buffer) =>
      realCrypto.createPrivateKey({ key: Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), seed]), format: 'der', type: 'pkcs8' });
    const verifier = Buffer.from(realCrypto.createPublicKey(keyOf(seedOf(5))).export({ format: 'jwk' }).x!, 'base64url');
    const cardHash = '0x' + '11'.repeat(32);
    const backupId = '00000000-0000-4000-8000-000000000001';
    const credentialId = 'AQIDBA';
    const backup = { id: backupId, type: 'paper', paper_verifier: verifier.toString('base64url'), needs_reregistration: false } as Parameters<
      typeof verifyRecoveryProof
    >[0]['backup'];
    // A pool whose spent-challenge insert always succeeds (each challenge is fresh).
    const pool = { query: async () => ({ rows: [{ challenge_hash: 'x' }] }) } as unknown as Parameters<
      typeof verifyRecoveryProof
    >[0]['pool'];
    const attempt = (secret: Buffer) => {
      const binding = securityChallengeBinding({ kind: 'recovery', targetId: backupId, credentialId });
      const { challenge } = issueSecurityChallenge(cardHash, binding);
      const proof = realCrypto.sign(null, paperRecoveryProofMessage({ cardHash, backupId, credentialId, challenge }), keyOf(secret));
      return verifyRecoveryProof({
        pool,
        cardHash,
        backup,
        credentialId,
        challenge,
        assertion: undefined,
        paperProof: proof.toString('base64url'),
      });
    };
    await expect(attempt(seedOf(5))).resolves.toEqual({ ok: true });
    await expect(attempt(seedOf(6))).resolves.toEqual({ ok: false, statusMessage: 'Paper proof failed.' });
  });
});
