/**
 * Step 1.10 (wallet.md §7.3/§7.4): `PUT keyring` and a delayed `POST backups`
 * are signed actions over the WHOLE request body. The primary card key signs
 * RFC 8785 `canonicalize({ purpose, challenge, payload })`, where `payload` is
 * the body without `challenge` and `signature`.
 */
import { describe, it, expect } from 'vitest';
import { mlDsa44GenerateKeypair, mlDsa44Verify, canonicalize, base64UrlToBytes, bytesToBase64Url } from '@membership-card-protocol/app-sdk';
import type { ObliviousProtocolTransport } from '@membership-card-protocol/app-sdk';
import { signedRequestBody } from '../../src/wallet/deviceSession.js';

function challengeTransport(challenge: string): ObliviousProtocolTransport & { paths: string[] } {
  const paths: string[] = [];
  return {
    paths,
    request: async (_dest, options) => {
      paths.push(`${options.method} ${options.path}`);
      return { status: 200, headers: {}, body: new TextEncoder().encode(JSON.stringify({ challenge, expires_at: new Date().toISOString() })) };
    },
  };
}

describe('signedRequestBody', () => {
  const challenge = bytesToBase64Url(new Uint8Array(32).fill(7));

  it.each(['keyring-update', 'backup-add'] as const)('%s: signs canonical { purpose, challenge, payload } with payload = the whole body', async (purpose) => {
    const kp = mlDsa44GenerateKeypair();
    const transport = challengeTransport(challenge);
    const body = { new_encrypted_keyring_blob: 'AAAA', rotate_service_secret: true, recovery_id: '00000000-0000-4000-8000-000000000001', device: { webauthn_credential_id: 'cred' } };
    const signed = await signedRequestBody(transport, 'ab'.repeat(20), kp.secretKey, purpose, body);
    expect(transport.paths).toEqual([`POST /accounts/${'ab'.repeat(20)}/keyring/challenge`]);
    expect(signed).toMatchObject({ ...body, challenge });
    const sig = base64UrlToBytes(signed['signature'] as string);
    expect(mlDsa44Verify(kp.publicKey, canonicalize({ purpose, challenge, payload: body }), sig)).toBe(true);
    // Any change to a body field (or the purpose) breaks it.
    expect(mlDsa44Verify(kp.publicKey, canonicalize({ purpose, challenge, payload: { ...body, rotate_service_secret: false } }), sig)).toBe(false);
    const other = purpose === 'keyring-update' ? 'backup-add' : 'keyring-update';
    expect(mlDsa44Verify(kp.publicKey, canonicalize({ purpose: other, challenge, payload: body }), sig)).toBe(false);
  });

  it('refuses a body that already carries challenge or signature (they are not part of the signed payload)', async () => {
    const kp = mlDsa44GenerateKeypair();
    const transport = challengeTransport(challenge);
    await expect(signedRequestBody(transport, 'ab'.repeat(20), kp.secretKey, 'keyring-update', { challenge: 'x', a: 1 })).rejects.toThrow(/challenge or signature/);
    await expect(signedRequestBody(transport, 'ab'.repeat(20), kp.secretKey, 'backup-add', { signature: 'x' })).rejects.toThrow(/challenge or signature/);
    expect(transport.paths).toEqual([]);
  });
});
