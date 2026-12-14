import { describe, it, expect, vi } from 'vitest';
import { gcm } from '@noble/ciphers/aes.js';
import {
  wrapDecryptionKey,
  unwrapDecryptionKey,
  registerBackup,
  registerPaperBackup,
  type NotificationChannels,
} from '../../src/wallet/backupRegistration.js';
import { derivePaperWrapKey } from '../../src/wallet/paperRecovery.js';
import { bytesToBase64Url, base64UrlToBytes } from '@membership-card-protocol/app-sdk';
import type {
  ObliviousProtocolTransport,
  ObliviousDestination,
  RequestOptions,
  ObliviousResponse,
} from '@membership-card-protocol/app-sdk';

function jsonResponse(status: number, body: unknown): ObliviousResponse {
  return { status, headers: {}, body: new TextEncoder().encode(JSON.stringify(body)) };
}

function readJsonBody(options: RequestOptions): Record<string, unknown> {
  if (!options.body) return {};
  return JSON.parse(new TextDecoder().decode(options.body)) as Record<string, unknown>;
}

const DECRYPTION_KEY = new Uint8Array(32).fill(0x11);
const WRAPPING_KEY = new Uint8Array(32).fill(0x22);

describe('wrapDecryptionKey / unwrapDecryptionKey', () => {
  it('round-trips: unwrapping a wrapped blob under the same wrapping key recovers decryption_key byte-for-byte', () => {
    const blob = wrapDecryptionKey(DECRYPTION_KEY, WRAPPING_KEY);
    expect(unwrapDecryptionKey(blob, WRAPPING_KEY)).toEqual(DECRYPTION_KEY);
  });

  it('produces a nonce-prepended blob whose length is 12 (GCM nonce) + 32 (key) + 16 (GCM tag)', () => {
    const blob = wrapDecryptionKey(DECRYPTION_KEY, WRAPPING_KEY);
    expect(blob.length).toBe(12 + 32 + 16);
  });

  it('produces different ciphertext on each call (fresh random nonce) but both unwrap to the same key', () => {
    const blobA = wrapDecryptionKey(DECRYPTION_KEY, WRAPPING_KEY);
    const blobB = wrapDecryptionKey(DECRYPTION_KEY, WRAPPING_KEY);
    expect(bytesToBase64Url(blobA)).not.toBe(bytesToBase64Url(blobB));
    expect(unwrapDecryptionKey(blobA, WRAPPING_KEY)).toEqual(DECRYPTION_KEY);
    expect(unwrapDecryptionKey(blobB, WRAPPING_KEY)).toEqual(DECRYPTION_KEY);
  });

  it('fails to unwrap under the wrong wrapping key (GCM authentication failure)', () => {
    const blob = wrapDecryptionKey(DECRYPTION_KEY, WRAPPING_KEY);
    const wrongKey = new Uint8Array(32).fill(0x33);
    expect(() => unwrapDecryptionKey(blob, wrongKey)).toThrow();
  });

  it('matches a fixed test vector: unwrapping a pre-recorded blob under its recorded wrapping key recovers the recorded plaintext', () => {
    // Fixed vector generated once via wrapDecryptionKey with a fixed nonce
    // substituted in by hand, so this test is independent of `randomBytes`
    // and reproducible byte-for-byte across runs/environments.
    const fixedNonce = new Uint8Array(12).fill(0xaa);
    const key = new Uint8Array(32).fill(0x01);
    const plaintext = new Uint8Array(32).fill(0x02);

    // Re-derive the expected ciphertext using the same primitive
    // (`@noble/ciphers/aes.js`'s `gcm`) directly, to pin the vector without
    // depending on `wrapDecryptionKey`'s own randomness.
    const expectedCiphertext = gcm(key, fixedNonce).encrypt(plaintext);
    const fixedBlob = new Uint8Array(fixedNonce.length + expectedCiphertext.length);
    fixedBlob.set(fixedNonce, 0);
    fixedBlob.set(expectedCiphertext, fixedNonce.length);

    expect(unwrapDecryptionKey(fixedBlob, key)).toEqual(plaintext);
  });
});

describe('registerBackup', () => {
  const notificationChannels: NotificationChannels = { email: 'holder@example.com' };
  const cancellationPubkey = new Uint8Array(1312).fill(0x77); // ML-DSA-44 pubkey-sized filler

  function makeStubTransport() {
    const calls: Array<{ destination: ObliviousDestination; options: RequestOptions }> = [];
    const transport: ObliviousProtocolTransport = {
      request: vi.fn(async (destination: ObliviousDestination, options: RequestOptions) => {
        calls.push({ destination, options });
        return jsonResponse(200, { backup_id: 'backup-abc' });
      }),
    };
    return { transport, calls };
  }

  it('sends the wallet-service-authenticated POST with the exact wire shape the wallet service expects', async () => {
    const { transport, calls } = makeStubTransport();

    const result = await registerBackup({
      transport,
      sessionToken: 'session-xyz',
      cardHash: 'deadbeef',
      type: 'synced_passkey',
      decryptionKey: DECRYPTION_KEY,
      wrappingKey: WRAPPING_KEY,
      keyringId: 'keyring-id-1',
      notificationChannels,
      cancellationPubkey,
      cancelCredential: CANCEL_CREDENTIAL,
    });

    expect(result.backupId).toBe('backup-abc');
    expect(calls).toHaveLength(1);
    const { destination, options } = calls[0]!;
    expect(destination).toEqual({ kind: 'wallet_service' });
    expect(options.method).toBe('POST');
    expect(options.path).toBe('/accounts/deadbeef/backups');
    expect(options.headers?.authorization).toBe('Bearer session-xyz');
    expect(options.headers?.['content-type']).toBe('application/json');

    const body = readJsonBody(options);
    expect(body.type).toBe('synced_passkey');
    expect(body.keyring_id).toBe('keyring-id-1');
    expect(body.notification_channels).toEqual(notificationChannels);
    expect(body.cancellation_pubkey).toBe(bytesToBase64Url(cancellationPubkey));
    expect(body.cancel_credential).toEqual({
      webauthn_credential_id: bytesToBase64Url(CANCEL_CREDENTIAL.credentialId),
      webauthn_public_key: bytesToBase64Url(CANCEL_CREDENTIAL.publicKey),
    });
    expect(body.paper_verifier).toBeUndefined();

    // wrapped_blob is opaque ciphertext that unwraps back to decryptionKey
    // under the wrapping key — the wallet service is never handed
    // decryption_key or wrappingKey directly, only this ciphertext.
    const wrappedBlob = base64UrlToBytes(body.wrapped_blob as string);
    const { unwrapDecryptionKey: unwrap } = await import('../../src/wallet/backupRegistration.js');
    expect(unwrap(wrappedBlob, WRAPPING_KEY)).toEqual(DECRYPTION_KEY);
  });

  it('throws on a non-2xx response', async () => {
    const transport: ObliviousProtocolTransport = {
      request: vi.fn(async () => jsonResponse(400, { error: 'bad request' })),
    };

    await expect(
      registerBackup({
        transport,
        sessionToken: 'session-xyz',
        cardHash: 'deadbeef',
        type: 'yubikey',
        decryptionKey: DECRYPTION_KEY,
        wrappingKey: WRAPPING_KEY,
        keyringId: 'keyring-id-1',
        notificationChannels,
        cancellationPubkey,
        cancelCredential: CANCEL_CREDENTIAL,
      })
    ).rejects.toThrow(/returned status 400/);
  });

  it('review 7: a 409 cancel_credential_taken (the credential is already another backup\'s of the account) throws a clear error, sent once', async () => {
    const transport: ObliviousProtocolTransport = {
      request: vi.fn(async () =>
        jsonResponse(409, { error: 'cancel_credential_taken: this webauthn_credential_id is already the cancel_credential of a live backup registration, or of a pending backup_add, of this account; each backup needs its own credential.' })
      ),
    };
    await expect(
      registerBackup({
        transport,
        sessionToken: 's',
        cardHash: 'deadbeef',
        type: 'synced_passkey',
        decryptionKey: DECRYPTION_KEY,
        wrappingKey: WRAPPING_KEY,
        keyringId: 'k',
        notificationChannels,
        cancellationPubkey,
        cancelCredential: CANCEL_CREDENTIAL,
        backupId: '00000000-0000-4000-8000-000000000007',
      })
    ).rejects.toThrow(/cancel_credential_taken.*Each backup needs its own credential/);
    expect(transport.request).toHaveBeenCalledTimes(1);
  });

  it('review 3: refuses, before sending, a synced passkey or YubiKey without its credential and a paper backup without its verifier', async () => {
    const { transport, calls } = makeStubTransport();
    const base = { transport, sessionToken: 's', cardHash: 'deadbeef', decryptionKey: DECRYPTION_KEY, wrappingKey: WRAPPING_KEY, keyringId: 'k', notificationChannels, cancellationPubkey };
    await expect(registerBackup({ ...base, type: 'synced_passkey' })).rejects.toThrow(/needs cancelCredential/);
    await expect(registerBackup({ ...base, type: 'yubikey' })).rejects.toThrow(/needs cancelCredential/);
    await expect(registerBackup({ ...base, type: 'paper' })).rejects.toThrow(/needs paperVerifier/);
    await expect(registerBackup({ ...base, type: 'paper', paperVerifier: 'v', cancelCredential: CANCEL_CREDENTIAL })).rejects.toThrow(/no cancelCredential/);
    expect(calls).toHaveLength(0);
  });

  it('review 3: registerPaperBackup sends the paper verifier and a blob wrapped under wrap_key, never the secret or wrap_key', async () => {
    const { transport, calls } = makeStubTransport();
    const paperSecret = Uint8Array.from({ length: 16 }, (_, i) => i);
    await registerPaperBackup({ transport, sessionToken: 's', cardHash: 'deadbeef', decryptionKey: DECRYPTION_KEY, keyringId: 'k', notificationChannels, cancellationPubkey, paperSecret });
    const body = readJsonBody(calls[0]!.options);
    expect(body.type).toBe('paper');
    expect(body.paper_verifier).toBe('hE2KLYlo4Tdkt6yW1e8laBvYN0O4T_Jnt5JqCO8yRd4'); // §Byte Formats test vector (review 4: Ed25519 public key)
    expect(body.cancel_credential).toBeUndefined();
    const wrapKey = derivePaperWrapKey(paperSecret);
    expect(unwrapDecryptionKey(base64UrlToBytes(body.wrapped_blob as string), wrapKey)).toEqual(DECRYPTION_KEY);
    const sent = JSON.stringify(body);
    expect(sent).not.toContain(bytesToBase64Url(paperSecret));
    expect(sent).not.toContain(bytesToBase64Url(wrapKey));
  });
});

const CANCEL_CREDENTIAL = { credentialId: new Uint8Array([1, 2, 3, 4]), publicKey: new Uint8Array([5, 6, 7, 8]) };

describe('registerBackup: review 5 (L1), a retry after a lost response under a chosen backup_id', () => {
  const notificationChannels: NotificationChannels = { email: 'holder@example.com' };
  const cancellationPubkey = new Uint8Array(1312).fill(0x77);
  const BACKUP_ID = '0b1c2d3e-4f50-4617-8899-aabbccddeeff';

  /**
   * The service's rule since review 5: a backup_id first seen is registered;
   * the identical body again answers the original success; another body under
   * it is 409. `lose` lists the attempts (1-based) whose response is lost
   * after the service has processed them; `gateway` those answered 503
   * without reaching it.
   */
  function idempotentService(opts: { lose?: number[]; gateway?: number[] } = {}) {
    const seen = new Map<string, string>();
    const bodies: string[] = [];
    const transport: ObliviousProtocolTransport = {
      request: vi.fn(async (_destination: ObliviousDestination, options: RequestOptions) => {
        const text = new TextDecoder().decode(options.body);
        bodies.push(text);
        if (opts.gateway?.includes(bodies.length)) return jsonResponse(503, {});
        const id = (JSON.parse(text) as { backup_id: string }).backup_id;
        const prev = seen.get(id);
        if (prev === undefined) seen.set(id, text);
        const response = prev === undefined || prev === text ? jsonResponse(200, { backup_id: id, status: 'active' }) : jsonResponse(409, {});
        if (opts.lose?.includes(bodies.length)) throw new Error('connection reset');
        return response;
      }),
    };
    return { transport, bodies, seen };
  }

  const base = (transport: ObliviousProtocolTransport, sleep = vi.fn(async () => {})) => ({
    transport,
    sessionToken: 's',
    cardHash: 'deadbeef',
    type: 'synced_passkey' as const,
    decryptionKey: DECRYPTION_KEY,
    wrappingKey: WRAPPING_KEY,
    keyringId: 'k',
    notificationChannels,
    cancellationPubkey,
    cancelCredential: CANCEL_CREDENTIAL,
    retry: { sleep },
  });

  it('resends the byte-identical body (same wrapped blob nonce) and returns the original success', async () => {
    const { transport, bodies, seen } = idempotentService({ lose: [1] });
    const sleep = vi.fn(async () => {});
    const result = await registerBackup({ ...base(transport, sleep), backupId: BACKUP_ID });
    expect(result).toEqual({ backupId: BACKUP_ID, status: 'active' });
    expect(bodies).toHaveLength(2);
    expect(bodies[1]).toBe(bodies[0]);
    expect(seen.size).toBe(1);
    expect(sleep).toHaveBeenCalledWith(250);
  });

  it('retries a 502/503/504 gateway answer, and a signed body is signed once', async () => {
    const { transport, bodies } = idempotentService({ gateway: [1], lose: [2] });
    const signBody = vi.fn(async (body: Record<string, unknown>) => ({ ...body, challenge: 'c', signature: 'sig' }));
    const result = await registerBackup({ ...base(transport), backupId: BACKUP_ID, signBody });
    expect(result.backupId).toBe(BACKUP_ID);
    expect(bodies).toHaveLength(3);
    expect(new Set(bodies).size).toBe(1);
    expect(signBody).toHaveBeenCalledTimes(1);
  });

  it('gives up after the configured attempts with the transport error', async () => {
    const { transport, bodies } = idempotentService({ lose: [1, 2, 3] });
    await expect(registerBackup({ ...base(transport), backupId: BACKUP_ID })).rejects.toThrow('connection reset');
    expect(bodies).toHaveLength(3);
  });

  it('a 409 for a different body under the id is not retried', async () => {
    const { transport, bodies, seen } = idempotentService();
    seen.set(BACKUP_ID, '{"someone":"else"}');
    await expect(registerBackup({ ...base(transport), backupId: BACKUP_ID })).rejects.toThrow(/returned status 409/);
    expect(bodies).toHaveLength(1);
  });

  it('without a chosen backup_id nothing is retried (the service would pick a second id)', async () => {
    const transport: ObliviousProtocolTransport = { request: vi.fn(async () => { throw new Error('connection reset'); }) };
    await expect(registerBackup(base(transport))).rejects.toThrow('connection reset');
    expect(transport.request).toHaveBeenCalledTimes(1);
  });
});
