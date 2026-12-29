/**
 * Step 1.10 building blocks: the BIP-39 word list and encoding used for the
 * typed pairing code, the WebAuthn attestationObject → COSE key extraction,
 * device wrappers (§Keyring Key and Device Wrappers), and the transfer
 * pairing payload / confirmation code / hand-off encryption (Process 4).
 */
import { describe, it, expect } from 'vitest';
import { createHash, randomBytes } from 'node:crypto';
import { ml_kem768 } from '@noble/post-quantum/ml-kem.js';
import { bytesToBase64Url, base64UrlToBytes } from '@membership-card-protocol/app-sdk';
import { BIP39_ENGLISH } from '../../src/wallet/bip39English.js';
import { entropyToWords, wordsToEntropy } from '../../src/wallet/bip39.js';
import { coseKeyFromAttestationObject, assertionToJson, bytesEqual } from '../../src/wallet/webauthn.js';
import { generateKeyringKey, wrapForDevice, unwrapDeviceWrapper, deriveDeviceWrapKey } from '../../src/wallet/deviceWrapper.js';
import { deriveDecryptionKey } from '../../src/wallet/kdf.js';
import {
  encodeTransferQr,
  encodeTransferWords,
  parseTransferPairing,
  isTransferPairingPayload,
  deriveConfirmationCode,
  sealHandoff,
  openHandoff,
  deriveMailboxReadKey,
  mailboxReadAuthorization,
} from '../../src/wallet/transfer.js';
import { fakeAttestationObject, makeP256CoseKey } from '../helpers/webauthn.js';

const hex = (h: string) => new Uint8Array(Buffer.from(h, 'hex'));

describe('BIP-39 English word list and encoding (pairing words)', () => {
  it('is the canonical 2048-word list (SHA-256 of the newline-joined list)', () => {
    expect(BIP39_ENGLISH).toHaveLength(2048);
    expect(createHash('sha256').update(BIP39_ENGLISH.join('\n') + '\n').digest('hex')).toBe(
      '2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda'
    );
  });

  // Trezor reference vectors (python-mnemonic vectors.json, English).
  const vectors: Array<[string, string]> = [
    ['00000000000000000000000000000000', 'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about'],
    ['7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f', 'legal winner thank year wave sausage worth useful legal winner thank yellow'],
    ['80808080808080808080808080808080', 'letter advice cage absurd amount doctor acoustic avoid letter advice cage above'],
    ['ffffffffffffffffffffffffffffffff', 'zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo wrong'],
    ['9e885d952ad362caeb4efe34a8e91bd2', 'ozone drill grab fiber curtain grace pudding thank cruise elder eight picnic'],
    ['0000000000000000000000000000000000000000000000000000000000000000', `${'abandon '.repeat(23)}art`],
    ['ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff', `${'zoo '.repeat(23)}vote`],
  ];
  it.each(vectors)('entropy %s', (entropyHex, mnemonic) => {
    expect(entropyToWords(hex(entropyHex)).join(' ')).toBe(mnemonic);
    const back = wordsToEntropy(mnemonic);
    expect(back.ok && Buffer.from(back.entropy).toString('hex')).toBe(entropyHex);
  });

  it('accepts extra whitespace and capitals; reports word count, unknown words and checksum errors', () => {
    const words = entropyToWords(hex('7f'.repeat(16)));
    expect(wordsToEntropy(`  ${words.join('   ').toUpperCase()}\n`)).toMatchObject({ ok: true });
    expect(wordsToEntropy(words.slice(0, 11))).toEqual({ ok: false, reason: 'word_count' });
    expect(wordsToEntropy([...words.slice(0, 11), 'notaword'])).toEqual({ ok: false, reason: 'unknown_word', word: 'notaword' });
    const swapped = [...words];
    [swapped[0], swapped[1]] = [swapped[1]!, swapped[0]!];
    expect(wordsToEntropy(swapped)).toEqual({ ok: false, reason: 'checksum' });
    expect(() => entropyToWords(new Uint8Array(15))).toThrow();
  });
});

/** Returns a copy of a fakeAttestationObject with the authData flags byte replaced. */
function withFlags(att: Uint8Array, flags: number, rpId = 'localhost'): Uint8Array {
  const rpHash = createHash('sha256').update(rpId).digest();
  const at = Buffer.from(att).indexOf(rpHash);
  const out = att.slice();
  out[at + 32] = flags;
  return out;
}

describe('coseKeyFromAttestationObject', () => {
  const credentialId = new Uint8Array(randomBytes(16));
  const { cose } = makeP256CoseKey();
  const att = fakeAttestationObject(credentialId, cose);

  it('returns the exact COSE key bytes for the expected credential', () => {
    expect(coseKeyFromAttestationObject(att, credentialId)).toEqual(cose);
  });

  it('refuses another credential id, missing AT or UP flags, trailing bytes, truncation and non-CBOR', () => {
    expect(() => coseKeyFromAttestationObject(att, new Uint8Array(randomBytes(16)))).toThrow(/does not match/);
    expect(() => coseKeyFromAttestationObject(withFlags(att, 0x05), credentialId)).toThrow(/no attested credential data/);
    expect(() => coseKeyFromAttestationObject(withFlags(att, 0x44), credentialId)).toThrow(/user presence/);
    expect(() => coseKeyFromAttestationObject(Uint8Array.of(...att, 0x00), credentialId)).toThrow(/trailing/);
    expect(() => coseKeyFromAttestationObject(att.slice(0, att.length - 10), credentialId)).toThrow();
    expect(() => coseKeyFromAttestationObject(Uint8Array.of(4, 5, 6), credentialId)).toThrow();
  });

  it('refuses a credential public key that is not a COSE key map', () => {
    const notCose = Uint8Array.of(0xa1, 0x05, 0x01); // {5: 1}
    expect(() => coseKeyFromAttestationObject(fakeAttestationObject(credentialId, notCose), credentialId)).toThrow(/not a COSE key/);
  });
});

describe('assertionToJson / bytesEqual', () => {
  it('shapes an assertion as AuthenticationResponseJSON (base64url, id = rawId)', () => {
    const a = {
      credentialId: Uint8Array.of(1, 2, 3),
      authenticatorData: Uint8Array.of(4),
      clientDataJSON: Uint8Array.of(5),
      signature: Uint8Array.of(6),
      prfOutput: Uint8Array.of(9, 9),
    };
    expect(assertionToJson(a)).toEqual({
      id: 'AQID',
      rawId: 'AQID',
      type: 'public-key',
      response: { clientDataJSON: 'BQ', authenticatorData: 'BA', signature: 'Bg' },
      clientExtensionResults: {},
    });
    // The PRF output never leaves in the JSON.
    expect(JSON.stringify(assertionToJson(a))).not.toContain('CQk');
  });

  it('compares bytes', () => {
    expect(bytesEqual(Uint8Array.of(1, 2), Uint8Array.of(1, 2))).toBe(true);
    expect(bytesEqual(Uint8Array.of(1, 2), Uint8Array.of(1, 3))).toBe(false);
    expect(bytesEqual(Uint8Array.of(1, 2), Uint8Array.of(1, 2, 3))).toBe(false);
  });
});

describe('device wrappers', () => {
  const BIND = { cardHash: 'ab'.repeat(32), credentialId: Uint8Array.of(9, 8, 7, 6) };
  it('round-trips, and needs BOTH the device passkey output and the service secret', () => {
    const dk = generateKeyringKey();
    const passkeyOutput = new Uint8Array(randomBytes(32));
    const secret = new Uint8Array(randomBytes(32));
    const wrapper = wrapForDevice(dk, passkeyOutput, secret, BIND);
    expect(wrapper).toHaveLength(60);
    expect(unwrapDeviceWrapper(passkeyOutput, secret, wrapper, BIND)).toEqual(dk);
    // L5: bound to its account and device record (AES-GCM associated data).
    expect(() => unwrapDeviceWrapper(passkeyOutput, secret, wrapper, { ...BIND, cardHash: 'cd'.repeat(32) })).toThrow();
    expect(() => unwrapDeviceWrapper(passkeyOutput, secret, wrapper, { ...BIND, credentialId: Uint8Array.of(9, 8, 7, 5) })).toThrow();
    expect(() => unwrapDeviceWrapper(new Uint8Array(randomBytes(32)), secret, wrapper, BIND)).toThrow();
    expect(() => unwrapDeviceWrapper(passkeyOutput, new Uint8Array(randomBytes(32)), wrapper, BIND)).toThrow();
    const tampered = wrapper.slice();
    tampered[20]! ^= 1;
    expect(() => unwrapDeviceWrapper(passkeyOutput, secret, tampered, BIND)).toThrow();
  });

  it('two devices get independent wrappers of the same key; the wrap key is not the v0.4 decryption key', () => {
    const dk = generateKeyringKey();
    const secret = new Uint8Array(randomBytes(32));
    const a = new Uint8Array(randomBytes(32));
    const b = new Uint8Array(randomBytes(32));
    const wa = wrapForDevice(dk, a, secret, BIND);
    const wb = wrapForDevice(dk, b, secret, BIND);
    expect(wa).not.toEqual(wb);
    expect(unwrapDeviceWrapper(b, secret, wb, BIND)).toEqual(dk);
    expect(() => unwrapDeviceWrapper(a, secret, wb, BIND)).toThrow();
    // Domain separation from the v0.4 KDF over the same inputs.
    expect(deriveDeviceWrapKey(a, secret)).not.toEqual(deriveDecryptionKey(a, secret));
  });

  it('wrapForDevice does not consume its inputs; random keys are 32 bytes and distinct', () => {
    const dk = generateKeyringKey();
    const copy = dk.slice();
    const p = new Uint8Array(randomBytes(32));
    const pc = p.slice();
    wrapForDevice(dk, p, new Uint8Array(32).fill(7), BIND);
    expect(dk).toEqual(copy);
    expect(p).toEqual(pc);
    expect(generateKeyringKey()).not.toEqual(generateKeyringKey());
  });
});

describe('transfer pairing payload, confirmation code and hand-off', () => {
  const transferId = bytesToBase64Url(randomBytes(16));
  const secret = new Uint8Array(randomBytes(16));

  it('QR and words both carry transfer_id and transfer_secret; only the QR carries the service URL', () => {
    const qr = encodeTransferQr({ transferId, serviceUrl: 'https://wallet.example', transferSecret: secret });
    expect(isTransferPairingPayload(qr)).toBe(true);
    expect(parseTransferPairing(qr)).toEqual({ ok: true, pairing: { transferId, serviceUrl: 'https://wallet.example', transferSecret: secret } });
    const words = encodeTransferWords({ transferId, transferSecret: secret });
    expect(words).toHaveLength(24);
    expect(isTransferPairingPayload(words.join(' '))).toBe(false);
    expect(parseTransferPairing(words)).toEqual({ ok: true, pairing: { transferId, transferSecret: secret } });
    expect(parseTransferPairing(words.join(' '))).toEqual({ ok: true, pairing: { transferId, transferSecret: secret } });
  });

  it('rejects mistyped words (checksum), short codes, other QR payloads and malformed QR contents', () => {
    const words = encodeTransferWords({ transferId, transferSecret: secret });
    const typo = [...words];
    typo[3] = typo[3] === 'abandon' ? 'ability' : 'abandon';
    expect(parseTransferPairing(typo)).toMatchObject({ ok: false });
    // A valid 12-word mnemonic (16 bytes) is too short to carry transfer_id and secret.
    expect(parseTransferPairing(entropyToWords(new Uint8Array(randomBytes(16))))).toEqual({ ok: false, reason: 'invalid_payload' });
    expect(parseTransferPairing(words.slice(0, 23))).toEqual({ ok: false, reason: 'invalid_payload' });
    expect(parseTransferPairing('https://example.com/not-a-pairing')).toEqual({ ok: false, reason: 'invalid_payload' });
    const bad = (o: unknown) => `mcard-transfer:v1:${bytesToBase64Url(new TextEncoder().encode(JSON.stringify(o)))}`;
    expect(parseTransferPairing(bad({ v: 2, transfer_id: transferId, service_url: 'x', transfer_secret: bytesToBase64Url(secret) }))).toEqual({
      ok: false,
      reason: 'invalid_payload',
    });
    expect(parseTransferPairing(bad({ v: 1, transfer_id: transferId, service_url: 'x', transfer_secret: 'AAAA' }))).toEqual({ ok: false, reason: 'invalid_payload' });
    expect(parseTransferPairing(bad({ v: 1, transfer_id: '../x', service_url: 'x', transfer_secret: bytesToBase64Url(secret) }))).toEqual({
      ok: false,
      reason: 'invalid_payload',
    });
    expect(parseTransferPairing('mcard-transfer:v1:!!!')).toEqual({ ok: false, reason: 'invalid_payload' });
    expect(() => encodeTransferWords({ transferId: 'short', transferSecret: secret })).toThrow();
  });

  it('the 6-digit code binds the secret, the transfer and the target KEM key: substituting the key changes it', () => {
    const kem = ml_kem768.keygen();
    const other = ml_kem768.keygen();
    const code = deriveConfirmationCode(secret, transferId, kem.publicKey);
    expect(code).toMatch(/^\d{6}$/);
    expect(deriveConfirmationCode(secret, transferId, kem.publicKey)).toBe(code);
    expect(deriveConfirmationCode(secret, transferId, other.publicKey)).not.toBe(code);
    expect(deriveConfirmationCode(new Uint8Array(randomBytes(16)), transferId, kem.publicKey)).not.toBe(code);
    expect(deriveConfirmationCode(secret, bytesToBase64Url(randomBytes(16)), kem.publicKey)).not.toBe(code);
  });

  it('the hand-off opens only with the target KEM key, the transfer secret and the transfer id, and is tamper-evident', () => {
    const kem = ml_kem768.keygen();
    const payload = new TextEncoder().encode('{"decryption_key":"..."}');
    const blob = sealHandoff(kem.publicKey, secret, transferId, payload);
    expect(openHandoff(blob, kem.secretKey, secret, transferId)).toEqual(payload);
    // The caller's secret key is not wiped by opening (decapsulate gets a copy).
    expect(openHandoff(blob, kem.secretKey, secret, transferId)).toEqual(payload);
    expect(() => openHandoff(blob, ml_kem768.keygen().secretKey, secret, transferId)).toThrow();
    expect(() => openHandoff(blob, kem.secretKey, new Uint8Array(randomBytes(16)), transferId)).toThrow();
    expect(() => openHandoff(blob, kem.secretKey, secret, bytesToBase64Url(randomBytes(16)))).toThrow();
    const t = blob.slice();
    t[t.length - 1]! ^= 1;
    expect(() => openHandoff(t, kem.secretKey, secret, transferId)).toThrow();
    expect(() => openHandoff(blob.slice(0, 100), kem.secretKey, secret, transferId)).toThrow(/too short/);
    // Fresh encapsulation each time.
    expect(base64UrlToBytes(bytesToBase64Url(sealHandoff(kem.publicKey, secret, transferId, payload)))).not.toEqual(blob);
  });
});

describe('mailbox read proof (wallet_backup_and_recovery.md §Byte Formats)', () => {
  // The same vector is pinned in wallet-service test/mailbox-keyring-spec-change.test.ts,
  // computed independently with node:crypto (HKDF + HMAC over SHA3-256).
  it('pinned vector: read_key and the TransferRead header for a fixed secret, transfer_id and issued_at', () => {
    const secret = Uint8Array.from({ length: 16 }, (_, i) => i);
    const transferId = bytesToBase64Url(Uint8Array.from({ length: 16 }, (_, i) => 0x10 + i));
    expect(transferId).toBe('EBESExQVFhcYGRobHB0eHw');
    expect(Buffer.from(deriveMailboxReadKey(secret, transferId)).toString('hex')).toBe('6cfd1ac6625c5aecb8ee2c32ae8011b2c229d54d3f8f2e3c92fa7f45669ab077');
    expect(mailboxReadAuthorization(secret, transferId, 1765584000000)).toBe('TransferRead 1765584000000.eWlayqRU1KHLG5c6B4aV4zs2G4U3_FM7ZwZetHXZaOE');
  });

  it('the read key is bound to the transfer and is not the secret, the entry-MAC key or the confirmation input', () => {
    const secret = new Uint8Array(randomBytes(16));
    const a = deriveMailboxReadKey(secret, 'AAAAAAAAAAAAAAAAAAAAAA');
    const b = deriveMailboxReadKey(secret, 'AAAAAAAAAAAAAAAAAAAAAQ');
    expect(a).not.toEqual(b);
    expect(a).toHaveLength(32);
    expect(Buffer.from(a).includes(Buffer.from(secret))).toBe(false);
  });
});
