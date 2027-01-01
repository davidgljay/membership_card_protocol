import { describe, it, expect } from 'vitest';
import { gcm } from '@noble/ciphers/aes.js';
import { cardIdFromScid, mlDsa44GenerateKeypair } from '@membership-card-protocol/app-sdk';
import { cardSecretsToJson, newCardSecrets } from '../../../../../press-core/src/index.js';
import { decryptKeyring, encryptKeyring } from '../../src/wallet/keyring.js';
import {
  CardKeysError, decodeDidCardKeys, didCardKeysFromSecretsJson, didCardKeysOf, encodeDidCardKeys, keyringContentKeySource, secretsJsonFromDidCardKeys,
  type DidCardKeys,
} from '../../src/wallet/cardKeys.js';

// A DID card's keys in the keyring (private card format 5, 8): the signing, update, next (daily) and receiving keys and the content key. The recovery
// signing key and the recovery receiving key are kept on paper and never in the keyring; the keyring holds only their public halves.
const SCID = 'QmScidForTheKeyringTests';
const CARD = cardIdFromScid(SCID);
const ENC = new Uint8Array(32).fill(5);

function sample() {
  const secrets = newCardSecrets();
  const json = cardSecretsToJson(secrets);
  const keys = didCardKeysFromSecretsJson(json, { scid: SCID, card: CARD });
  return { secrets, json, keys };
}

describe('DidCardKeys from the card code\'s secrets', () => {
  it('keeps every key the card runs on, names the card by its id, and keeps only the PUBLIC halves of the recovery keys', () => {
    const { secrets, json, keys } = sample();
    expect(keys).toMatchObject({ v: 1, kind: 'did-card-keys', card: CARD, scid: SCID });
    expect(Array.from(keys.signing.secretKey)).toEqual(Array.from(secrets.keys.card.secretKey));
    expect(Array.from(keys.signing.publicKey)).toEqual(Array.from(secrets.keys.card.publicKey));
    expect(Array.from(keys.update.secretKey)).toEqual(Array.from(secrets.keys.updateKey.secretKey));
    expect(Array.from(keys.next.secretKey)).toEqual(Array.from(secrets.nextDaily.secretKey));
    expect(Array.from(keys.receiving.secretKey)).toEqual(Array.from(secrets.kem.secretKey));
    expect(Array.from(keys.content.key)).toEqual(Array.from(secrets.K));
    expect(Array.from(keys.recovery.signingPublicKey)).toEqual(Array.from(secrets.recovery.signing.publicKey));
    expect(Array.from(keys.recovery.receivingPublicKey)).toEqual(Array.from(secrets.recKem.publicKey));
    // no recovery secret key anywhere in the structure or its encoded form
    const encoded = JSON.stringify(encodeDidCardKeys(keys));
    expect(encoded).not.toContain(json.recovery.sk);
    expect(encoded).not.toContain(json.rec_kem.sk);
    expect(Object.keys(keys.recovery).sort()).toEqual(['receivingPublicKey', 'signingPublicKey']);
  });

  it('refuses a card id that is not the hash of the identifier', () => {
    const { json } = sample();
    expect(() => didCardKeysFromSecretsJson(json, { scid: SCID, card: 'ab'.repeat(32) })).toThrow(CardKeysError);
  });

  it('rebuilds the card code\'s JSON for a retry, without recovery secret keys (the card code does not need them to build a claim)', () => {
    const { json, keys } = sample();
    const back = secretsJsonFromDidCardKeys(keys) as typeof json;
    expect(back).toMatchObject({ v: 1, card: json.card, update: json.update, kem: json.kem, next_daily: json.next_daily, K: json.K });
    expect(back.recovery.pk).toBe(json.recovery.pk);
    expect(back.recovery.sk).toBe('');
    expect(back.rec_kem.pk).toBe(json.rec_kem.pk);
    expect(back.rec_kem.sk).toBe('');
  });
});

describe('encode / decode and validation', () => {
  it('round-trips through the JSON-safe form', () => {
    const { keys } = sample();
    const text = JSON.stringify(encodeDidCardKeys(keys));
    expect(decodeDidCardKeys(JSON.parse(text))).toEqual(keys);
  });

  it('carries the open-offer origin (offer, DID log, key ref) when there is one', () => {
    const { keys } = sample();
    const k: DidCardKeys = { ...keys, origin: { offer: 'ab'.repeat(32), didLog: [{ versionId: '1-Qm' }], holderKeyRef: '1-Qm' } };
    expect(decodeDidCardKeys(JSON.parse(JSON.stringify(encodeDidCardKeys(k)))).origin).toEqual(k.origin);
  });

  it('refuses malformed input with a code, never a partial result', () => {
    const { keys } = sample();
    const good = encodeDidCardKeys(keys) as Record<string, unknown>;
    const bad = (over: Record<string, unknown>) => () => decodeDidCardKeys({ ...good, ...over });
    expect(bad({ v: 2 })).toThrow(CardKeysError);
    expect(bad({ kind: 'other' })).toThrow(CardKeysError);
    expect(bad({ card: 'ab'.repeat(32) })).toThrow(CardKeysError);
    expect(bad({ signing: { secretKey: 'AAAA', publicKey: 'AAAA' } })).toThrow(CardKeysError);
    expect(bad({ content: { key: 'AAAA', previous: [] } })).toThrow(CardKeysError);
    expect(bad({ recovery: undefined })).toThrow(CardKeysError);
    expect(() => decodeDidCardKeys(null)).toThrow(CardKeysError);
    expect(() => decodeDidCardKeys('x')).toThrow(CardKeysError);
    // a recovery secret key smuggled into the encoded form is refused, not stored
    expect(bad({ recovery: { signingPublicKey: (good['recovery'] as never as { signingPublicKey: string }).signingPublicKey, receivingPublicKey: (good['recovery'] as never as { receivingPublicKey: string }).receivingPublicKey, signingSecretKey: 'AAAA' } })).toThrow(CardKeysError);
    try { decodeDidCardKeys({ ...good, v: 2 }); } catch (e) { expect((e as CardKeysError).code).toBe('CARD_KEYS_VERSION'); }
  });
});

describe('the keyring entry', () => {
  it('stores the keys under the card id; the entry\'s privateKey is the signing key; they round-trip through the encrypted keyring', () => {
    const { keys } = sample();
    const account = mlDsa44GenerateKeypair();
    const blob = encryptKeyring([{ cardAddress: 'walletid', privateKey: account.secretKey }, { cardAddress: CARD, privateKey: keys.signing.secretKey, card: keys }], ENC);
    const entries = decryptKeyring(blob, ENC);
    expect(entries[1]!.card).toEqual(keys);
    expect(entries[0]!.card).toBeUndefined();
    expect(didCardKeysOf(entries, CARD)).toEqual(keys);
    expect(didCardKeysOf(entries, 'ee'.repeat(32))).toBeUndefined();
    expect(didCardKeysOf(entries, 'walletid')).toBeUndefined();
  });

  it('refuses to write an entry whose card keys do not match the entry (other card id, other signing key)', () => {
    const { keys } = sample();
    expect(() => encryptKeyring([{ cardAddress: 'ab'.repeat(32), privateKey: keys.signing.secretKey, card: keys }], ENC)).toThrow(CardKeysError);
    expect(() => encryptKeyring([{ cardAddress: CARD, privateKey: mlDsa44GenerateKeypair().secretKey, card: keys }], ENC)).toThrow(CardKeysError);
  });

  it('a keyring written by the PR that held the card as an opaque `secrets` field is migrated on read (recovery secret keys dropped)', () => {
    const { json } = sample();
    const sk = Buffer.from(json.card.sk.replace(/-/g, '+').replace(/_/g, '/'), 'base64');
    const legacy = {
      entries: [{
        cardAddress: CARD, privateKey: sk.toString('base64'),
        secrets: { v: 1, kind: 'open-offer-card', offer: 'ab'.repeat(32), scid: SCID, card: CARD, did_log: [{ versionId: '1-Qm' }], holder_key_ref: '1-Qm', secrets: json },
      }],
    };
    const nonce = new Uint8Array(12).fill(2);
    const blob = new Uint8Array([...nonce, ...gcm(ENC, nonce).encrypt(new TextEncoder().encode(JSON.stringify(legacy)))]);
    const [e] = decryptKeyring(blob, ENC);
    expect(e!.card).toMatchObject({ v: 1, kind: 'did-card-keys', card: CARD, scid: SCID, origin: { offer: 'ab'.repeat(32), holderKeyRef: '1-Qm' } });
    expect('secrets' in e!).toBe(false);
    expect(Array.from(e!.privateKey)).toEqual(Array.from(e!.card!.signing.secretKey));
    // re-encrypting writes only the new shape
    const again = decryptKeyring(encryptKeyring([e!], ENC), ENC);
    expect(again[0]!.card).toEqual(e!.card);
  });

  it('a legacy `secrets` field of an unknown shape is refused on read, not dropped', () => {
    const legacy = { entries: [{ cardAddress: CARD, privateKey: 'AAAA', secrets: { some: 'thing' } }] };
    const nonce = new Uint8Array(12).fill(2);
    const blob = new Uint8Array([...nonce, ...gcm(ENC, nonce).encrypt(new TextEncoder().encode(JSON.stringify(legacy)))]);
    expect(() => decryptKeyring(blob, ENC)).toThrow(CardKeysError);
  });
});

describe('keyringContentKeySource', () => {
  it('answers the newest content key of a card the keyring holds, and null for any other card', async () => {
    const { keys } = sample();
    const older = new Uint8Array(32).fill(9);
    const withHistory: DidCardKeys = { ...keys, content: { key: keys.content.key, previous: [older] } };
    const src = keyringContentKeySource([{ cardAddress: CARD, privateKey: keys.signing.secretKey, card: withHistory }]);
    expect(Array.from((await src.keyFor(CARD))!)).toEqual(Array.from(keys.content.key));
    expect(await src.keyFor('ee'.repeat(32))).toBeNull();
  });

  it('falls back to another source for cards the keyring does not hold (keys collected from presentations)', async () => {
    const { keys } = sample();
    const other = new Uint8Array(32).fill(4);
    const src = keyringContentKeySource([{ cardAddress: CARD, privateKey: keys.signing.secretKey, card: keys }], { keyFor: async (c) => (c === 'ee'.repeat(32) ? other : null) });
    expect(Array.from((await src.keyFor('ee'.repeat(32)))!)).toEqual(Array.from(other));
    expect(await src.keyFor('ff'.repeat(32))).toBeNull();
    expect(Array.from((await src.keyFor(CARD))!)).toEqual(Array.from(keys.content.key));
  });

  it('takes the entries from a function, so a host that re-reads its keyring gets the current keys', async () => {
    const { keys } = sample();
    let entries = [] as Parameters<typeof keyringContentKeySource>[0];
    const src = keyringContentKeySource(() => entries);
    expect(await src.keyFor(CARD)).toBeNull();
    entries = [{ cardAddress: CARD, privateKey: keys.signing.secretKey, card: keys }];
    expect(await src.keyFor(CARD)).not.toBeNull();
  });
});
