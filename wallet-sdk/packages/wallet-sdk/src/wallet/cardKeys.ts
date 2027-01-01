import { base64UrlToBytes, bytesToBase64Url, cardIdFromScid, mlDsa44GetPublicKey, type ContentKeySource } from '@membership-card-protocol/app-sdk';

/**
 * The keys of a DID card, as the wallet keyring holds them (`private_card_format.md` 5 and 8; `wallet.md` keyring sections).
 *
 * A card of the private card format has several keys, each with its own job: the **signing key** (the card key, which signs updates and claims), the
 * DID **update key** (the did:webvh `updateKeys` entry), the **next key** (the daily next key whose hash the DID log commits to), the **receiving key**
 * (the X-Wing key that card envelopes are sealed to) and the **content key** (which opens the card's blob). The card is named by its card id,
 * `cardIdFromScid(scid)`; nothing here is derived from a public key.
 *
 * **Recovery keys are not here.** The recovery signing key and the recovery receiving key are kept offline (paper), never in the keyring or its
 * backup (`private_card_format.md` 3.5, 8 item 15). The structure holds only their public halves, which the DID log and the card's proof part carry
 * anyway, so the wallet can show and check the commitment. There is no field that could hold a recovery secret key, and {@link decodeDidCardKeys}
 * refuses input that carries one.
 *
 * The keyring is an opaque encrypted blob to the wallet service: which entries are cards, and what keys they hold, is known only to the wallet.
 */
export interface DidCardKeys {
  /** Structure version. */
  v: 1;
  kind: 'did-card-keys';
  /** The card id: `cardIdFromScid(scid)`, lowercase hex. The keyring entry's `cardAddress` is the same value. */
  card: string;
  /** The DID's self-certifying identifier. */
  scid: string;
  /** The card key: ML-DSA-44. It is also the keyring entry's `privateKey`. */
  signing: SigKeyPair;
  /** The DID update key (did:webvh `updateKeys`). */
  update: SigKeyPair;
  /** The next (daily) key, committed to in the DID log's `nextKeyHashes`, used at the next rotation. */
  next: SigKeyPair;
  /** The receiving key: X-Wing. Envelopes of the card are sealed to its public half. */
  receiving: { publicKey: Uint8Array; secretKey: Uint8Array };
  /** The card's content key (32 bytes), and the keys it had before (newest first) so older versions still open. */
  content: { key: Uint8Array; previous: Uint8Array[] };
  /** Public halves of the offline recovery keys. The secret halves are on paper, not here. */
  recovery: { signingPublicKey: Uint8Array; receivingPublicKey: Uint8Array };
  /** For a card made by accepting an open offer: what a retry of the same claim needs, so one offer never makes two cards. */
  origin?: { offer: string; didLog: unknown; holderKeyRef: string };
}

export interface SigKeyPair { publicKey: Uint8Array; secretKey: Uint8Array }

export type CardKeysErrorCode =
  | 'CARD_KEYS_MALFORMED'
  | 'CARD_KEYS_VERSION'
  | 'CARD_KEYS_CARD_ID'
  | 'CARD_KEYS_KEY'
  | 'CARD_KEYS_RECOVERY_SECRET'
  | 'CARD_KEYS_ENTRY_MISMATCH';

export class CardKeysError extends Error {
  readonly code: CardKeysErrorCode;
  constructor(code: CardKeysErrorCode, message: string) {
    super(`${code}: ${message}`);
    this.name = 'CardKeysError';
    this.code = code;
  }
}

const ML_DSA44_SECRET = 2560;
const ML_DSA44_PUBLIC = 1312;
const XWING_PUBLIC = 1216;
const CONTENT_KEY = 32;

const fail = (code: CardKeysErrorCode, message: string): never => { throw new CardKeysError(code, message); };

function checkSig(name: string, k: SigKeyPair): void {
  if (k.secretKey.length !== ML_DSA44_SECRET || k.publicKey.length !== ML_DSA44_PUBLIC) fail('CARD_KEYS_KEY', `${name} key has the wrong length`);
  const derived = mlDsa44GetPublicKey(k.secretKey);
  if (!sameBytes(derived, k.publicKey)) fail('CARD_KEYS_KEY', `${name} public key is not the one of its secret key`);
}

/** Checks a structure built in memory: the card id is the hash of the identifier, every key has its length, each public key matches its secret. */
export function validateDidCardKeys(k: DidCardKeys): DidCardKeys {
  if (k.v !== 1) fail('CARD_KEYS_VERSION', `unknown version ${String(k.v)}`);
  if (k.kind !== 'did-card-keys') fail('CARD_KEYS_MALFORMED', 'not a DID card keys structure');
  if (typeof k.scid !== 'string' || !k.scid) fail('CARD_KEYS_MALFORMED', 'scid missing');
  if (typeof k.card !== 'string' || k.card !== cardIdFromScid(k.scid)) fail('CARD_KEYS_CARD_ID', 'the card id is not the hash of the identifier');
  checkSig('signing', k.signing);
  checkSig('update', k.update);
  checkSig('next', k.next);
  if (k.receiving.publicKey.length !== XWING_PUBLIC || k.receiving.secretKey.length === 0) fail('CARD_KEYS_KEY', 'receiving key has the wrong length');
  if (k.content.key.length !== CONTENT_KEY || k.content.previous.some((p) => p.length !== CONTENT_KEY)) fail('CARD_KEYS_KEY', 'content key has the wrong length');
  if (k.recovery.signingPublicKey.length !== ML_DSA44_PUBLIC || k.recovery.receivingPublicKey.length !== XWING_PUBLIC) fail('CARD_KEYS_KEY', 'recovery public key has the wrong length');
  if (k.origin) {
    if (typeof k.origin.offer !== 'string' || typeof k.origin.holderKeyRef !== 'string') fail('CARD_KEYS_MALFORMED', 'origin is malformed');
  }
  return k;
}

// ---- the JSON-safe form (what the keyring blob holds) -----------------------------------------------------------------------------------------------

const b = bytesToBase64Url;
const sig = (k: SigKeyPair) => ({ publicKey: b(k.publicKey), secretKey: b(k.secretKey) });

/** The JSON-safe form of the keys (base64url strings). */
export function encodeDidCardKeys(k: DidCardKeys): Record<string, unknown> {
  validateDidCardKeys(k);
  return {
    v: 1,
    kind: 'did-card-keys',
    card: k.card,
    scid: k.scid,
    signing: sig(k.signing),
    update: sig(k.update),
    next: sig(k.next),
    receiving: { publicKey: b(k.receiving.publicKey), secretKey: b(k.receiving.secretKey) },
    content: { key: b(k.content.key), previous: k.content.previous.map(b) },
    recovery: { signingPublicKey: b(k.recovery.signingPublicKey), receivingPublicKey: b(k.recovery.receivingPublicKey) },
    ...(k.origin ? { origin: { offer: k.origin.offer, didLog: k.origin.didLog, holderKeyRef: k.origin.holderKeyRef } } : {}),
  };
}

const isObj = (x: unknown): x is Record<string, unknown> => !!x && typeof x === 'object' && !Array.isArray(x);
function str(o: Record<string, unknown>, name: string): string {
  const v = o[name];
  return typeof v === 'string' ? v : fail('CARD_KEYS_MALFORMED', `${name} is missing or not text`);
}
function obj(o: Record<string, unknown>, name: string): Record<string, unknown> {
  const v = o[name];
  return isObj(v) ? v : fail('CARD_KEYS_MALFORMED', `${name} is missing or not an object`);
}
function bytes(o: Record<string, unknown>, name: string): Uint8Array {
  try {
    return base64UrlToBytes(str(o, name));
  } catch (e) {
    if (e instanceof CardKeysError) throw e;
    return fail('CARD_KEYS_MALFORMED', `${name} is not base64url`);
  }
}
const decSig = (o: Record<string, unknown>, name: string): SigKeyPair => {
  const s = obj(o, name);
  return { publicKey: bytes(s, 'publicKey'), secretKey: bytes(s, 'secretKey') };
};

/** Reads the JSON-safe form, validating it. Throws {@link CardKeysError}; never returns a partial structure. */
export function decodeDidCardKeys(input: unknown): DidCardKeys {
  if (!isObj(input)) return fail('CARD_KEYS_MALFORMED', 'not an object');
  if (input['v'] !== 1) return fail('CARD_KEYS_VERSION', `unknown version ${String(input['v'])}`);
  if (input['kind'] !== 'did-card-keys') return fail('CARD_KEYS_MALFORMED', 'not a DID card keys structure');
  const rec = obj(input, 'recovery');
  const allowed = new Set(['signingPublicKey', 'receivingPublicKey']);
  for (const name of Object.keys(rec)) {
    if (!allowed.has(name)) return fail('CARD_KEYS_RECOVERY_SECRET', `recovery.${name}: recovery secret keys are never kept in the keyring`);
  }
  const content = obj(input, 'content');
  const previous = content['previous'];
  if (!Array.isArray(previous) || previous.some((p) => typeof p !== 'string')) return fail('CARD_KEYS_MALFORMED', 'content.previous is not a list of keys');
  const receiving = obj(input, 'receiving');
  const origin = input['origin'];
  const out: DidCardKeys = {
    v: 1,
    kind: 'did-card-keys',
    card: str(input, 'card'),
    scid: str(input, 'scid'),
    signing: decSig(input, 'signing'),
    update: decSig(input, 'update'),
    next: decSig(input, 'next'),
    receiving: { publicKey: bytes(receiving, 'publicKey'), secretKey: bytes(receiving, 'secretKey') },
    content: { key: bytes(content, 'key'), previous: (previous as string[]).map((p) => base64UrlToBytes(p)) },
    recovery: { signingPublicKey: bytes(rec, 'signingPublicKey'), receivingPublicKey: bytes(rec, 'receivingPublicKey') },
    ...(origin === undefined ? {} : isObj(origin)
      ? { origin: { offer: str(origin, 'offer'), didLog: origin['didLog'], holderKeyRef: str(origin, 'holderKeyRef') } }
      : fail('CARD_KEYS_MALFORMED', 'origin is not an object')),
  };
  return validateDidCardKeys(out);
}

// ---- the card code's secrets (press-core `cardSecretsToJson`, version 1) ------------------------------------------------------------------------------

interface KeyJson { pk: string; sk: string }
interface SecretsJsonV1 { v: 1; update: KeyJson; card: KeyJson; kem: KeyJson; next_daily: KeyJson; recovery: KeyJson; rec_kem: KeyJson; K: string }

function isKeyJson(x: unknown): x is KeyJson {
  return isObj(x) && typeof x['pk'] === 'string' && typeof x['sk'] === 'string';
}
function isSecretsJsonV1(x: unknown): x is SecretsJsonV1 {
  return isObj(x) && x['v'] === 1 && ['update', 'card', 'kem', 'next_daily', 'recovery', 'rec_kem'].every((n) => isKeyJson(x[n])) && typeof x['K'] === 'string';
}

/**
 * DID card keys from the card code's JSON secrets (press-core `cardSecretsToJson`, version 1). The recovery secret keys of that form are NOT carried over:
 * only their public halves. A caller that must show them to the holder (paper) reads them from `json` before calling this.
 */
export function didCardKeysFromSecretsJson(json: unknown, id: { scid: string; card: string }, origin?: DidCardKeys['origin']): DidCardKeys {
  if (!isSecretsJsonV1(json)) return fail('CARD_KEYS_MALFORMED', 'the card secrets are not in the version 1 form');
  const sk = (j: KeyJson): SigKeyPair => ({ publicKey: base64UrlToBytes(j.pk), secretKey: base64UrlToBytes(j.sk) });
  return validateDidCardKeys({
    v: 1,
    kind: 'did-card-keys',
    card: id.card,
    scid: id.scid,
    signing: sk(json.card),
    update: sk(json.update),
    next: sk(json.next_daily),
    receiving: { publicKey: base64UrlToBytes(json.kem.pk), secretKey: base64UrlToBytes(json.kem.sk) },
    content: { key: base64UrlToBytes(json.K), previous: [] },
    recovery: { signingPublicKey: base64UrlToBytes(json.recovery.pk), receivingPublicKey: base64UrlToBytes(json.rec_kem.pk) },
    ...(origin ? { origin } : {}),
  });
}

/**
 * The card code's JSON secrets (version 1) rebuilt from the keyring, for a retry of a claim. The recovery secret keys are empty (they are not kept): the
 * card code builds the claim from the recovery public keys. A caller needing the recovery secret keys needs the paper.
 */
export function secretsJsonFromDidCardKeys(k: DidCardKeys): unknown {
  return {
    v: 1,
    update: { pk: b(k.update.publicKey), sk: b(k.update.secretKey) },
    card: { pk: b(k.signing.publicKey), sk: b(k.signing.secretKey) },
    kem: { pk: b(k.receiving.publicKey), sk: b(k.receiving.secretKey) },
    next_daily: { pk: b(k.next.publicKey), sk: b(k.next.secretKey) },
    recovery: { pk: b(k.recovery.signingPublicKey), sk: '' },
    rec_kem: { pk: b(k.recovery.receivingPublicKey), sk: '' },
    K: b(k.content.key),
  } satisfies SecretsJsonV1;
}

/**
 * Migrates the opaque `secrets` field of a keyring entry written by the open-offer acceptance that held the card as `{ v: 1, kind: 'open-offer-card',
 * offer, scid, card, did_log, holder_key_ref, secrets }`. Throws {@link CardKeysError} for any other shape: an unknown field is never dropped silently.
 */
export function migrateLegacyEntrySecrets(secrets: unknown): DidCardKeys {
  if (!isObj(secrets) || secrets['v'] !== 1 || secrets['kind'] !== 'open-offer-card' || typeof secrets['scid'] !== 'string' || typeof secrets['card'] !== 'string'
    || typeof secrets['offer'] !== 'string' || typeof secrets['holder_key_ref'] !== 'string') {
    return fail('CARD_KEYS_MALFORMED', 'a keyring entry has a `secrets` field of an unknown form');
  }
  return didCardKeysFromSecretsJson(secrets['secrets'], { scid: secrets['scid'], card: secrets['card'] }, {
    offer: secrets['offer'], didLog: secrets['did_log'], holderKeyRef: secrets['holder_key_ref'],
  });
}

// ---- reading the keyring -------------------------------------------------------------------------------------------------------------------------------

/** What a keyring entry is, as far as this module needs it (the entry type of `keyring.ts`, which imports this module). */
export interface CardKeyEntry { cardAddress: string; privateKey: Uint8Array; card?: DidCardKeys }

/** The keys of the DID card `cardId` (a card id, lowercase hex) in the keyring, or undefined when the keyring holds none for it (or it is the account key). */
export function didCardKeysOf(entries: readonly CardKeyEntry[], cardId: string): DidCardKeys | undefined {
  return entries.find((e) => e.cardAddress === cardId)?.card;
}

/**
 * A `ContentKeySource` (the interface the card reader and the verifier take) over the wallet's keyring: the newest content key of each card the keyring
 * holds keys for. Pass the entries, or a function returning the current ones (so that a host re-reading its keyring is followed). `fallback` answers for
 * cards the keyring does not hold, such as keys collected from presentations; it is asked only when the keyring has no key for the card.
 */
export function keyringContentKeySource(entries: readonly CardKeyEntry[] | (() => readonly CardKeyEntry[]), fallback?: ContentKeySource): ContentKeySource {
  return {
    async keyFor(card: string): Promise<Uint8Array | null> {
      const list = typeof entries === 'function' ? entries() : entries;
      const held = didCardKeysOf(list, card);
      if (held) return held.content.key;
      return fallback ? fallback.keyFor(card) : null;
    },
  };
}

function sameBytes(a: Uint8Array, b2: Uint8Array): boolean {
  if (a.length !== b2.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i]! ^ b2[i]!;
  return diff === 0;
}

/** The entry's `privateKey` must be the card's signing key and its address the card id: the keyring merge and recovery read the entry as a plain card key. */
export function checkEntryMatchesCardKeys(entry: CardKeyEntry): void {
  if (!entry.card) return;
  if (entry.card.card !== entry.cardAddress) fail('CARD_KEYS_ENTRY_MISMATCH', 'the card keys are for another card id than the entry');
  if (!sameBytes(entry.privateKey, entry.card.signing.secretKey)) fail('CARD_KEYS_ENTRY_MISMATCH', 'the entry key is not the card\'s signing key');
}
