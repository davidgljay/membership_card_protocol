import {
  requestSubCard,
  routeIdFromPubkey,
  deregisterCardUuids,
  bytesToBase64Url,
  base64UrlToBytes,
} from '@membership-card-protocol/app-sdk';
import type {
  SecureKeyProvider,
  StorageProvider,
  ObliviousProtocolTransport,
  WalletAppCardIdentity,
  RegisterSubCardFn,
  RegisterSubCardRequestFn,
  SignedSubCardDocument,
} from '@membership-card-protocol/app-sdk';
import { assembleSubCardConsent } from '../subcards/consent.js';
import { countersignSubCardRequest, subcardScopeExcess } from '../subcards/countersign.js';
import { handleSubCardRequest } from '../subcards/handleSubCardRequest.js';
import type { CardVerifier } from '@membership-card-protocol/app-sdk';

/**
 * LEGACY (pre private card format; deprecated, called by nothing in this package): one device sub-card under one card of the
 * holder (its parent card), made at setup, recovery and device add. Use {@link ensureDeviceSubCard}: a device sub-card is
 * made per (device, card) on the card's first use (wallet.md 0.3 section 4.1).
 *
 * Device sub-card generation and registration
 * (`wallet_backup_and_recovery.md §Process 1` Steps 7–9;
 * `wallet_sdk.md §5.4`).
 *
 * Per the strategic plan's resolved `deviceSubCard` collapse decision
 * (Split-SDK-3): this is now a thin wrapper around App SDK's ordinary
 * `requestSubCard` + this package's own consent/countersign primitives,
 * rather than a parallel self-signing implementation. The wallet is both
 * requester and granter here — it self-authorizes the consent step
 * (`decision.approvedCapabilities === requestedCapabilities`, no actual
 * UI/consent step) — but otherwise goes through the ordinary protocol
 * pipeline (request → validate → consent → countersign → register), so the
 * device sub-card's lifecycle is identical to any other sub-card from a
 * protocol perspective. The old parallel self-signing code path (generate
 * key, hand-assemble `SubCardDocumentFields`, sign both `app_signature` and
 * `holder_signature` directly) has been superseded by this wrapper.
 *
 * `attestation_level` is hardcoded to `'T1'` (hardware-backed key storage
 * only — accurate for what `SecureKeyProvider` actually provides) since no
 * App Attest / Play Integrity attestation provider exists in this SDK yet;
 * `subcards.md` requires governing-policy sign-off to accept T1 generally,
 * but the wallet's own first-party device sub-card is a closed case. `T2`
 * support needs a real attestation provider, out of scope here.
 *
 * No user-consent step: per `subcards.md`'s "wallet self-signing
 * exception," this is skipped when the requesting app is the wallet
 * itself — but the request/validate/consent/countersign pipeline itself is
 * still exercised, just with the wallet supplying both roles.
 */
export interface RegisterDeviceSubCardOptions {
  secureKeyProvider: SecureKeyProvider;
  /** `holder_primary_card` — the holder's card_hash. */
  cardHash: string;
  /** `holder_primary_card_pubkey`. */
  primaryPublicKey: Uint8Array;
  /**
   * Used once, synchronously, to countersign the request. Caller retains
   * ownership of this value's lifecycle (accessed from the keyring,
   * cleared after use — `wallet_backup_and_recovery.md §Process 1` Step 8);
   * this function does not clear or retain it.
   */
  primarySecretKey: Uint8Array;
  /** The wallet's own governance-certified app identity — the requester side of this self-request. */
  walletAppCard: WalletAppCardIdentity;
  registerSubCard: RegisterSubCardFn;
  /** Whitelist of message-type strings this sub-card may sign. Left to the caller — the device sub-card's routine-operation scope is a product decision, not something this step hardcodes. */
  capabilities: string[];
  /** `SecureKeyProvider` key identifier for the new device sub-card. Defaults to `'device-sub-card'`. */
  subCardKeyId?: string;
  validUntil?: string;
  /**
   * The shared `CardVerifier` instance used to validate the wallet's own
   * app-card chain (§6.1) before self-authorizing consent — same instance
   * used everywhere else in this SDK. Since the wallet's own app card is
   * necessarily already trusted (it's the wallet's own governance-certified
   * identity), this validation step is expected to always pass; it is run
   * anyway so the device sub-card goes through the identical pipeline any
   * other sub-card would, per this module's own design goal.
   */
  cardVerifier: CardVerifier;
  /**
   * The primary card's policy snapshot (D25). When it carries
   * `subcard_capabilities` and `capabilities` asks for more, this throws
   * `SUBCARD_SCOPE_EXCEEDED` before any key is generated or signed.
   */
  primaryPolicy?: { subcard_capabilities?: unknown } | null;
}

export interface DeviceSubCardResult {
  subCardPublicKey: Uint8Array;
  subCardKeyId: string;
  document: SignedSubCardDocument;
  registered: boolean;
}

const DEFAULT_SUB_CARD_KEY_ID = 'device-sub-card';

/**
 * Thin wrapper: App SDK's `requestSubCard` (request) → this package's own
 * `handleSubCardRequest` (validate) → `assembleSubCardConsent` (consent,
 * self-authorized) → `countersignSubCardRequest` (countersign + register).
 */
export async function registerDeviceSubCard(
  options: RegisterDeviceSubCardOptions
): Promise<DeviceSubCardResult> {
  const {
    secureKeyProvider,
    cardHash,
    primaryPublicKey,
    primarySecretKey,
    walletAppCard,
    registerSubCard,
    capabilities,
    validUntil,
    cardVerifier,
  } = options;
  const subCardKeyId = options.subCardKeyId ?? DEFAULT_SUB_CARD_KEY_ID;

  // D25 scope limit: refuse before generating a key or signing anything.
  const excess = subcardScopeExcess(capabilities, options.primaryPolicy);
  if (excess.length > 0) {
    throw new Error(
      `registerDeviceSubCard: SUBCARD_SCOPE_EXCEEDED: the primary card's policy does not allow sub-cards these capabilities: ${excess.join(', ')}`
    );
  }

  // Step 1: request, via App SDK's ordinary requester-side primitive — the
  // wallet acts as its own requesting app.
  const { subCardPublicKey, document: appSignedRequest } = await requestSubCard({
    secureKeyProvider,
    subCardKeyId,
    appCard: walletAppCard,
    holderPrimaryCard: cardHash,
    holderPrimaryCardPubkey: primaryPublicKey,
    capabilities,
    attestationLevel: 'T1',
    ...(validUntil ? { validUntil } : {}),
  });

  // Step 2: validate, via this package's own wallet-side validation — the
  // wallet's own app card must pass the identical checks any other app's
  // would.
  const validated = await handleSubCardRequest({ cardVerifier, request: appSignedRequest });
  if (!validated.valid) {
    throw new Error(
      `registerDeviceSubCard: the wallet's own app-signed request failed validation (${validated.code}): ${validated.reason}`
    );
  }

  // Step 3: consent, self-authorized — the wallet is both requester and
  // granter, so `grantableCapabilities` is set to the full requested set
  // and the decision approves exactly that (no UI/consent step).
  const consentData = assembleSubCardConsent({
    validated,
    appIdentity: { name: 'wallet' },
    walletGrantableCapabilities: capabilities,
  });

  // Step 4: countersign + register, via this package's own primitives.
  const outcome = await countersignSubCardRequest({
    consentData,
    decision: { approved: true, approvedCapabilities: consentData.requestedCapabilities },
    primarySecretKey,
    registerSubCard,
    primaryPolicy: options.primaryPolicy ?? null,
  });

  if (!outcome.countersigned) {
    throw new Error(`registerDeviceSubCard: self-countersign unexpectedly failed: ${outcome.reason}`);
  }

  return {
    subCardPublicKey,
    subCardKeyId,
    document: outcome.document,
    registered: outcome.registered,
  };
}


// ─── Per (device, card) sub-card, made on the card's first use ──────────────

/**
 * What the host's card code supplies to build the press's `subcard-register` request (press-core's
 * `buildSubcardRegistration`, which this package does not depend on). It holds the card's own keys and signs the
 * holder's, the app's and the request signatures; the sub-card's own signature is made through `signAsSub`, so the
 * device key stays in the `SecureKeyProvider` and never leaves it. The builder is called for one card only.
 */
export type DeviceSubCardBuilder = (input: {
  cardId: string;
  /** The device key for this (device, card): the sub-card's public key. */
  subPublicKey: Uint8Array;
  /** Signs with the sub-card key held by the `SecureKeyProvider` (the sub-card's proof of possession). */
  signAsSub: (message: Uint8Array) => Promise<Uint8Array>;
  purpose: 'device';
  capabilities: string[];
  attestationLevel: 'T1';
}) => Promise<unknown>;

export interface EnsureDeviceSubCardOptions {
  /** The card (`cardIdFromScid`, 64 lowercase hex). Never a `wallet_id`. */
  cardId: string;
  storageProvider: StorageProvider;
  secureKeyProvider: SecureKeyProvider;
  /** Builds the signed request (see {@link DeviceSubCardBuilder}). */
  build: DeviceSubCardBuilder;
  /** The press registrar: App SDK's `createPressSubCardRegistrar`. */
  registerSubCard: RegisterSubCardRequestFn;
  /** Message types the device sub-card may sign. */
  capabilities: string[];
}
// There is deliberately no transport, wallet_id or session option: a per-card call never carries slot credentials
// (wallet.md 0.3 section 4.1 rule 2). The press leg uses the registrar's own transport.

export interface DeviceSubCardRecord {
  v: 1;
  cardId: string;
  /** The `SecureKeyProvider` key id of this (device, card) key. */
  keyId: string;
  /** Base64url public key of the device sub-card. */
  publicKey: string;
  /** `routeIdFromPubkey(publicKey)`: what the wallet service's per-card calls name this sub-card by. */
  routeId: string;
  /** `pending`: the key exists, the press has not accepted it yet (retry with the same key). */
  state: 'pending' | 'registered';
}

export type EnsureDeviceSubCardResult =
  | { status: 'registered' | 'existing'; cardId: string; subCardKeyId: string; subCardPublicKey: Uint8Array; routeId: string; certificate?: unknown }
  | { status: 'refused'; cardId: string; subCardKeyId: string; subCardPublicKey: Uint8Array; routeId: string; code: string };

const DEVICE_SUBCARD_INDEX_KEY = 'device-sub-cards';
const CARD_ID = /^[0-9a-f]{64}$/;
const recordKey = (cardId: string) => `device-sub-card:${cardId}`;
const keyIdFor = (cardId: string) => `device-sub-card:${cardId}`;

/** Every (device, card) sub-card this device holds a key for, registered or pending. */
export async function listDeviceSubCards(storage: StorageProvider): Promise<DeviceSubCardRecord[]> {
  const index = await storage.get(DEVICE_SUBCARD_INDEX_KEY);
  if (!index) return [];
  const ids = JSON.parse(new TextDecoder().decode(index)) as string[];
  const out: DeviceSubCardRecord[] = [];
  for (const id of ids) {
    const raw = await storage.get(recordKey(id));
    if (raw) out.push(JSON.parse(new TextDecoder().decode(raw)) as DeviceSubCardRecord);
  }
  return out;
}

async function saveRecord(storage: StorageProvider, rec: DeviceSubCardRecord): Promise<void> {
  await storage.set(recordKey(rec.cardId), new TextEncoder().encode(JSON.stringify(rec)));
  const index = await storage.get(DEVICE_SUBCARD_INDEX_KEY);
  const ids = index ? (JSON.parse(new TextDecoder().decode(index)) as string[]) : [];
  if (!ids.includes(rec.cardId)) {
    ids.push(rec.cardId);
    await storage.set(DEVICE_SUBCARD_INDEX_KEY, new TextEncoder().encode(JSON.stringify(ids)));
  }
}

const inFlight = new Map<string, Promise<EnsureDeviceSubCardResult>>();

/**
 * Makes this device's sub-card for `cardId` if it has none, on the card's first use: a device key in the
 * `SecureKeyProvider` (one per card, so no key or route id joins two cards), registered through the press registrar
 * (`POST /v1/subcard/register`). Later calls return the existing record. A registration the press did not accept is
 * `refused` and keeps the key: the next call retries with it, and never makes a second key for the card.
 *
 * Takes no `wallet_id` and no session (wallet.md 0.3 section 4.1). The caller schedules it apart from slot traffic
 * (`TrafficScheduler`); this function does not decide timing.
 */
export function ensureDeviceSubCard(options: EnsureDeviceSubCardOptions): Promise<EnsureDeviceSubCardResult> {
  if (!CARD_ID.test(options.cardId)) return Promise.reject(new Error('ensureDeviceSubCard: cardId must be a card id (64 lowercase hex digits)'));
  const key = `${objectId(options.storageProvider)}:${options.cardId}`;
  const running = inFlight.get(key);
  if (running) return running;
  const p = ensure(options).finally(() => inFlight.delete(key));
  inFlight.set(key, p);
  return p;
}

const ids = new WeakMap<object, number>();
let nextId = 0;
function objectId(o: object): number {
  let id = ids.get(o);
  if (id === undefined) ids.set(o, (id = ++nextId));
  return id;
}

async function ensure(options: EnsureDeviceSubCardOptions): Promise<EnsureDeviceSubCardResult> {
  const { cardId, storageProvider, secureKeyProvider } = options;
  const raw = await storageProvider.get(recordKey(cardId));
  let rec: DeviceSubCardRecord | undefined = raw ? (JSON.parse(new TextDecoder().decode(raw)) as DeviceSubCardRecord) : undefined;
  const view = (r: DeviceSubCardRecord) => ({ cardId, subCardKeyId: r.keyId, subCardPublicKey: base64UrlToBytes(r.publicKey), routeId: r.routeId });
  if (rec?.state === 'registered') return { status: 'existing', ...view(rec) };

  if (!rec) {
    const keyId = keyIdFor(cardId);
    const publicKey = await secureKeyProvider.generateKey(keyId);
    rec = { v: 1, cardId, keyId, publicKey: bytesToBase64Url(publicKey), routeId: routeIdFromPubkey(publicKey), state: 'pending' };
    await saveRecord(storageProvider, rec);
  }
  const request = await options.build({
    cardId,
    subPublicKey: base64UrlToBytes(rec.publicKey),
    signAsSub: async (message) => secureKeyProvider.sign(rec!.keyId, message),
    purpose: 'device',
    capabilities: options.capabilities,
    attestationLevel: 'T1',
  });
  const result = await options.registerSubCard(request);
  if (!result.registered) return { status: 'refused', ...view(rec), code: result.code ?? 'REGISTRATION_REFUSED' };
  rec = { ...rec, state: 'registered' };
  await saveRecord(storageProvider, rec);
  return { status: 'registered', ...view(rec), ...(result.certificate !== undefined ? { certificate: result.certificate } : {}) };
}

export interface DeregisterDeviceSubCardsOptions {
  transport: ObliviousProtocolTransport;
  storageProvider: StorageProvider;
  secureKeyProvider: SecureKeyProvider;
}

/**
 * Retiring this device: the wallet service's UUID pool of each (device, card) sub-card, one DELETE per card signed by
 * that sub-card's own key (`DELETE /cards/{card}/subcards/{route}`, wallet.md section 7.7). No slot session and no
 * `wallet_id` accompany any of them. Each call is a separate request; the caller spaces them apart and uses a fresh
 * transport session for each (`TrafficScheduler`). A failure of one never stops the others.
 */
export async function deregisterDeviceSubCards(
  options: DeregisterDeviceSubCardsOptions
): Promise<Array<{ cardId: string; deregistered: boolean }>> {
  const out: Array<{ cardId: string; deregistered: boolean }> = [];
  for (const rec of await listDeviceSubCards(options.storageProvider)) {
    try {
      const r = await deregisterCardUuids({
        transport: options.transport,
        cardHash: rec.cardId,
        subCardHash: rec.routeId,
        sign: (message) => options.secureKeyProvider.sign(rec.keyId, message),
      });
      out.push({ cardId: rec.cardId, deregistered: r.deregistered });
    } catch {
      out.push({ cardId: rec.cardId, deregistered: false });
    }
  }
  return out;
}
