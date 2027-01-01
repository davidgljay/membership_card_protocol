/**
 * The private card format half of the harness scenario: issue a card on the stack's press-service through the SDKs (the issuer's app-sdk signs a targeted
 * offer, the holder's wallet-sdk reviews it, drafts the card, the issuer approves the terms, the holder countersigns and submits), register a device
 * sub-card on that card through `POST /v1/subcard/register`, and check the card with the card-verifier over the press.
 *
 * Runs in Node (`buildOffer`, called by `prepare.ts`) and in the page (everything else); no Node API. The pure builders and checks are press-core's and
 * the verifier is the card-verifier's, both imported from source (runtime-neutral); the SDKs are the real packages. The offer is signed and the draft
 * approved with the trusted root issuer's key the stack's `/test/mint` hands out: the harness plays the issuer's app as well as the holder's wallet,
 * exactly as the legacy scenario's root card did.
 *
 * What differs from the legacy scenario, and why (see the table in `plans/private-card-format/legacy-integration-migration.md`):
 * - the press leg bypasses OHTTP (`bypass: true`): the stack's press-service has no OHTTP gateway or key config, only the old press has;
 * - the card's secrets are stored by a local harness store, not the wallet keyring: the keyring has no entry for a DID card's several keys yet.
 */
import {
  CTX, TARGETED_OFFER_CTX, buildCardCreation, buildSubcardRegistration, cardSecretsFromJson, cardSecretsToJson, checkCardDraft, checkOfferTime, checkTargetedOffer, draftCard,
  newCardSecrets, sealingPublicKeyFrom, sign as signCtx, targetedOfferId, targetedOfferSigningBytes, termsSigningBytes, verifyTargetedOffer, b64u, unb64u, sigKeygen,
} from '../../../../press-core/src/index.js';
import { CardKeyResolver, CardVerifier, HttpPress, type VerifierConfig } from '../../../../card-verifier/src/index.js';
import {
  assembleTargetedCardOffer, approveCardDraft, createPressSubCardRegistrar,
  type IssuerCardKit, type ObliviousProtocolTransport, type OfferLedger, type TargetedCardOffer,
} from '@membership-card-protocol/app-sdk';
import { reviewTargetedCardOffer, createCardFromTargetedOffer, type HolderCardKit } from '@membership-card-protocol/wallet-sdk';
import type { MintedPrivateCard } from '@membership-card-protocol/integration-fixtures';

export interface PrivateCardConfig {
  /** the press-service as the running code reaches it (the browser goes through serve.mjs's same-origin proxy) */
  pressServiceBaseUrl: string;
  /** the press keys a verifier pins (`/test/trust`), base64url */
  trust: { net: string; id: string; cert: string; attest: string };
  /** the trusted root issuer the policy names, with the keys it signs with and its bundle entry (base64url) */
  root: { scid: string; card: string; keyRef: string; publicKey: string; secretKey: string; version: number; blob: string; key: string };
  /** the signed targeted offer the issuer made before the page loaded */
  offer: TargetedCardOffer;
}

export const issuerKit = { TARGETED_OFFER_CTX, ISSUER_APPROVE_CTX: CTX.issuerApprove, targetedOfferSigningBytes, termsSigningBytes, targetedOfferId, checkTargetedOffer, verifyTargetedOffer, checkCardDraft } as unknown as IssuerCardKit;
export const holderKit = { checkTargetedOffer, checkOfferTime, verifyTargetedOffer, newCardSecrets, cardSecretsToJson, draftCard, buildCardCreation } as unknown as HolderCardKit;

/** Node side: the issuer's signed targeted offer, from what `mintPrivateCard` returned. The bundle's `issuer_chain[0]` is the issuer card itself. */
export async function buildOffer(minted: MintedPrivateCard, fields: Record<string, string>, expiresAt = Date.now() + 3_600_000): Promise<TargetedCardOffer> {
  const r = minted.root;
  return assembleTargetedCardOffer({
    kit: issuerKit, sign: (ctx, m) => signCtx(ctx, m, r.secretKey), net: 'mcp-test-net', issuer: { scid: r.scid, keyRef: r.keyRef }, policy: minted.policy, fields,
    bundle: { issuer_chain: [{ scid: r.scid, version: r.version, blob: r.blob, key: r.key }], policy_chain: [{ ...minted.policyCard }] },
    sealTo: minted.keyRecipients, issuerRecoveryReceivingKey: r.recoveryReceivingKey, expiresAt,
  });
}

/** the verifier, the card key resolver and the press client of the page, over the press-service */
export function privateReaders(c: PrivateCardConfig, contentKeys: Map<string, Uint8Array>, fetchImpl?: typeof fetch) {
  const http = new HttpPress({ baseUrl: c.pressServiceBaseUrl, ...(fetchImpl ? { fetch: fetchImpl } : {}) });
  const cfg: VerifierConfig = {
    net: c.trust.net, pressId: c.trust.id, presses: [{ id: c.trust.id, cert: unb64u(c.trust.cert), attest: unb64u(c.trust.attest) }], trustedRoots: [c.root.card],
    now: () => Date.now(), verifierId: 'harness.local', appListVerifier: () => true,
  };
  const verifier = new CardVerifier({ registry: http, blobs: http, keys: { keyFor: async (card: string) => contentKeys.get(card) ?? null }, press: http }, cfg);
  const keys = new CardKeyResolver(cfg, { registry: http, blobs: http });
  return { http, cfg, verifier, keys };
}

/** `bypass` on the press leg: the stack's press-service has no OHTTP gateway (only the old press does), so this leg is a direct request with the same application result */
export const bypassPressLeg = (inner: ObliviousProtocolTransport): ObliviousProtocolTransport => ({
  request: (destination, options) => inner.request(destination, destination.kind === 'press' ? { ...options, bypass: true } : options),
});

/** the press's current sealing key from its signed set, checked against the pinned certificate key; throws a press-core code */
export async function currentSealingKey(c: PrivateCardConfig, readers: ReturnType<typeof privateReaders>): Promise<Uint8Array> {
  const sets = await readers.http.sealingKeys();
  if (!sets) throw Object.assign(new Error('no sealing keys'), { code: 'SEALING_KEYS_UNAVAILABLE' });
  return sealingPublicKeyFrom(sets.set as never, unb64u(c.trust.cert), Date.now());
}

export type IssueResult =
  | { ok: true; card: string; scid: string; proofNonce: Uint8Array; keyRef: string; secrets: ReturnType<typeof cardSecretsFromJson> }
  | { ok: false; step: string; code: string };

/** Review, draft, approve, countersign, submit. A refusal is the step it came at and its code. The card's secrets go to `store` before anything is signed. */
export async function issueCard(o: {
  config: PrivateCardConfig; readers: ReturnType<typeof privateReaders>; transport: ObliviousProtocolTransport; store: Map<string, unknown>;
}): Promise<IssueResult> {
  const { config: c, readers } = o;
  const review = await reviewTargetedCardOffer(c.offer, { kit: holderKit, keys: readers.keys, cardVerifier: readers.verifier, now: Date.now() });
  if (!review.approved) return { ok: false, step: 'review-offer', code: review.code };
  const rootSk = unb64u(c.root.secretKey), rootPk = unb64u(c.root.publicKey);
  const used = new Set<string>();
  const ledger: OfferLedger = { claim: async (id) => (used.has(id) ? false : (used.add(id), true)) };
  let sealingPublicKey: Uint8Array;
  try { sealingPublicKey = await currentSealingKey(c, readers); } catch (e) { return { ok: false, step: 'sealing-keys', code: (e as { code?: string }).code ?? 'SEALING_KEYS_INVALID' }; }
  const r = await createCardFromTargetedOffer({
    kit: holderKit, approved: review, secretStore: { persist: async (card, secrets) => { o.store.set(card, secrets); } },
    requestIssuerApproval: (draft) => approveCardDraft({ kit: issuerKit, sign: (ctx, m) => signCtx(ctx, m, rootSk), ledger, offer: c.offer, draft, issuerPublicKey: rootPk, now: Date.now() }),
    sealingPublicKey, transport: o.transport, pressBaseUrl: c.pressServiceBaseUrl, host: 'example.com', path: ['c', String(Math.floor(Math.random() * 1e9))], now: Date.now(),
  });
  if (!r.ok) return { ok: false, step: r.step, code: r.code };
  const log = (await readers.http.getDidLog(r.card, { scid: r.scid })) as { versionId: string }[] | null;
  if (!log || log.length === 0) return { ok: false, step: 'read-did-log', code: 'DID_LOG_UNAVAILABLE' };
  return { ok: true, card: r.card, scid: r.scid, proofNonce: r.proofNonce, keyRef: log[log.length - 1]!.versionId, secrets: cardSecretsFromJson(o.store.get(r.card) as never) };
}

/** The device sub-card of a card, registered through the new route by the root issuer acting as the wallet's own app (branch `wallet` of the app list). */
export async function registerDeviceSubCardOnPress(o: {
  config: PrivateCardConfig; readers: ReturnType<typeof privateReaders>; transport: ObliviousProtocolTransport;
  holder: { scid: string; keyRef: string; K: Uint8Array; proofNonce: Uint8Array; signingKey: Uint8Array }; sealingPublicKey: Uint8Array;
}): Promise<{ registered: boolean; code?: string }> {
  const c = o.config;
  const request = buildSubcardRegistration({
    net: c.trust.net, pressId: c.trust.id, now: Date.now(),
    holder: { scid: o.holder.scid, keyRef: o.holder.keyRef, epoch: 0, version: 0, K: o.holder.K, proofNonce: o.holder.proofNonce, signingKey: o.holder.signingKey },
    app: { scid: c.root.scid, keyRef: c.root.keyRef, signingKey: unb64u(c.root.secretKey) }, sub: sigKeygen(), purpose: 'device', capabilities: ['card_offer_accept'], attestationLevel: 'T1',
    sealingPublicKey: o.sealingPublicKey,
  });
  const r = await createPressSubCardRegistrar({ transport: o.transport, pressBaseUrl: c.pressServiceBaseUrl })(request);
  return r.code ? { registered: r.registered, code: r.code } : { registered: r.registered };
}
export { b64u, cardSecretsFromJson };
