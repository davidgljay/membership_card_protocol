import { describe, it, expect, vi } from 'vitest';
import { base64UrlToBytes, keccak256, cardIdFromScid } from '@membership-card-protocol/app-sdk';
import type { ObliviousProtocolTransport } from '@membership-card-protocol/app-sdk';
import { verifyClaim } from '../../../../../press-core/src/index.js';
import { acceptOpenOfferForNewWallet, WalletCreatedClaimFailedError } from '../../src/offers/newWalletOpenOfferAcceptance.js';
import { acceptOpenOfferForExistingWallet } from '../../src/offers/existingWalletOpenOfferAcceptance.js';
import { decryptKeyring } from '../../src/wallet/keyring.js';
import { passkeyOutputFromPrf } from '../../src/wallet/kdf.js';
import { unwrapDeviceWrapper } from '../../src/wallet/deviceWrapper.js';
import { GOVERNANCE_PRESSES, NOW, PRESS_URL, makeOffer, makePasskeyProvider, makeSecureKeyProvider, makeStorage, makeWorld, readJsonBody } from '../helpers/openOfferWorld.js';

// Rewritten with the design (open offers in the private card format): the wallet is set up as `setupWallet` now sets it up (a random wallet_id and an account
// key, no primary card and no device sub-card), the offer is reviewed through the card-verifier's port, the card's secrets go to the keyring and are
// confirmed by the wallet service before the claim is signed, and the claim is press-core's `ClaimRequest` posted to /v1/offer/claim.
const NOTIFY = { email: 'holder@example.com' };
const PRF = new TextEncoder().encode('device-attestation'), CRED = new TextEncoder().encode('device-credential');

const base = (w: ReturnType<typeof makeWorld>, offer: ReturnType<typeof makeOffer>, over: Record<string, unknown> = {}) => ({
  offer: offer.fetched, verification: { verifier: offer.verifier, governancePresses: GOVERNANCE_PRESSES }, kit: offer.kit, sealingPublicKey: offer.sealingPublicKey, host: 'example.com', now: NOW,
  passkeyProvider: makePasskeyProvider(PRF, CRED), storageProvider: makeStorage(), transport: w.transport, notificationChannels: NOTIFY, ...over,
});

const decryptionKeyOf = (state: ReturnType<typeof makeWorld>['state'], walletId: string, prf = PRF) => {
  const account = state.accounts.get(walletId)!;
  return unwrapDeviceWrapper(passkeyOutputFromPrf(prf), account.serviceSecret, base64UrlToBytes(account.deviceWrapper!), { walletId, credentialId: base64UrlToBytes(account.deviceCredentialId!) });
};

describe('acceptOpenOfferForNewWallet', () => {
  it('end to end: reviews the offer, sets up a new wallet, stores the card\'s secrets with the wallet service, then claims it on the offer\'s press through the transport', async () => {
    const w = makeWorld(), offer = makeOffer(), storageProvider = makeStorage();
    const result = await acceptOpenOfferForNewWallet(base(w, offer, { storageProvider }) as never);
    expect(result.approved).toBe(true);
    if (!result.approved) throw new Error('unreachable');

    // the claim reached the offer's press, and is press-core's claim: signed by the new card's key, naming the offer object, its epoch and a fetch token
    expect(w.state.claims).toHaveLength(1);
    expect(w.state.claims[0]!.baseUrl).toBe(PRESS_URL);
    const claim = w.state.claims[0]!.body as never as Parameters<typeof verifyClaim>[0];
    expect(claim).toMatchObject({ v: 1, kind: 'offer-claim', offer: { obj: offer.obj, epoch: 1 } });
    expect(claim.offer.fetch_token).toMatch(/^[0-9a-f]{64}$/);
    expect(result.card).toBe(cardIdFromScid(result.scid));
    expect(result.redirectUrl).toBe('https://example.com/welcome');
    expect(result.certificate).toMatchObject({ time: '2026-12-31T12:00:01Z' });
    expect(result.receipt).toMatchObject({ claim_no: 1 });

    // the keyring holds the account key and the new card, named by the card id (never a hash of a key); the card's secrets are in the entry
    const decryptionKey = decryptionKeyOf(w.state, result.walletSetup.walletId);
    const entries = decryptKeyring(storageProvider.store.get('keyring')!, decryptionKey);
    expect(entries.map((e) => e.cardAddress)).toEqual([result.walletSetup.walletId, result.card]);
    const entry = entries[1]!;
    expect(entry.card).toMatchObject({ v: 1, kind: 'did-card-keys', scid: result.scid, card: result.card, origin: { offer: offer.obj } });
    expect(verifyClaim(claim, entry.card!.signing.publicKey)).toBe(true);     // the claim's key is the one stored
    expect(Array.from(entry.privateKey)).toEqual(Array.from(entry.card!.signing.secretKey));
    expect(Object.keys(entry.card!.recovery).sort()).toEqual(['receivingPublicKey', 'signingPublicKey']);   // recovery secret keys are not in the keyring

    // the wallet service holds the same keyring, stored BEFORE the claim was sent (no claim until the keyring is stored)
    const account = w.state.accounts.get(result.walletSetup.walletId)!;
    expect(account.keyringId).toBe(keccak256(storageProvider.store.get('keyring')!));
    expect(result.walletSetup.keyringId).toBe(account.keyringId);
    const calls = (w.transport.request as ReturnType<typeof vi.fn>).mock.calls as Array<[{ kind: string }, { method: string; path: string; headers?: Record<string, string> }]>;
    const lastPut = calls.map(([, o], i) => (o.method === 'PUT' && o.path === `/accounts/${result.walletSetup.walletId}/keyring` ? i : -1)).filter((i) => i >= 0).pop()!;
    expect(lastPut).toBeLessThan(calls.findIndex(([d]) => d.kind === 'press'));
    expect(calls[lastPut]![1].headers?.['authorization']).toMatch(/^Bearer /);

    // setup made no device sub-card and no primary card; the card's device sub-card is for its first use
    expect('subCardRegistered' in result.walletSetup).toBe(false);
    expect(result.deviceSubCard).toBeUndefined();
    // the verifier was given the link's key and the fetched package
    expect(offer.asked).toEqual([{ k: offer.fetched.link.k, pkg: offer.fetched.package, obj: offer.obj }]);
  });

  it('with deviceSubCard options, the device sub-card for this (device, card) is ensured once the card exists, and a refusal does not undo the acceptance', async () => {
    const w = makeWorld(), offer = makeOffer();
    const seen: string[] = [];
    const build = vi.fn(async (i: { cardId: string }) => { seen.push(i.cardId); return { request: true }; });
    const registerSubCard = vi.fn(async () => ({ registered: false, code: 'SUBCARD_NOT_ALLOWED' }));
    const result = await acceptOpenOfferForNewWallet(base(w, offer, { deviceSubCard: { secureKeyProvider: makeSecureKeyProvider(), build, registerSubCard, capabilities: ['sign'] } }) as never);
    if (!result.approved) throw new Error('rejected');
    expect(build).toHaveBeenCalledTimes(1);
    expect(seen).toEqual([result.card]);
    expect(result.deviceSubCard).toMatchObject({ status: 'refused', cardId: result.card, code: 'SUBCARD_NOT_ALLOWED' });
  });

  it('the wallet service refuses the card keyring: no claim is signed or sent, a WalletCreatedClaimFailedError names the wallet, and the existing-wallet retry makes the card', async () => {
    const gate = { on: true }, w = makeWorld({ refuseCardKeyring: gate }), offer = makeOffer(), storageProvider = makeStorage();
    const err = await acceptOpenOfferForNewWallet(base(w, offer, { storageProvider }) as never).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(WalletCreatedClaimFailedError);
    const failed = err as WalletCreatedClaimFailedError;
    expect(w.state.accounts.has(failed.walletId)).toBe(true);
    expect(w.state.claimAttempts).toBe(0);
    expect(failed.failure).toMatchObject({ ok: false, step: 'persist', code: 'SECRETS_NOT_STORED' });
    expect(failed.claim).toBeUndefined();
    await expect(failed.resubmitClaim(w.transport)).rejects.toThrow(/no claim was signed/);

    gate.on = false;
    const retried = await acceptOpenOfferForExistingWallet({
      offer: offer.fetched, verification: { verifier: offer.verifier, governancePresses: GOVERNANCE_PRESSES }, kit: offer.kit, sealingPublicKey: offer.sealingPublicKey, host: 'example.com', now: NOW,
      transport: w.transport, storageProvider, decryptionKey: decryptionKeyOf(w.state, failed.walletId), walletId: failed.walletId, sessionToken: 'session-token-1',
    } as never);
    expect(retried.approved).toBe(true);
    expect(w.state.claims).toHaveLength(1);
  });

  it('the press refuses or cannot be reached after signing: the error carries the signed claim, resubmitClaim sends exactly it, and a retry of the offer names the same card', async () => {
    const w = makeWorld({ claimAnswers: ['down', { status: 200, body: { ok: true, certificate: { time: 't', recertified: false }, attestation: { as_of: 't' } } }] });
    const offer = makeOffer(), storageProvider = makeStorage();
    const err = await acceptOpenOfferForNewWallet(base(w, offer, { storageProvider }) as never).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(WalletCreatedClaimFailedError);
    const failed = err as WalletCreatedClaimFailedError;
    expect(failed.pressBaseUrl).toBe(PRESS_URL);
    expect(failed.failure).toMatchObject({ ok: false, step: 'submit', code: 'PRESS_UNREACHABLE' });
    expect(failed.claim).toBeDefined();
    expect(failed.card).toBeDefined();
    expect(w.state.claims).toHaveLength(0);
    // the card's secrets are already stored by the wallet service
    const decryptionKey = decryptionKeyOf(w.state, failed.walletId);
    const service = decryptKeyring(base64UrlToBytes(w.state.keyringBlobsById.get(w.state.accounts.get(failed.walletId)!.keyringId)!), decryptionKey);
    expect(service.map((e) => e.cardAddress)).toEqual([failed.walletId, failed.card]);
    // resubmitting sends exactly the claim that was signed
    const again = await failed.resubmitClaim(w.transport);
    expect(again).toMatchObject({ ok: true });
    expect(w.state.claims).toHaveLength(1);
    expect(w.state.claims[0]!.body).toEqual(JSON.parse(JSON.stringify(failed.claim)));
    expect((w.state.claims[0]!.body as { card: { entry: { obj: string } } }).card.entry.obj).toBe(failed.card);
  });

  it('WalletCreatedClaimFailedError.resubmitClaim refuses when no claim was signed', async () => {
    const e = new WalletCreatedClaimFailedError('ab'.repeat(32), new Error('keyring refused'), PRESS_URL);
    expect(e.claim).toBeUndefined();
    await expect(e.resubmitClaim(makeWorld().transport)).rejects.toThrow(/no claim was signed/);
  });

  it.each([
    ['an issuer the verifier cannot trust', { verdict: { code: 'ISSUER_INVALID' } }, 'issuer_chain_not_trusted'],
    ['an offer that is not signed by the issuer', { verdict: { code: 'OFFER_SIGNATURE_INVALID' } }, 'issuer_signature_invalid'],
    ['a frozen offer', { frozen: true }, 'offer_frozen'],
    ['recipients that cannot be read', { recipients: 'fail' as const }, 'claim_recipients_unavailable'],
  ])('rejects %s before any wallet setup or network side effect', async (_n, offerOpts, code) => {
    const w = makeWorld(), offer = makeOffer(offerOpts as never);
    const result = await acceptOpenOfferForNewWallet(base(w, offer) as never);
    expect(result).toMatchObject({ approved: false, code });
    expect(w.state.accounts.size).toBe(0);
    expect(w.state.claimAttempts).toBe(0);
    expect(w.transport.request).not.toHaveBeenCalled();
  });

  it('a press that is not in the governance list is rejected before anything is opened', async () => {
    const w = makeWorld(), offer = makeOffer();
    const result = await acceptOpenOfferForNewWallet(base(w, offer, { verification: { verifier: offer.verifier, governancePresses: [{ press_id: 'other', url: 'https://other.example' }] } }) as never);
    expect(result).toMatchObject({ approved: false, code: 'press_not_authorized' });
    expect(offer.asked).toEqual([]);
    expect(w.state.accounts.size).toBe(0);
  });

  it('registers with the login router after acceptance when asked (card_login.md)', async () => {
    const w = makeWorld(), offer = makeOffer();
    const token = { v: 1 } as never;
    const result = await acceptOpenOfferForNewWallet(base(w, offer, { loginRouter: { routerOrigin: 'https://router.example', token, next: 'https://example.com/welcome' } }) as never);
    if (!result.approved) throw new Error('rejected');
    expect(result.routerRegistrationUrl).toMatch(/^https:\/\/router\.example\//);
  });
});
void (null as unknown as ObliviousProtocolTransport); void readJsonBody;
