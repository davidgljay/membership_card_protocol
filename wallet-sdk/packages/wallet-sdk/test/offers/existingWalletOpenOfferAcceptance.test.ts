import { describe, it, expect, vi } from 'vitest';
import { base64UrlToBytes, keccak256, cardIdFromScid } from '@membership-card-protocol/app-sdk';
import { cardSecretsFromJson, verifyClaim } from '../../../../../press-core/src/index.js';
import { setupWallet } from '../../src/wallet/setupWallet.js';
import { acceptOpenOfferForExistingWallet } from '../../src/offers/existingWalletOpenOfferAcceptance.js';
import { OpenOfferClaimFailedError } from '../../src/offers/claimOpenOffer.js';
import { decryptKeyring } from '../../src/wallet/keyring.js';
import { passkeyOutputFromPrf } from '../../src/wallet/kdf.js';
import { unwrapDeviceWrapper } from '../../src/wallet/deviceWrapper.js';
import { GOVERNANCE_PRESSES, NOW, PRESS_URL, makeOffer, makePasskeyProvider, makeSecureKeyProvider, makeStorage, makeWorld } from '../helpers/openOfferWorld.js';

// Rewritten with the design (open offers in the private card format): the existing wallet only stores the card's secrets (keyring, confirmed by the wallet
// service) and posts press-core's claim to /v1/offer/claim; it never sets up a wallet, a passkey or a primary card.
const PRF = new TextEncoder().encode('device-attestation'), CRED = new TextEncoder().encode('device-credential');

async function existingWallet(w: ReturnType<typeof makeWorld>) {
  const storageProvider = makeStorage();
  const setup = await setupWallet({ passkeyProvider: makePasskeyProvider(PRF, CRED), storageProvider, transport: w.transport, notificationChannels: { email: 'holder@example.com' } } as never);
  const account = w.state.accounts.get(setup.walletId)!;
  const decryptionKey = unwrapDeviceWrapper(passkeyOutputFromPrf(PRF), account.serviceSecret, base64UrlToBytes(account.deviceWrapper!), { walletId: setup.walletId, credentialId: base64UrlToBytes(account.deviceCredentialId!) });
  return { storageProvider, walletId: setup.walletId, decryptionKey };
}
const args = (o: ReturnType<typeof makeOffer>, w: ReturnType<typeof makeWorld>, ex: Awaited<ReturnType<typeof existingWallet>>, over: Record<string, unknown> = {}) => ({
  offer: o.fetched, verification: { verifier: o.verifier, governancePresses: GOVERNANCE_PRESSES }, kit: o.kit, sealingPublicKey: o.sealingPublicKey, host: 'example.com', now: NOW,
  transport: w.transport, storageProvider: ex.storageProvider, decryptionKey: ex.decryptionKey, walletId: ex.walletId, sessionToken: 'session-token-1', ...over,
});

describe('acceptOpenOfferForExistingWallet', () => {
  it('adds the card to the existing wallet: keyring stored first, claim signed by the card key, posted to the offer\'s press', async () => {
    const w = makeWorld(), ex = await existingWallet(w), offer = makeOffer();
    const accounts = w.state.accounts.size;
    const result = await acceptOpenOfferForExistingWallet(args(offer, w, ex) as never);
    if (!result.approved) throw new Error('rejected');
    expect(w.state.accounts.size).toBe(accounts);                      // no second wallet
    expect(result.card).toBe(cardIdFromScid(result.scid));
    expect(result.redirectUrl).toBe('https://example.com/welcome');
    expect(w.state.claims).toHaveLength(1);
    expect(w.state.claims[0]!.baseUrl).toBe(PRESS_URL);
    const claim = w.state.claims[0]!.body as never as Parameters<typeof verifyClaim>[0];
    const entries = decryptKeyring(ex.storageProvider.store.get('keyring')!, ex.decryptionKey);
    expect(entries.map((e) => e.cardAddress)).toEqual([ex.walletId, result.card]);
    expect(verifyClaim(claim, cardSecretsFromJson((entries[1]!.secrets as { secrets: never }).secrets).keys.card.publicKey)).toBe(true);
    // the wallet service holds the keyring with the card
    expect(w.state.accounts.get(ex.walletId)!.keyringId).toBe(keccak256(ex.storageProvider.store.get('keyring')!));
  });

  it('a rejected offer has no side effect: no keyring write, no claim', async () => {
    const w = makeWorld(), ex = await existingWallet(w), offer = makeOffer({ frozen: true });
    const before = ex.storageProvider.store.get('keyring')!;
    const calls = (w.transport.request as ReturnType<typeof vi.fn>).mock.calls.length;
    const result = await acceptOpenOfferForExistingWallet(args(offer, w, ex) as never);
    expect(result).toMatchObject({ approved: false, code: 'offer_frozen' });
    expect((w.transport.request as ReturnType<typeof vi.fn>).mock.calls.length).toBe(calls);
    expect(ex.storageProvider.store.get('keyring')).toBe(before);
  });

  it('a press failure throws OpenOfferClaimFailedError with the signed claim; calling again claims the same card (one card per offer)', async () => {
    const w = makeWorld({ claimAnswers: ['down', { status: 200, body: { ok: true, certificate: { time: 't' }, attestation: { as_of: 't' } } }] });
    const ex = await existingWallet(w), offer = makeOffer();
    const err = await acceptOpenOfferForExistingWallet(args(offer, w, ex) as never).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(OpenOfferClaimFailedError);
    const failure = (err as OpenOfferClaimFailedError).failure;
    expect(failure).toMatchObject({ ok: false, step: 'submit', code: 'PRESS_UNREACHABLE' });
    const again = await acceptOpenOfferForExistingWallet(args(offer, w, ex) as never);
    if (!again.approved) throw new Error('rejected');
    expect(again.card).toBe(failure.card);
    expect(decryptKeyring(ex.storageProvider.store.get('keyring')!, ex.decryptionKey)).toHaveLength(2);
  });

  it('the wallet service refusing the keyring: nothing is signed or sent', async () => {
    const gate = { on: false }, w = makeWorld({ refuseCardKeyring: gate }), ex = await existingWallet(w), offer = makeOffer();
    gate.on = true;
    const err = await acceptOpenOfferForExistingWallet(args(offer, w, ex) as never).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(OpenOfferClaimFailedError);
    expect((err as OpenOfferClaimFailedError).failure).toMatchObject({ step: 'persist', code: 'SECRETS_NOT_STORED' });
    expect(w.state.claimAttempts).toBe(0);
  });

  it('makes the device sub-card for the new card after the claim, when asked', async () => {
    const w = makeWorld(), ex = await existingWallet(w), offer = makeOffer();
    const build = vi.fn(async () => ({ request: true })), registerSubCard = vi.fn(async () => ({ registered: true }));
    const result = await acceptOpenOfferForExistingWallet(args(offer, w, ex, { deviceSubCard: { secureKeyProvider: makeSecureKeyProvider(), build, registerSubCard, capabilities: ['sign'] } }) as never);
    if (!result.approved) throw new Error('rejected');
    expect(result.deviceSubCard).toMatchObject({ status: 'registered', cardId: result.card });
    expect(w.state.claims).toHaveLength(1);
  });
});
