import { describe, it, expect } from 'vitest';
import type { ObliviousProtocolTransport } from '@membership-card-protocol/app-sdk';
import { cardIdFromScid } from '@membership-card-protocol/app-sdk';
import { formatOfferLink, openOfferHolderKit } from '../../../../../press-core/src/index.js';
import { scene, policyDoc, publishOpenOffer } from '../../../../../card-verifier/test/harness.js';
import { openOfferClaimRecipients, verifyOfferPackage } from '../../../../../card-verifier/src/index.js';
import { PRESS_ID } from '../../../../../press-service/test/world.js';
import { acceptOpenOfferForNewWallet } from '../../src/offers/newWalletOpenOfferAcceptance.js';
import { acceptOpenOfferForExistingWallet } from '../../src/offers/existingWalletOpenOfferAcceptance.js';
import { parseOfferLink, type FetchedOpenOffer } from '../../src/offers/fetchOpenOffer.js';
import type { OpenOfferVerifierPort } from '../../src/offers/offerVerification.js';
import { OpenOfferClaimFailedError, type OpenOfferKit } from '../../src/offers/claimOpenOffer.js';
import { decryptKeyring } from '../../src/wallet/keyring.js';
import { keyringContentKeySource } from '../../src/wallet/cardKeys.js';
import { passkeyOutputFromPrf } from '../../src/wallet/kdf.js';
import { unwrapDeviceWrapper } from '../../src/wallet/deviceWrapper.js';
import { base64UrlToBytes } from '@membership-card-protocol/app-sdk';
import { jsonResponse, makePasskeyProvider, makeStorage, makeWorld, PRESS_URL } from '../helpers/openOfferWorld.js';

// The wallet SDK's flow against a REAL in-process press (press-service) and the real card-verifier: the offer is reviewed through the verifier, the
// claim built by press-core's kit is accepted by the press, and the claimed card then verifies as valid. Only the wallet service is a stub.
const PRF = new TextEncoder().encode('device-attestation'), CRED = new TextEncoder().encode('device-credential');

describe('open offer, new format, against a real press and the real card-verifier', () => {
  it('new wallet: review, setup, store, claim; the card verifies valid; asking again names the same card; another wallet gets the second place', async () => {
    const s = await scene({ doc: (w) => policyDoc(w, { allow_open_offers: true }) });
    const off = await publishOpenOffer(s);
    const link = parseOfferLink(formatOfferLink({ router: 'https://login.membershipcard.io', o: off.obj, k: off.k, p: PRESS_URL }))!;
    const fetched: FetchedOpenOffer = { link, pressId: PRESS_ID, package: off.wire as never, epoch: 0, frozen: false };
    const verifier: OpenOfferVerifierPort = {
      verifyOfferPackage: (i) => verifyOfferPackage(s.verifier, i) as never,
      claimRecipients: (v) => openOfferClaimRecipients(s.verifier, v as never) as never,
    };
    const world = makeWorld();
    const transport: ObliviousProtocolTransport = {
      request: async (dest, r) => {
        if (dest.kind === 'press' && r.method === 'POST' && r.path === '/v1/offer/claim') {
          const answer = await s.press.claimOffer(JSON.parse(new TextDecoder().decode(r.body)));
          return jsonResponse(answer.ok ? 200 : 409, answer);
        }
        return world.transport.request(dest, r);
      },
    };
    const common = {
      offer: fetched, verification: { verifier, governancePresses: [{ press_id: PRESS_ID, url: PRESS_URL }] }, kit: openOfferHolderKit as unknown as OpenOfferKit,
      sealingPublicKey: s.w.sealingPk, host: 'example.com', now: () => s.w.now, transport,
    };
    const storageProvider = makeStorage();
    const created = await acceptOpenOfferForNewWallet({
      ...common, storageProvider, passkeyProvider: makePasskeyProvider(PRF, CRED), notificationChannels: { email: 'holder@example.com' },
    } as never);
    if (!created.approved) throw new Error(`rejected: ${created.code}`);
    expect(created.card).toBe(cardIdFromScid(created.scid));
    expect(created.receipt).toMatchObject({ claim_no: 1 });

    const account = world.state.accounts.get(created.walletSetup.walletId)!;
    const decryptionKey = unwrapDeviceWrapper(passkeyOutputFromPrf(PRF), account.serviceSecret, base64UrlToBytes(account.deviceWrapper!), { walletId: created.walletSetup.walletId, credentialId: base64UrlToBytes(account.deviceCredentialId!) });
    const entries = decryptKeyring(storageProvider.store.get('keyring')!, decryptionKey);
    expect(entries.map((e) => e.cardAddress)).toEqual([created.walletSetup.walletId, created.card]);

    // the press certified the card: the verifier, reading the registry, says valid, with the keys the wallet stored
    s.keys.set({ p: { card: created.card } } as never, (await keyringContentKeySource(entries).keyFor(created.card))! as never);
    const checked = await s.verifier.verifyCard(created.card);
    expect([checked.result, checked.reason]).toEqual(['valid', undefined]);

    // The same wallet asking again for the same offer names the card it already has (the keyring holds it). The claim is rebuilt with a new expiry, so it
    // is not the press's idempotent retry of the first one: the press says the card is already there, and the wallet reports it as a failure of the claim step.
    const again = await acceptOpenOfferForExistingWallet({
      ...common, storageProvider, decryptionKey, walletId: created.walletSetup.walletId, sessionToken: 'session-token-1',
    } as never).catch((e: unknown) => e);
    expect(again).toBeInstanceOf(OpenOfferClaimFailedError);
    expect((again as OpenOfferClaimFailedError).failure).toMatchObject({ step: 'submit', code: 'SCID_IN_USE', card: created.card });
    expect(decryptKeyring(storageProvider.store.get('keyring')!, decryptionKey)).toHaveLength(2);

    // Another wallet claiming the same offer gets its own card, the second place.
    const world2 = makeWorld();
    const other = await acceptOpenOfferForNewWallet({
      ...common, transport: { request: (d, r) => (d.kind === 'press' ? transport.request(d, r) : world2.transport.request(d, r)) },
      storageProvider: makeStorage(), passkeyProvider: makePasskeyProvider(PRF, CRED), notificationChannels: { email: 'other@example.com' },
    } as never);
    if (!other.approved) throw new Error(`rejected: ${other.code}`);
    expect(other.card).not.toBe(created.card);
    expect(other.receipt).toMatchObject({ claim_no: 2 });
  });
});
