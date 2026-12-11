import { describe, it, expect, vi } from 'vitest';
import type { IpfsProvider, RpcProvider } from '@membership-card-protocol/verifier';
import { createCardVerifier } from '../../src/verification/CardVerifier.js';
import { requestSubCard } from '../../src/subcards/requestSubCard.js';
import { handleSubCardRequest } from '../../src/subcards/handleSubCardRequest.js';
import { assembleSubCardConsent, type SubCardConsentData } from '../../src/subcards/consent.js';
import { countersignSubCardRequest } from '../../src/subcards/countersign.js';
import { registerDeviceSubCard, type SignedSubCardDocument } from '../../src/wallet/deviceSubCard.js';
import { mlDsa44GenerateKeypair, mlDsa44Sign, mlDsa44Verify } from '../../src/crypto/mldsa.js';
import { canonicalize } from '../../src/crypto/canonicalize.js';
import { keccak256 } from '../../src/crypto/hashes.js';
import { base64UrlToBytes } from '../../src/util/base64url.js';
import type { WalletAppCardIdentity } from '../../src/wallet/deviceSubCard.js';
import type { SecureKeyProvider } from '../../src/providers/SecureKeyProvider.js';
// Reused directly from the verifier package's own test suite (same monorepo
// pattern as client-sdk/test/matrix/discovery.test.ts) — `handleSubCardRequest`
// passes `pubkey` to `verifyCard`, so `is_currently_valid` requires a real,
// decryptable `CardDocument` at the app card's `log_head_cid`.
import {
  encryptForCard,
  makeCardDoc,
} from '../../../../../membership_card_verifier/packages/verifier/test/fixtures.js';

const GOVERNANCE_APP_CERT_ROOT = 'ff'.repeat(32);
const APP_CARD_CID = 'QmAppCardGenesis';

/** A real, self-signed genesis `CardDocument` for the app card (no `entry_type` -> Stage 4 treats it as never updated / not revoked). */
function appCardIpfs(appCardPublicKey: Uint8Array, appCardSecretKey: Uint8Array): IpfsProvider {
  const doc = makeCardDoc(appCardPublicKey, appCardSecretKey, appCardSecretKey, appCardSecretKey, []);
  const encoded = encryptForCard(appCardPublicKey, Buffer.from(JSON.stringify(doc)));
  return {
    fetch: async (cid: string) => {
      if (cid !== APP_CARD_CID) throw new Error(`unexpected cid: ${cid}`);
      return encoded;
    },
  };
}

function makeFakeSecureKeyProvider(): SecureKeyProvider & { keys: Map<string, Uint8Array> } {
  const keys = new Map<string, Uint8Array>();
  const secretKeys = new Map<string, Uint8Array>();
  return {
    keys,
    generateKey: vi.fn(async (keyId: string) => {
      const keypair = mlDsa44GenerateKeypair();
      keys.set(keyId, keypair.publicKey);
      secretKeys.set(keyId, keypair.secretKey);
      return keypair.publicKey;
    }),
    sign: vi.fn(async (keyId: string, message: Uint8Array) => {
      const secretKey = secretKeys.get(keyId);
      if (!secretKey) throw new Error('no key');
      return mlDsa44Sign(secretKey, message);
    }),
    getPublicKey: vi.fn(async (keyId: string) => keys.get(keyId)),
    delete: vi.fn(),
  };
}

function makeFakeAppCard(): { identity: WalletAppCardIdentity; secretKey: Uint8Array } {
  const keypair = mlDsa44GenerateKeypair();
  return {
    identity: {
      cardPointer: keccak256(keypair.publicKey),
      publicKey: keypair.publicKey,
      sign: (message: Uint8Array) => mlDsa44Sign(keypair.secretKey, message),
    },
    secretKey: keypair.secretKey,
  };
}

function makeHappyPathRpc(appCardAddress: string): RpcProvider {
  return {
    getCardEntry: async (address) =>
      address === appCardAddress
        ? { log_head_cid: APP_CARD_CID, policy_address: 'policy', last_press_address: 'press', forward_to: null, exists: true }
        : null,
    isPolicyAuthorizer: async (address) => address === appCardAddress,
    getPressAuthorization: async () => null,
    getSubCardEntry: async () => null,
    getCardEventLog: async () => [],
    getEasAnnotations: async () => [],
  };
}

async function makeConsent(capabilities: string[], grantable: string[]): Promise<{ consent: SubCardConsentData; holder: ReturnType<typeof mlDsa44GenerateKeypair>; appCard: WalletAppCardIdentity }> {
  const secureKeyProvider = makeFakeSecureKeyProvider();
  const appCard = makeFakeAppCard();
  const holder = mlDsa44GenerateKeypair();
  const { document } = await requestSubCard({
    secureKeyProvider,
    subCardKeyId: 'app-sub-card-key',
    appCard: appCard.identity,
    holderPrimaryCard: keccak256(holder.publicKey),
    holderPrimaryCardPubkey: holder.publicKey,
    capabilities,
    attestationLevel: 'T1',
  });

  const appCardAddress = keccak256(appCard.identity.publicKey);
  const cardVerifier = createCardVerifier({
    rpc: makeHappyPathRpc(appCardAddress),
    ipfs: appCardIpfs(appCard.identity.publicKey, appCard.secretKey),
    appCertificationRoot: GOVERNANCE_APP_CERT_ROOT,
    trustedRoots: [GOVERNANCE_APP_CERT_ROOT, appCardAddress],
  });
  const validated = await handleSubCardRequest({ cardVerifier, request: document });
  if (!validated.valid) throw new Error('fixture setup failed');

  const consent = assembleSubCardConsent({
    validated,
    appIdentity: { name: 'Example App' },
    walletGrantableCapabilities: grantable,
  });

  return { consent, holder, appCard: appCard.identity };
}

describe('countersignSubCardRequest', () => {
  it('produces a fully verifiable SignedSubCardDocument when approvedCapabilities exactly matches requested', async () => {
    const { consent, holder, appCard } = await makeConsent(['auth_response'], ['auth_response']);
    const registerSubCard = vi.fn(async (_doc: SignedSubCardDocument) => ({ registered: true }));

    const outcome = await countersignSubCardRequest({
      consentData: consent,
      decision: { approved: true, approvedCapabilities: ['auth_response'] },
      primarySecretKey: holder.secretKey,
      registerSubCard,
    });

    expect(outcome.countersigned).toBe(true);
    if (!outcome.countersigned) throw new Error('unreachable');
    expect(outcome.registered).toBe(true);
    expect(registerSubCard).toHaveBeenCalledWith(outcome.document);

    const doc = outcome.document;
    const { app_signature, holder_signature, ...withoutSignatures } = doc;
    expect(mlDsa44Verify(appCard.publicKey, canonicalize(withoutSignatures), base64UrlToBytes(app_signature))).toBe(true);
    const withAppSig = { ...withoutSignatures, app_signature };
    expect(mlDsa44Verify(holder.publicKey, canonicalize(withAppSig), base64UrlToBytes(holder_signature))).toBe(true);
  });

  it('refuses to countersign (and never calls registerSubCard) when approvedCapabilities is a strict subset of requested', async () => {
    const { consent, holder } = await makeConsent(['auth_response', 'exchange_offer'], ['auth_response']);
    const registerSubCard = vi.fn(async () => ({ registered: true }));

    const outcome = await countersignSubCardRequest({
      consentData: consent,
      decision: { approved: true, approvedCapabilities: consent.grantableCapabilities }, // narrower than requested
      primarySecretKey: holder.secretKey,
      registerSubCard,
    });

    expect(outcome.countersigned).toBe(false);
    if (outcome.countersigned) throw new Error('unreachable');
    expect(outcome.reason).toMatch(/exactly match/);
    expect(registerSubCard).not.toHaveBeenCalled();
  });

  it('refuses to countersign when the consent decision was not approved', async () => {
    const { consent, holder } = await makeConsent(['auth_response'], ['auth_response']);
    const registerSubCard = vi.fn(async () => ({ registered: true }));

    const outcome = await countersignSubCardRequest({
      consentData: consent,
      decision: { approved: false, approvedCapabilities: [] },
      primarySecretKey: holder.secretKey,
      registerSubCard,
    });

    expect(outcome.countersigned).toBe(false);
    if (outcome.countersigned) throw new Error('unreachable');
    expect(registerSubCard).not.toHaveBeenCalled();
  });
});

describe('self-signing exception (Step 2.2, unchanged)', () => {
  it('registers the wallet\'s own device sub-card without any SubCardConsentData ever being constructed', async () => {
    const secureKeyProvider = makeFakeSecureKeyProvider();
    const walletAppCard = makeFakeAppCard().identity; // stands in for the wallet's own app card
    const primary = mlDsa44GenerateKeypair();
    const registerSubCard = vi.fn(async (_doc: SignedSubCardDocument) => ({ registered: true }));

    // Directly calling registerDeviceSubCard — no assembleSubCardConsent or
    // countersignSubCardRequest call anywhere in this path.
    const result = await registerDeviceSubCard({
      secureKeyProvider,
      cardHash: keccak256(primary.publicKey),
      primaryPublicKey: primary.publicKey,
      primarySecretKey: primary.secretKey,
      walletAppCard,
      registerSubCard,
      capabilities: ['auth_response'],
    });

    expect(result.registered).toBe(true);
    expect(registerSubCard).toHaveBeenCalledTimes(1);
    // The document was produced and registered without a consent structure
    // ever existing — registerDeviceSubCard's own signature confirms this
    // structurally (it takes no SubCardConsentData/ConsentDecision
    // parameter at all).
    expect(result.document.holder_signature).toBeTruthy();
  });
});
