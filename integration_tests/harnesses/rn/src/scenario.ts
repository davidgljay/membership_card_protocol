/**
 * RN-flavored smoke scenario (2.3): create wallet -> accept a targeted
 * offer -> validate the resulting card, using the real
 * `sdk-providers-rn`/`app-sdk`/`wallet-sdk`/`verifier` packages against a
 * live stack — mirrors the web harness's scenario.ts (Task 2.2) exactly,
 * with providers swapped for their RN equivalents. Runs directly under
 * jest/node (no bundler, no emulator — see jest.config.js/jest.setup.js's
 * docs for how sdk-providers-rn's native-module dependencies are mocked).
 *
 * The card is issued on the new press (press-service, private card format):
 * the offer is signed on the Node side (`prepare.ts`) before this scenario
 * runs; review, draft, countersignature, submission, the device sub-card
 * (`/v1/subcard/register`) and the card-verifier check run here
 * (`privateIssue.ts`). `setupWallet` still uses the legacy stack and verifier.
 *
 * PasskeyProvider is the one real behavioral divergence from 2.2: no
 * browser CDP virtual authenticator and no real device exist here, so
 * app-sdk's software authenticator (`FakeAuthenticator`, from
 * `@membership-card-protocol/app-sdk/testing`) stands in. It holds real
 * P-256 keys and returns a valid attestationObject, signed assertions and a
 * stable per-credential PRF output, which wallet-sdk (since v0.5) parses
 * and the wallet service verifies.
 */

import { CardVerifier } from '@membership-card-protocol/verifier';
import { EthersRpcProvider } from '@membership-card-protocol/verifier-rpc-provider';
import { FilebaseIpfsProvider } from '@membership-card-protocol/verifier-ipfs-provider';
import { AsyncStorageProvider, SecureEnclaveKeyProvider } from '@membership-card-protocol/sdk-providers-rn';
import {
  HpkeObliviousProtocolTransport,
  base64UrlToBytes,
  bytesToBase64Url,
  mlDsa44Sign,
} from '@membership-card-protocol/app-sdk';
import { FakeAuthenticator } from '@membership-card-protocol/app-sdk/testing';
import { setupWallet, reviewTargetedCardOffer } from '@membership-card-protocol/wallet-sdk';
import { createLegacyPressSubCardRegistrar } from './legacyRegistrar.js';
import { bypassPressLeg, currentSealingKey, holderKit, issueCard, privateReaders, registerDeviceSubCardOnPress } from './privateIssue.js';
import { createViemRegistryContract } from './registryContract.js';
import type { HarnessConfig } from './prepare.js';

export interface ScenarioResult {
  success: boolean;
  step?: string;
  error?: string;
  cardHash?: string;
  subCardRegistered?: boolean;
  mintedCardCid?: string;
  /** the card-verifier's result name for the issued card (`valid` is the only passing one) */
  verifierResult?: string;
  chainReachesTrustedRoot?: boolean | 'skipped';
  isCurrentlyValid?: boolean | 'skipped';
}

export async function runScenario(config: HarnessConfig): Promise<ScenarioResult> {
  let step = 'construct-providers';
  try {
    const rpc = new EthersRpcProvider(
      createViemRegistryContract({
        rpcUrl: config.arbitrumRpcUrl,
        storageAddress: config.storageContractAddress as `0x${string}`,
      })
    );
    const ipfs = new FilebaseIpfsProvider({ gatewayUrl: `${new URL(config.pressBaseUrl).protocol}//${new URL(config.pressBaseUrl).hostname}:8080/ipfs` });
    const cardVerifier = new CardVerifier({
      rpc,
      ipfs,
      trustedRoots: [config.rootCardAddress],
      appCertificationRoot: config.rootCardAddress,
      loginServiceCertificationRoot: '5e'.repeat(32), // card login: login service branch node (not on any test chain)
      fetchAnnotations: false,
    });

    const runId = `harness-${Date.now()}`;
    const storageProvider = new AsyncStorageProvider(runId);
    const secureKeyProvider = new SecureEnclaveKeyProvider();
    const passkeyProvider = new FakeAuthenticator({ rpId: 'localhost', origin: 'http://localhost:3002' });
    const transport = new HpkeObliviousProtocolTransport({
      relayBaseUrl: config.relayBaseUrl,
      walletServiceBaseUrl: config.walletServiceBaseUrl,
    });

    const rootPublicKey = base64UrlToBytes(config.rootCardPublicKeyB64);
    const rootSecretKey = base64UrlToBytes(config.rootCardSecretKeyB64);
    const walletAppCard = {
      cardPointer: config.rootCardAddress,
      publicKey: rootPublicKey,
      sign: (message: Uint8Array) => mlDsa44Sign(rootSecretKey, message),
    };
    // the wallet's own device sub-card goes through the legacy pipeline against the legacy press (see this file's header)
    const registerSubCard = createLegacyPressSubCardRegistrar({ transport, pressBaseUrl: config.pressBaseUrl });

    // the private card format: the press-service, its verifier and key resolver, and the offer's issuer card (whose content key the verifier is given)
    const priv = config.privateCard;
    const contentKeys = new Map<string, Uint8Array>([[priv.root.card, base64UrlToBytes(priv.root.key)]]);
    const readers = privateReaders(priv, contentKeys);
    // the press-service has no OHTTP gateway: this leg is direct (privateIssue.ts)
    const pressTransport = bypassPressLeg(transport);

    step = 'review-offer';
    const reviewResult = await reviewTargetedCardOffer(priv.offer, { kit: holderKit, keys: readers.keys, cardVerifier: readers.verifier, now: Date.now() });
    if (!reviewResult.approved) {
      return { success: false, step, error: `offer rejected (${reviewResult.code}): ${reviewResult.reason}` };
    }

    step = 'setup-wallet';
    let finalizeResult: { cardCid: string; newCardPublicKeyB64: string } | undefined;
    const box: { issued?: Awaited<ReturnType<typeof issueCard>> } = {};
    // The card's secrets are handed to a store before anything is signed (wallet-sdk's createCardFromTargetedOffer awaits `persist`). The wallet keyring has
    // no entry for a DID card's several keys yet, so the harness keeps them in memory: see privateIssue.ts.
    const secretStore = new Map<string, unknown>();
    const setupResult = await setupWallet({
      passkeyProvider,
      storageProvider,
      transport,
      secureKeyProvider,
      walletAppCard,
      registerSubCard,
      cardVerifier,
      capabilities: ['card_offer_accept'],
      notificationChannels: { email: 'harness@integration-tests.local' },
      postSetupHook: async () => {
        step = 'accept-offer';
        const issued = (box.issued = await issueCard({ config: priv, readers, transport: pressTransport, store: secretStore }));
        if (!issued.ok) {
          // review and approval happen before the submission, the press's answer is the last step
          step = issued.step === 'submit' ? 'finalize-with-press' : step;
          throw new Error(`${issued.step}: ${issued.code}`);
        }
        step = 'finalize-with-press';
        finalizeResult = { cardCid: issued.card, newCardPublicKeyB64: bytesToBase64Url(issued.secrets.keys.card.publicKey) };
        return finalizeResult;
      },
    });

    if (!finalizeResult) {
      return { success: false, step, error: 'postSetupHook did not run' };
    }

    // setupWallet's own device sub-card registration (legacy pipeline, legacy press) uses `cardHash`, the wallet account identity, which is never a card
    // on any press, so it is expected to fail every time; that is not what this step tests. The device sub-card of the card just issued is registered on
    // the new press through POST /v1/subcard/register, by the root issuer acting as the wallet's own app (branch `wallet` of the app list).
    step = 'register-device-subcard-for-holder-membership-card';
    const issued = box.issued;
    if (!issued?.ok) return { success: false, step, error: 'no issued card' };
    contentKeys.set(issued.card, issued.secrets.K);
    const deviceSubCardResult = await registerDeviceSubCardOnPress({
      config: priv, readers, transport: pressTransport, sealingPublicKey: await currentSealingKey(priv, readers),
      holder: { scid: issued.scid, keyRef: issued.keyRef, K: issued.secrets.K, proofNonce: issued.proofNonce, signingKey: issued.secrets.keys.card.secretKey },
    });
    if (!deviceSubCardResult.registered) {
      return { success: false, step, error: `sub-card registration refused: ${deviceSubCardResult.code ?? 'unknown'}` };
    }

    step = 'validate-card';
    // One result of the card-verifier: `valid` means the chain reaches a trusted root and the card is currently valid (nothing weaker passes).
    const verifyResult = await readers.verifier.verifyCard(issued.card);
    const valid = verifyResult.result === 'valid';

    return {
      success: valid,
      cardHash: setupResult.cardHash,
      subCardRegistered: deviceSubCardResult.registered,
      mintedCardCid: finalizeResult.cardCid,
      verifierResult: verifyResult.result,
      chainReachesTrustedRoot: valid,
      isCurrentlyValid: valid,
    };
  } catch (err) {
    return { success: false, step, error: err instanceof Error ? `${err.message}\n${err.stack ?? ''}` : String(err) };
  }
}
