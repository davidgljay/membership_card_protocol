/**
 * Node-side setup, run before the jest scenario executes. Identical in
 * substance to the web harness's `prepare.ts` (no browser dependency in
 * either harness, so duplicated rather than shared): the legacy stack (old
 * press, chain) for `setupWallet` only, and the private card format on the
 * stack's press-service for the card itself (`mintPrivateCard`, then the
 * issuer's targeted offer from what it returns). See that file for detail.
 */

import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import {
  deriveKeypair,
  buildPermissiveTestPolicy,
  pinJsonToKubo,
  policyAddressOf,
  mintCard,
  ensureGovernanceBootstrap,
  mintPrivateCard,
  privateCardTrust,
  registerPrivateApps,
  type GovernanceKeypair,
} from '@membership-card-protocol/integration-fixtures';
import { keccak256, bytesToBase64Url, base64UrlToBytes } from '@membership-card-protocol/app-sdk';
import { buildOffer, type PrivateCardConfig } from './privateIssue.js';

// __dirname (not import.meta.url): this file runs through babel-jest's CommonJS transform under the react-native preset.
const REPO_ROOT = join(__dirname, '../../../..');

/**
 * Parses a wrangler `.dev.vars` file (KEY=value per line, `#`-comments,
 * blank lines) — no library needed for this simple, well-known format.
 */
function parseDevVars(path: string): Record<string, string> {
  const vars: Record<string, string> = {};
  for (const line of readFileSync(path, 'utf-8').split('\n')) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const eq = trimmed.indexOf('=');
    if (eq === -1) continue;
    vars[trimmed.slice(0, eq)] = trimmed.slice(eq + 1);
  }
  return vars;
}

export interface HarnessConfig {
  pressBaseUrl: string;
  walletServiceBaseUrl: string;
  relayBaseUrl: string;
  arbitrumRpcUrl: string;
  storageContractAddress: string;
  policyId: string;
  policyAddress: string;
  pressAddress: string;
  /** the legacy root card (setupWallet's `walletAppCard` and the legacy verifier's trusted root) */
  rootCardAddress: string;
  rootCardPublicKeyB64: string;
  rootCardSecretKeyB64: string;
  /** the card issued on the press-service: its offer, the trusted root issuer and the keys the verifier pins */
  privateCard: PrivateCardConfig;
}

export interface PrepareOptions {
  pressBaseUrl: string;
  walletServiceBaseUrl: string;
  relayBaseUrl: string;
  arbitrumRpcUrl: string;
  storageContractAddress: string;
  kuboApiUrl: string;
  /** the stack's press-service (private card format), as Node reaches it */
  pressServiceUrl: string;
  /** the same press-service as the code that runs the scenario reaches it (the browser goes through serve.mjs's proxy); default: `pressServiceUrl` */
  pressServiceUrlForScenario?: string;
}

export async function prepare(options: PrepareOptions): Promise<HarnessConfig> {
  const pressBaseUrl = options.pressBaseUrl.replace(/\/$/, '');

  const pressInfo = (await (await fetch(`${pressBaseUrl}/api/press`)).json()) as {
    press_card_cid: string;
    // The press's on-chain `PressAuthorizations` lookup key (gas-account
    // address, bytes32-padded) — a separate identity from `press_card_cid`
    // and from `address` (keccak256 of the ML-DSA-44 content-signing key;
    // see wallet-sdk's `offerVerification.ts` doc comment on why none of
    // these are derivable from one another).
    gas_address: string;
  };
  const policy = buildPermissiveTestPolicy(pressInfo.press_card_cid);
  const policyId = await pinJsonToKubo(options.kuboApiUrl, policy);
  const policyAddress = policyAddressOf(policy); // G7: keccak256(recipient_pubkey)

  // Local nitro-devnode resets all chain state on every restart, so —
  // unlike Sepolia, where this was already done once by hand — this
  // policy and this press need registering/authorizing on-chain before
  // any card can be minted under it. Idempotent: no-ops if already done.
  // See governanceBootstrap.ts's doc comment for the full rationale.
  const deploymentFile = join(REPO_ROOT, 'contracts/deployments/local.json');
  const deployment = JSON.parse(readFileSync(deploymentFile, 'utf-8')) as {
    contracts: { logic_contract: string; storage_contract: string };
    dev_governance_keypair: GovernanceKeypair;
  };
  const pressDevVars = parseDevVars(join(REPO_ROOT, 'integration_tests/env/press/.dev.vars'));

  await ensureGovernanceBootstrap({
    rpcUrl: options.arbitrumRpcUrl,
    logicAddress: deployment.contracts.logic_contract as `0x${string}`,
    storageAddress: deployment.contracts.storage_contract as `0x${string}`,
    policyAddress,
    pressAddress: pressInfo.gas_address as `0x${string}`,
    pressSecp256r1PrivateKey: pressDevVars.PRESS_SECP256R1_PRIVATE_KEY!,
    pressMlDsa44PrivateKey: base64UrlToBytes(pressDevVars.PRESS_MLDSA44_PRIVATE_KEY!),
    governanceKeypair: deployment.dev_governance_keypair,
    pressGasWalletPrivateKey: pressDevVars.PRESS_GAS_WALLET_PRIVATE_KEY!,
    contractsScriptsDir: join(REPO_ROOT, 'contracts/scripts'),
  });

  // Mint the root card via the exact same flow 2.1's fixtures already
  // proved end-to-end (real registerCard on Sepolia). A fresh label each
  // run avoids CARD_ALREADY_EXISTS; the policy above is a stable CID
  // (pure function of press_card_cid), so no new registerPolicy/
  // authorizePress governance calls are needed here.
  const label = `rn-harness-root-${Date.now()}`;
  await mintCard({ pressBaseUrl, policyId, label, fieldValues: { display_name: 'RN Harness Root' } });
  const rootKeypair = deriveKeypair(`holder:${label}`);
  // Card addresses (as opposed to on-chain bytes32 args like policyAddress
  // below) are unprefixed lowercase hex throughout the offer/verifier
  // layer — see wallet-sdk's offerVerification.ts and
  // membership_card_verifier's CardVerifier, both of which compare
  // `keccak256(pubkey)` directly against `issuer_card`/`cardAddress` with
  // no `0x` prefix. `registryContract.ts` is responsible for re-adding the
  // prefix when it actually talks to viem.
  const rootAddress = keccak256(rootKeypair.publicKey);

  // Press's own internal CardVerifier (used e.g. by sub-card registration's
  // app-certification check, handlers/sub-card.ts's verifyAppCertificationChain)
  // is a separate instance from the browser-side one scenario.ts configures
  // below, with no way to pass per-run trustedRoots into a running server —
  // register this run's fresh root as a trusted chain-walk anchor via the
  // operator-only admin endpoint (context.ts's isPolicyAuthorizer checks
  // this KV-backed set alongside the real on-chain PolicyAuthorizerKeys).
  const trustedRootRes = await fetch(`${pressBaseUrl}/api/admin/trusted-roots`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${pressDevVars.PRESS_ADMIN_API_KEY}`,
    },
    body: JSON.stringify({ address: rootAddress }),
  });
  if (!trustedRootRes.ok) {
    throw new Error(
      `prepare: POST /api/admin/trusted-roots failed: HTTP ${trustedRootRes.status}: ${await trustedRootRes.text()}`
    );
  }

  // Sub-card registration (handlers/sub-card.ts step 8, checkAppGasBalance)
  // requires the app card — this same root card, acting as the wallet's own
  // app identity (scenario.ts's walletAppCard.cardPointer) — to have a
  // pre-funded gas account. The real flow is an app sending ETH to the
  // press's address with its app_card_address in the calldata, detected by
  // chain/gas.ts's block-polling task; this harness credits the same KV
  // record directly via the admin endpoint rather than driving that whole
  // flow just to unblock a gas check.
  const gasCreditRes = await fetch(`${pressBaseUrl}/api/admin/app-gas-credit`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${pressDevVars.PRESS_ADMIN_API_KEY}`,
    },
    body: JSON.stringify({ app_card_address: rootAddress, wei_amount: String(10n ** 18n) }),
  });
  if (!gasCreditRes.ok) {
    throw new Error(
      `prepare: POST /api/admin/app-gas-credit failed: HTTP ${gasCreditRes.status}: ${await gasCreditRes.text()}`
    );
  }

  // The private card format: a member card minted on the press-service gives the trusted root issuer the policy names (its keys and bundle entry), the
  // policy card entry and the key recipients; the issuer's app signs the targeted offer from them. The wallet app of the device sub-card is that root,
  // on the `wallet` branch of the press's app list.
  const minted = await mintPrivateCard({ pressServiceUrl: options.pressServiceUrl });
  const trust = await privateCardTrust({ pressServiceUrl: options.pressServiceUrl });
  await registerPrivateApps([{ scid: minted.root.scid, key: minted.root.key, branch: 'wallet' }], { pressServiceUrl: options.pressServiceUrl });
  const offer = await buildOffer(minted, { name: 'RN Harness Membership' });
  const r = minted.root;
  const privateCard: PrivateCardConfig = {
    pressServiceBaseUrl: (options.pressServiceUrlForScenario ?? options.pressServiceUrl).replace(/\/$/, ''),
    trust: { net: trust.net, id: trust.id, cert: bytesToBase64Url(trust.cert), attest: bytesToBase64Url(trust.attest) },
    root: { scid: r.scid, card: r.card, keyRef: r.keyRef, publicKey: bytesToBase64Url(r.publicKey), secretKey: bytesToBase64Url(r.secretKey), version: r.version, blob: r.blob, key: r.key },
    offer,
  };

  return {
    pressBaseUrl,
    walletServiceBaseUrl: options.walletServiceBaseUrl.replace(/\/$/, ''),
    relayBaseUrl: options.relayBaseUrl.replace(/\/$/, ''),
    arbitrumRpcUrl: options.arbitrumRpcUrl,
    storageContractAddress: options.storageContractAddress,
    policyId,
    policyAddress,
    pressAddress: pressInfo.gas_address,
    rootCardAddress: rootAddress,
    rootCardPublicKeyB64: bytesToBase64Url(rootKeypair.publicKey),
    rootCardSecretKeyB64: bytesToBase64Url(rootKeypair.secretKey),
    privateCard,
  };
}
