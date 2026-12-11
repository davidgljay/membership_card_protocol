/**
 * PressContext — holds all initialized clients for a single process lifetime.
 *
 * Created once in server/plugins/startup.ts and retrieved via getPressContext()
 * in handlers. In serverless environments this resets per cold start.
 */

import { CardVerifier } from '@membership-card-protocol/verifier';
import type { RpcProvider, IpfsProvider, CardEntry, PressAuthEntry, SubCardEntry, CardChainEvent } from '@membership-card-protocol/verifier';
import type { PressConfig } from './config.js';
import type { KvStore } from './kv.js';
import type { IpfsPinningProvider } from './ipfs/provider.js';
import type { RegistryClient } from './chain/registry.js';
import type { GasManager } from './chain/gas.js';
import { mlDsa44PublicKeyFromPrivate } from './functions/crypto.js';
import { toBase64url, fromBase64url } from './functions/crypto.js';
import { kvKeys } from './kv.js';
import type { Hex } from 'viem';

export interface PressContext {
  config: PressConfig;
  kv: KvStore;
  verifier: CardVerifier;
  registry: RegistryClient;
  ipfs: IpfsPinningProvider;
  gas: GasManager;
  /** ML-DSA-44 public key (1312 bytes) derived from the private key at startup. */
  pressPublicKey: Uint8Array;
  /** On-chain address of the press (hex bytes32). */
  pressAddress: string;
}

let ctx: PressContext | null = null;

export function setPressContext(context: PressContext): void {
  ctx = context;
}

export function getPressContext(): PressContext {
  if (!ctx) throw new Error('PressContext not initialized — startup plugin has not run');
  return ctx;
}

// ---------------------------------------------------------------------------
// CardVerifier RPC + IPFS provider adapters
// ---------------------------------------------------------------------------

/**
 * Bridges the press's RegistryClient to the CardVerifier's RpcProvider interface.
 *
 * Key conversions:
 * - RegistryClient uses viem Hex types; the verifier uses plain strings.
 * - log_head_cid from the registry is Uint8Array CID bytes; verifier wants a string CID.
 * - getCardEventLog replays on-chain CardRegistered/CardHeadUpdated events
 *   (registry.getCardEventLog) rather than walking IPFS content — see that
 *   method's doc in chain/registry.ts for why.
 */
export function createRpcProvider(registry: RegistryClient, kv: KvStore): RpcProvider {
  return {
    async getCardEntry(address: string): Promise<CardEntry | null> {
      try {
        const entry = await registry.getCardEntry(address as Hex);
        if (!entry.exists) return null;
        return {
          log_head_cid: cidBytesToString(entry.log_head_cid),
          policy_address: entry.policy_address,
          last_press_address: entry.last_press_address,
          forward_to: entry.forward_to === '0x' + '00'.repeat(32) ? null : entry.forward_to,
          exists: entry.exists,
        };
      } catch {
        return null;
      }
    },

    async isPolicyAuthorizer(address: string): Promise<boolean> {
      // Real on-chain source of truth: RegisterPolicy populates
      // PolicyAuthorizerKeys, so an address that's a registered policy
      // (registry_contract.md §3.2) is a legitimate trusted root.
      try {
        const isRegisteredPolicy = await registry.isPolicyAuthorizer(address as Hex);
        if (isRegisteredPolicy) return true;
      } catch {
        // fall through to the KV-registered check below
      }
      // Operator-registered fallback (POST /api/admin/trusted-roots) for
      // addresses that are legitimately trusted anchors but were never
      // themselves an on-chain policy — see kv.ts's trustedRoot key doc.
      return (await kv.getItem<boolean>(kvKeys.trustedRoot(address.toLowerCase()))) === true;
    },

    async getPressAuthorization(
      policyAddress: string,
      pressAddress: string
    ): Promise<PressAuthEntry | null> {
      try {
        const entry = await registry.getPressAuthorization(
          policyAddress as Hex,
          pressAddress as Hex
        );
        if (!entry.active) return null;
        return {
          press_public_key: toBase64url(entry.press_public_key),
          mldsa44_key_hash: entry.mldsa44_key_hash,
          active: entry.active,
          authorized_at: entry.authorized_at.toString(),
          revoked_at: entry.revoked_at === 0n ? null : entry.revoked_at.toString(),
        };
      } catch {
        return null;
      }
    },

    async getSubCardEntry(subCardAddress: string): Promise<SubCardEntry | null> {
      try {
        const entry = await registry.getSubCardEntry(subCardAddress as Hex);
        return {
          primary_card_address: entry.primary_card_address,
          registration_log_head: cidBytesToString(entry.registration_log_head),
          sub_card_doc_cid: cidBytesToString(entry.sub_card_doc_cid),
          active: entry.active,
          registered_at: entry.registered_at.toString(),
          deregistered_at: entry.deregistered_at === 0n ? null : entry.deregistered_at.toString(),
        };
      } catch {
        return null;
      }
    },

    async getCardEventLog(cardAddress: string): Promise<CardChainEvent[]> {
      const events = await registry.getCardEventLog(cardAddress as Hex);
      return events.map((e) => ({
        cid: cidBytesToString(e.cid),
        timestamp: new Date(Number(e.timestamp) * 1000).toISOString(),
        ...(e.press_address ? { press_address: e.press_address } : {}),
      }));
    },

    async getEasAnnotations(): Promise<[]> {
      return [];
    },

    async getDomainRegistration(domain: string) {
      const r = await registry.getDomainRegistration(domain);
      if (!r.exists) return null;
      return {
        admin_card_address: r.admin_card_address.toLowerCase().replace(/^0x/, ''),
        fraud_risk: r.fraud_risk as 0 | 1 | 2,
        suspension_expires_at: Number(r.suspension_expires_at),
      };
    },
  };
}

export function createIpfsProviderAdapter(ipfsClient: IpfsPinningProvider): IpfsProvider {
  return {
    async fetch(cid: string): Promise<Uint8Array> {
      return ipfsClient.fetchFromIPFS(cid);
    },
  };
}

// ---------------------------------------------------------------------------
// Factory
// ---------------------------------------------------------------------------

export function buildCardVerifier(
  config: PressConfig,
  registry: RegistryClient,
  ipfsClient: IpfsPinningProvider,
  kv: KvStore
): CardVerifier {
  const rpc = createRpcProvider(registry, kv);
  const ipfsProvider = createIpfsProviderAdapter(ipfsClient);
  return new CardVerifier({
    rpc,
    ipfs: ipfsProvider,
    // A static config-level override, in addition to rpc.isPolicyAuthorizer's
    // dynamic on-chain + KV-registered checks (see that method's doc) — kept
    // for genuinely fixed roots that don't need either.
    trustedRoots: config.PRESS_POLICY_CIDS,
    revocationFreshnessWindowSeconds: config.STALENESS_WINDOW_SECONDS,
    rejectStaleRevocation: true,
    fetchAnnotations: false,
    appCertificationRoot: config.PRESS_APP_CERTIFICATION_ROOT,
    loginServiceCertificationRoot: config.PRESS_LOGIN_SERVICE_CERTIFICATION_ROOT,
  });
}

// ---------------------------------------------------------------------------
// Utility
// ---------------------------------------------------------------------------

/**
 * Convert raw CID bytes (as returned by the registry contract) to a CIDv1 string.
 * Filebase/IPFS returns CIDv1 strings like `bafybei...`. The registry stores the
 * same CID as raw multihash bytes. For the verifier we need the string form.
 *
 * If the bytes look like a UTF-8 string already (e.g. because they were stored
 * as the string bytes), decode directly; otherwise encode as base32 CIDv1.
 */
function cidBytesToString(bytes: Uint8Array): string {
  if (bytes.length === 0) return '';
  // If the bytes decode to a printable ASCII CID string (starts with 'b'), use it directly.
  const str = new TextDecoder('utf-8', { fatal: false }).decode(bytes);
  if (/^[a-zA-Z0-9+/=_-]+$/.test(str) && str.length > 10) return str;
  // Otherwise return as base64url (fallback; callers should store CIDs as UTF-8 bytes).
  return toBase64url(bytes);
}
