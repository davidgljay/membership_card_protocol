import { hpkeSeal, type HpkeKeyConfig } from '../crypto/hpke.js';
import { bytesToBase64Url, base64UrlToBytes } from '../util/base64url.js';
import type {
  ObliviousProtocolTransport,
  ObliviousDestination,
  RequestOptions,
  ObliviousResponse,
} from '../providers/ObliviousProtocolTransport.js';
import { obliviousFetch, type ObliviousFetchResult } from './obliviousFetch.js';

/**
 * Default implementation of `ObliviousProtocolTransport` (Step 1.4a):
 * HPKE-encapsulates every non-bypassed request to the destination's
 * published OHTTP key configuration, POSTs the opaque blob to the relay's
 * oblivious-forwarding endpoint (Step 1.4b), and decapsulates the
 * response. Implemented once here — platform-independent, no web/RN
 * variant needed (per Step 1.2's design).
 *
 * Wire shapes (all JSON over plain HTTPS to the relay — see
 * `relay/server/api/ohttp/[target_id].post.ts`):
 *
 * - `GET {destinationBaseUrl}/ohttp/key-config` →
 *   `{ kemId, kdfId, aeadId, publicKey: base64url, targetId: string }`.
 *   `targetId` is the relay-registry key this destination is registered
 *   under (Step 1.4b) — bundling it into the key-config response means the
 *   client never needs separate, out-of-band relay-target configuration
 *   for a press it hasn't talked to before (OQ-SDK-4's "resolves and
 *   caches each relevant press's OHTTP key configuration and
 *   relay-registration target on demand").
 * - `POST {relayBaseUrl}/ohttp/{targetId}` body:
 *   `{ enc: base64url, ciphertext: base64url }` → response body
 *   `{ nonce: base64url, ciphertext: base64url }` (see `crypto/hpke.ts`
 *   for why the response uses a derived AES-GCM key rather than a second
 *   HPKE encapsulation).
 * - The sealed envelope itself (before encryption) is
 *   `{ path, method, headers, body: base64url | undefined }`; the sealed
 *   response is `{ status, headers, body: base64url | undefined }`.
 *
 * The key config is always fetched from the destination itself, never
 * through the relay: the relay must not be able to hand the client a key of
 * its choosing. An app can go further and pin it (`pinnedKeyConfigs`), so
 * a key served by the destination's origin cannot be swapped either
 * (oblivious_transport.md §Pinned key configurations, 2026-12-15).
 *
 * Works unchanged in a browser: global `fetch`, no `Buffer`, and the relay
 * POST carries the spec's custom `content-type`
 * (`application/x-card-protocol-ohttp+hpke`, oblivious_transport.md §Request
 * Path). It is not CORS-safelisted, so a browser preflights the POST; the
 * relay answers for its allowlisted origins. The gateways parse the JSON
 * body whatever the content type.
 */

/** A key config as published at `GET {destination}/ohttp/key-config`. */
export interface PublishedKeyConfig {
  kemId: number;
  kdfId: number;
  aeadId: number;
  /** base64url public key. */
  publicKey: string;
  targetId: string;
}

/**
 * A key config the app ships with for one destination.
 *
 * - `mode: 'use'` (default): the pinned config is used as is and the
 *   destination's `/ohttp/key-config` is never fetched.
 * - `mode: 'verify'`: the config is still fetched from the destination (and
 *   cached as usual), but every field must equal the pinned one, or the
 *   request is refused with {@link PinnedKeyConfigMismatchError} before
 *   anything is sealed or sent. For a key that rotates with app updates: an
 *   out-of-date app stops instead of trusting a key it was not shipped with.
 */
export interface PinnedKeyConfig extends PublishedKeyConfig {
  mode?: 'use' | 'verify';
}

export class PinnedKeyConfigMismatchError extends Error {
  constructor(
    readonly destinationBaseUrl: string,
    readonly field: keyof PublishedKeyConfig
  ) {
    super(
      `ObliviousProtocolTransport: the OHTTP key config served by ${destinationBaseUrl} does not match the pinned one (${field} differs); refusing to send. Update the app if the destination rotated its key.`
    );
    this.name = 'PinnedKeyConfigMismatchError';
  }
}

export interface HpkeObliviousProtocolTransportOptions {
  relayBaseUrl: string;
  walletServiceBaseUrl: string;
  /** Injectable for testing; defaults to the global `fetch`. */
  fetch?: typeof fetch;
  /** How long a fetched key config is cached before being re-fetched. Default 5 minutes. */
  keyConfigTtlMs?: number;
  /**
   * Key configs pinned per destination base URL (the wallet service's
   * `walletServiceBaseUrl`, or a press's `baseUrl`; a trailing slash is
   * ignored). Destinations not listed behave as before: fetched and cached.
   */
  pinnedKeyConfigs?: Record<string, PinnedKeyConfig>;
}

interface KeyConfigCacheEntry {
  config: HpkeKeyConfig;
  targetId: string;
  fetchedAt: number;
}

interface SealedEnvelope {
  path: string;
  method: string;
  headers: Record<string, string>;
  body?: string;
}

interface SealedResponseEnvelope {
  status: number;
  headers: Record<string, string>;
  body?: string;
}

const DEFAULT_KEY_CONFIG_TTL_MS = 5 * 60 * 1000;

/** oblivious_transport.md §Request Path. */
export const OHTTP_RELAY_CONTENT_TYPE = 'application/x-card-protocol-ohttp+hpke';

function toCacheEntry(json: PublishedKeyConfig): KeyConfigCacheEntry {
  return {
    config: {
      kemId: json.kemId,
      kdfId: json.kdfId,
      aeadId: json.aeadId,
      publicKey: base64UrlToBytes(json.publicKey),
    },
    targetId: json.targetId,
    fetchedAt: Date.now(),
  };
}

export class HpkeObliviousProtocolTransport implements ObliviousProtocolTransport {
  readonly #relayBaseUrl: string;
  readonly #walletServiceBaseUrl: string;
  readonly #fetch: typeof fetch;
  readonly #keyConfigTtlMs: number;
  readonly #keyConfigCache = new Map<string, KeyConfigCacheEntry>();
  readonly #pinned = new Map<string, PinnedKeyConfig>();

  constructor(options: HpkeObliviousProtocolTransportOptions) {
    this.#relayBaseUrl = options.relayBaseUrl.replace(/\/$/, '');
    this.#walletServiceBaseUrl = options.walletServiceBaseUrl.replace(/\/$/, '');
    this.#fetch = options.fetch ?? globalThis.fetch.bind(globalThis);
    this.#keyConfigTtlMs = options.keyConfigTtlMs ?? DEFAULT_KEY_CONFIG_TTL_MS;
    for (const [baseUrl, pin] of Object.entries(options.pinnedKeyConfigs ?? {})) {
      if (pin.mode !== undefined && pin.mode !== 'use' && pin.mode !== 'verify') {
        throw new Error(`ObliviousProtocolTransport: pinned key config mode must be 'use' or 'verify' (${baseUrl})`);
      }
      if (!pin.targetId || typeof pin.publicKey !== 'string' || base64UrlToBytes(pin.publicKey).length === 0) {
        throw new Error(`ObliviousProtocolTransport: pinned key config for ${baseUrl} needs a publicKey and targetId`);
      }
      this.#pinned.set(baseUrl.replace(/\/$/, ''), pin);
    }
  }

  async request(
    destination: ObliviousDestination,
    options: RequestOptions
  ): Promise<ObliviousResponse> {
    const destinationBaseUrl = this.#resolveBaseUrl(destination);

    if (options.bypass) {
      return this.#directRequest(destinationBaseUrl, options);
    }

    const { config, targetId } = await this.#getKeyConfig(destinationBaseUrl);

    const envelope: SealedEnvelope = {
      path: options.path,
      method: options.method,
      headers: options.headers ?? {},
      ...(options.body ? { body: bytesToBase64Url(options.body) } : {}),
    };
    const plaintext = new TextEncoder().encode(JSON.stringify(envelope));

    const { request, openResponse } = await hpkeSeal(config.publicKey, plaintext);

    const relayResponse = await this.#fetch(`${this.#relayBaseUrl}/ohttp/${targetId}`, {
      method: 'POST',
      headers: { 'content-type': OHTTP_RELAY_CONTENT_TYPE },
      body: JSON.stringify({
        enc: bytesToBase64Url(request.enc),
        ciphertext: bytesToBase64Url(request.ciphertext),
      }),
    });

    if (!relayResponse.ok) {
      throw new Error(`ObliviousProtocolTransport: relay returned ${relayResponse.status}`);
    }

    const relayBody = (await relayResponse.json()) as { nonce: string; ciphertext: string };
    const responsePlaintext = await openResponse({
      nonce: base64UrlToBytes(relayBody.nonce),
      ciphertext: base64UrlToBytes(relayBody.ciphertext),
    });
    const responseEnvelope = JSON.parse(
      new TextDecoder().decode(responsePlaintext)
    ) as SealedResponseEnvelope;

    return {
      status: responseEnvelope.status,
      headers: responseEnvelope.headers ?? {},
      body: responseEnvelope.body ? base64UrlToBytes(responseEnvelope.body) : new Uint8Array(),
    };
  }

  /**
   * GET a login site's public JSON through the wallet service's gateway
   * (`GET /fetch`, oblivious_transport.md §Oblivious Fetch). `bypass: true`
   * fetches it directly with this transport's `fetch`: tests only.
   */
  obliviousFetch(url: string, options: { bypass?: boolean } = {}): Promise<ObliviousFetchResult> {
    return obliviousFetch(this, url, { ...options, fetch: this.#fetch });
  }

  /** True if `destination`'s key config is pinned in `use` mode (never fetched from the destination). */
  keyConfigPinned(destination: ObliviousDestination): boolean {
    const pin = this.#pinned.get(this.#resolveBaseUrl(destination));
    return pin !== undefined && (pin.mode ?? 'use') === 'use';
  }

  async #directRequest(baseUrl: string, options: RequestOptions): Promise<ObliviousResponse> {
    const response = await this.#fetch(`${baseUrl}${options.path}`, {
      method: options.method,
      ...(options.headers ? { headers: options.headers } : {}),
      ...(options.body ? { body: new Uint8Array(options.body) } : {}),
    });
    const body = new Uint8Array(await response.arrayBuffer());
    return { status: response.status, headers: Object.fromEntries(response.headers), body };
  }

  async #getKeyConfig(baseUrl: string): Promise<KeyConfigCacheEntry> {
    const pin = this.#pinned.get(baseUrl);
    if (pin && (pin.mode ?? 'use') === 'use') {
      return toCacheEntry(pin);
    }

    const cached = this.#keyConfigCache.get(baseUrl);
    if (cached && Date.now() - cached.fetchedAt < this.#keyConfigTtlMs) {
      return cached;
    }

    // Always straight from the destination, never via the relay.
    const response = await this.#fetch(`${baseUrl}/ohttp/key-config`);
    if (!response.ok) {
      throw new Error(
        `ObliviousProtocolTransport: failed to fetch OHTTP key config from ${baseUrl} (${response.status})`
      );
    }
    const json = (await response.json()) as PublishedKeyConfig;
    if (pin) {
      // mode 'verify': nothing is cached or sealed unless every field matches.
      for (const field of ['publicKey', 'kemId', 'kdfId', 'aeadId', 'targetId'] as const) {
        if (json[field] !== pin[field]) throw new PinnedKeyConfigMismatchError(baseUrl, field);
      }
    }
    const entry = toCacheEntry(json);
    this.#keyConfigCache.set(baseUrl, entry);
    return entry;
  }

  #resolveBaseUrl(destination: ObliviousDestination): string {
    return destination.kind === 'wallet_service'
      ? this.#walletServiceBaseUrl
      : destination.baseUrl.replace(/\/$/, '');
  }
}
