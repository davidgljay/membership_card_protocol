import { parseTrustedRelayIps } from './client-ip.js';
import { parseOhttpCorsOrigins } from './ohttp-cors.js';
import { parseBlockedDomains, parseDohUrl } from './oblivious-fetch/workers-transport.js';

/**
 * Validates all required environment variables at startup.
 * Call once before the server accepts traffic; exits with a diagnostic message on failure.
 */

export interface WalletServiceConfig {
  DATABASE_URL: string;
  /** Backend selection for service_secret envelope encryption (strategic-plan.md §Secret Storage). */
  SECRETS_BACKEND: 'webcrypto' | 'kms';
  /** base64url AES-256 master key, used only when SECRETS_BACKEND=webcrypto. */
  WEBCRYPTO_MASTER_KEY: string | undefined;
  /** AWS KMS key ARN, used only when SECRETS_BACKEND=kms. */
  KMS_KEY_ID: string | undefined;
  AWS_REGION: string | undefined;
  /** HMAC key used to sign/verify session tokens (Step 1.4). */
  SESSION_TOKEN_SECRET: string;
  /** KV backend selection (Step 1.4 design, resolved here): 'cloudflare-kv' requires a real Workers KV binding (production Cloudflare deploys only); 'postgres' is the documented fallback and the default everywhere else, including local dev and CI. */
  KV_BACKEND: 'cloudflare-kv' | 'postgres';
  /** WebAuthn relying party id (e.g. "wallet.example.com") — used to verify passkey login assertions (Step 2.1). */
  WEBAUTHN_RP_ID: string;
  /** WebAuthn expected origin (e.g. "https://wallet.example.com") — used to verify passkey login assertions (Step 2.1). */
  WEBAUTHN_ORIGIN: string;
  PORT: number;
  LOG_LEVEL: 'debug' | 'info' | 'warn' | 'error';
  /** SendGrid API key (Step 3.3). If unset, email notifications fall back to a console-logging provider — fine for local dev, not for production. */
  SENDGRID_API_KEY: string | undefined;
  SENDGRID_FROM_EMAIL: string | undefined;
  /** Twilio credentials (Step 3.3). If unset, SMS notifications fall back to a console-logging provider. */
  TWILIO_ACCOUNT_SID: string | undefined;
  TWILIO_AUTH_TOKEN: string | undefined;
  TWILIO_FROM_NUMBER: string | undefined;
  /** This instance's own wallet service identity (Step 4.0/4.1) — the mutable pointer of its wallet service card, used as `wallet_service_id` in CardBindingAnnouncements and federation messages. */
  WALLET_SERVICE_ID: string;
  /** Base HTTPS URL peers should use to reach this instance — included in announcements so peers can route to it. */
  WALLET_SERVICE_ENDPOINT: string;
  /** ML-DSA-44 secret key (base64url) signing this instance's announcements and federation messages as the 'wallet_service' role. */
  WALLET_SERVICE_PRIVATE_KEY: string;
  /** Static peer list (Step 4.0, message_routing.md §Wallet Service Registry §Peer List) — JSON array of { wallet_service_id, endpoint, pubkey_hash }. Empty by default (single-instance per OQ-WS-5); federation is opt-in via config. */
  PEER_LIST: PeerConfig[];
  /** Base URL for the relay's POST /deliver/{uuid} and message endpoints (Step 4.4). */
  RELAY_BASE_URL: string;
  /**
   * Addresses of the relays whose `X-Forwarded-For` is honoured (comma-separated
   * in the environment, empty by default). From any other peer the header is
   * ignored and the TCP peer address is the client IP (src/client-ip.ts).
   */
  TRUSTED_RELAY_IPS: string[];
  /**
   * Exact origins (comma-separated in the environment, empty by default)
   * allowed to read `GET /ohttp/key-config` from a browser (wallet.md §7.9).
   * The only route with CORS; empty means no CORS headers at all.
   */
  OHTTP_CORS_ORIGINS: string[];
  /**
   * Account creations (`POST /accounts/challenge` and `POST /accounts`, one
   * shared counter) per hashed client IP per hour. Default 5 (Step 6.1); keep
   * it in production. Raised only in the integration stack
   * (integration_tests/env/wallet-service/.dev.vars, docker-compose.yml), where
   * every client reaches the service from one address: the OHTTP relay, which
   * hides client addresses by design, or the host's port mapping.
   */
  ACCOUNT_CREATION_RATE_LIMIT: number;
  /** Oblivious fetch (wallet.md §7.9 `GET /fetch`): fetches per destination host per minute, per instance. Default 60. */
  FETCH_RATE_LIMIT_PER_HOST: number;
  /** Oblivious fetch: fetches per minute across all hosts, per instance. Default 600. */
  FETCH_RATE_LIMIT_GLOBAL: number;
  /**
   * Oblivious fetch: fetches refused before any outbound connect (refused
   * address, DNS failure or timeout) per minute, per instance. They count here
   * instead of against FETCH_RATE_LIMIT_GLOBAL. Default 600.
   */
  FETCH_RATE_LIMIT_FAILURES: number;
  /** Oblivious fetch: fetches in flight at once, per instance; more are refused at once (FETCH_BUSY). Default 32. */
  FETCH_MAX_CONCURRENT: number;
  /** A `delay_class: "notice"` message is held a random time in [min, max] seconds before it goes to the relay (wallet.md §7.6). Defaults 5 minutes to 6 hours. */
  NOTICE_DELAY_MIN_SECONDS: number;
  NOTICE_DELAY_MAX_SECONDS: number;
  /**
   * POST /accounts accepts only a random `wallet_id` (32 bytes, hex with an optional 0x, or base64url) and refuses one equal to
   * keccak256 of the account key, which would make the account a card address (wallet.md §4.1). Default false until the
   * wallet SDK creates random ids; it is switched on by default before the alpha.
   */
  REQUIRE_RANDOM_WALLET_ID: boolean;
  /**
   * Test-only: let the oblivious fetcher reach loopback and private addresses,
   * so a local test site can be fetched. Startup refuses it unless
   * NODE_ENV=test or WALLET_SERVICE_INSECURE_DEV=1. Never set in production.
   */
  FETCH_ALLOW_PRIVATE_FOR_TESTS: boolean;
  /**
   * Oblivious fetch on Cloudflare Workers (2026-12-15): the DNS-over-HTTPS JSON
   * endpoint used for the best-effort address pre-check. An https URL; default
   * https://cloudflare-dns.com/dns-query. Unused on Node.
   */
  FETCH_DOH_URL: string;
  /**
   * Oblivious fetch on Cloudflare Workers: domains refused with everything
   * under them (FETCH_REFUSED_HOST), comma-separated. Default
   * "membershipcard.io"; the hostnames of WEBAUTHN_ORIGIN,
   * WALLET_SERVICE_ENDPOINT and RELAY_BASE_URL are always added. Unused on Node.
   */
  FETCH_BLOCKED_DOMAINS: string[];
  /** Bearer token gating the operator-facing /admin/* endpoints (strategic-plan.md §Goal 5: operational transparency). Not for end users or peers. */
  ADMIN_API_KEY: string;
  /** The Matrix homeserver's own domain name (matrix-implementation-plan.md §Phase 2), used in shadow-account derivation (src/matrix/account-id.ts) and join-attestation verification. Same value the `synapse` container's MATRIX_SERVER_NAME env var carries — see docker-compose.yml. */
  MATRIX_SERVER_NAME: string;
  /** Base URL wallet-service uses to reach Synapse's Client-Server API as the Application Service (Phase 4 Step 15b/15c) — the `synapse` service's internal docker-compose hostname:port (matrix/homeserver.yaml.template's client listener, port 8008), not a publicly exposed address. */
  MATRIX_SYNAPSE_URL: string;
  /** Matrix user ID of the dedicated enforcement/moderation account the Synapse policy module's revocation watcher uses as `sender` for force-part (ModuleApi.update_room_membership) — see .env.example's comment. Every card-gated room created by POST /matrix/rooms (Phase 4 Step 16) must grant this account at least kick-level power in that room's m.room.power_levels state, or future force-parts in that room fail with a permission error. */
  MATRIX_ENFORCEMENT_USER_ID: string;
  /**
   * Step 6.3: the base URL of the press (its HTTP routes, press-service/src/routes.ts). Unset: the press readers are not wired and the routes that
   * need them answer PRESS_NOT_CONFIGURED. It must be a URL that reaches the press through the OHTTP gateway or Tor (src/press/readers.ts).
   */
  PRESS_URL: string | undefined;
  /**
   * The governance-pinned keys of the press (its id, network, certificate and attestation public keys), which the card key resolver checks every
   * head and DID log against (card-verifier `CardKeyResolver`, wired by src/press/wiring.ts). All four of PRESS_NET, PRESS_ID, PRESS_CERT_KEY,
   * PRESS_ATTEST_KEY (base64url keys), or none. Without them, or without PRESS_URL, a card_migration is refused.
   */
  PRESS_PINS: PressPins | undefined;
}

export interface PressPins { net: string; id: string; cert: Uint8Array; attest: Uint8Array }

export interface PeerConfig {
  wallet_service_id: string;
  endpoint: string;
  pubkey_hash: string;
}

function requireEnv(name: string): string {
  const val = process.env[name];
  if (val === undefined || val === '') {
    console.error(`Wallet service startup error: required environment variable ${name} is missing or empty.`);
    process.exit(1);
  }
  return val;
}

function optionalEnv(name: string, defaultValue: string): string {
  return process.env[name] ?? defaultValue;
}

/** Default for ACCOUNT_CREATION_RATE_LIMIT (Step 6.1). */
export const DEFAULT_ACCOUNT_CREATION_RATE_LIMIT = 5;

/**
 * L7: the press must be reached through the OHTTP gateway or Tor, never by a plain address that would show the wallet service. A Tor `.onion` host passes;
 * any other host must be listed in `PRESS_GATEWAY_HOSTS` (comma separated). Unset is allowed (the press routes then answer PRESS_NOT_CONFIGURED).
 */
export function parsePressUrl(raw: string | undefined, gatewayHosts: string | undefined): string | undefined {
  if (raw === undefined || raw.trim() === '') return undefined;
  let u: URL;
  try { u = new URL(raw); } catch { throw new Error('PRESS_URL is not a URL'); }
  if (u.protocol !== 'http:' && u.protocol !== 'https:') throw new Error('PRESS_URL must be http or https');
  const host = u.hostname.toLowerCase();
  const listed = (gatewayHosts ?? '').split(',').map((h) => h.trim().toLowerCase()).filter(Boolean);
  if (!host.endsWith('.onion') && !listed.includes(host)) throw new Error('PRESS_URL must be a Tor address or a host listed in PRESS_GATEWAY_HOSTS');
  return raw;
}

/** All four pinned press settings, or none. A partial set stops startup (a half-pinned press must not look like a configured one). */
export function parsePressPins(env: Record<string, string | undefined>): PressPins | undefined {
  const names = ['PRESS_NET', 'PRESS_ID', 'PRESS_CERT_KEY', 'PRESS_ATTEST_KEY'] as const;
  const set = names.filter((n) => (env[n] ?? '').trim() !== '');
  if (set.length === 0) return undefined;
  const missing = names.filter((n) => !set.includes(n));
  if (missing.length) throw new Error(`${missing.join(', ')} must be set too: the pinned press settings are all four or none.`);
  const key = (n: 'PRESS_CERT_KEY' | 'PRESS_ATTEST_KEY'): Uint8Array => {
    const v = (env[n] ?? '').trim();
    if (!/^[A-Za-z0-9_-]+$/.test(v)) throw new Error(`${n} must be a base64url key.`);
    return new Uint8Array(Buffer.from(v, 'base64url'));
  };
  return { net: (env['PRESS_NET'] ?? '').trim(), id: (env['PRESS_ID'] ?? '').trim(), cert: key('PRESS_CERT_KEY'), attest: key('PRESS_ATTEST_KEY') };
}

/** A positive integer, or the default when unset; anything else stops startup. */
export function parseAccountCreationRateLimit(raw: string | undefined): number {
  if (raw === undefined || raw.trim() === '') return DEFAULT_ACCOUNT_CREATION_RATE_LIMIT;
  const n = Number(raw);
  if (!Number.isInteger(n) || n < 1) {
    throw new Error(`ACCOUNT_CREATION_RATE_LIMIT must be a positive integer, got '${raw}'.`);
  }
  return n;
}

function parsePeerList(raw: string): PeerConfig[] {
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    console.error('Wallet service startup error: PEER_LIST is not valid JSON.');
    process.exit(1);
  }
  if (!Array.isArray(parsed)) {
    console.error('Wallet service startup error: PEER_LIST must be a JSON array.');
    process.exit(1);
  }
  for (const entry of parsed) {
    if (
      typeof entry !== 'object' ||
      entry === null ||
      typeof entry.wallet_service_id !== 'string' ||
      typeof entry.endpoint !== 'string' ||
      typeof entry.pubkey_hash !== 'string'
    ) {
      console.error(
        'Wallet service startup error: each PEER_LIST entry must have wallet_service_id, endpoint, and pubkey_hash strings.'
      );
      process.exit(1);
    }
  }
  return parsed as PeerConfig[];
}

function parseOhttpCorsOriginsOrExit(raw: string | undefined): string[] {
  try {
    return parseOhttpCorsOrigins(raw);
  } catch (err) {
    console.error(`Wallet service startup error: ${(err as Error).message}`);
    process.exit(1);
  }
}

/** A positive integer, or the default when unset; anything else stops startup. */
export function parsePositiveIntEnv(name: string, raw: string | undefined, defaultValue: number): number {
  if (raw === undefined || raw.trim() === '') return defaultValue;
  const n = Number(raw);
  if (!Number.isInteger(n) || n < 1) throw new Error(`${name} must be a positive integer, got '${raw}'.`);
  return n;
}

/**
 * FETCH_ALLOW_PRIVATE_FOR_TESTS is honoured only in tests or an explicit
 * insecure dev run; anywhere else it stops startup (it would turn the gateway
 * into a door to the operator's internal network).
 */
export function parseFetchAllowPrivate(env: Record<string, string | undefined>): boolean {
  const raw = env['FETCH_ALLOW_PRIVATE_FOR_TESTS'];
  if (raw === undefined || raw === '' || raw === '0') return false;
  if (raw !== '1') throw new Error(`FETCH_ALLOW_PRIVATE_FOR_TESTS must be '1' or unset, got '${raw}'.`);
  if (env['NODE_ENV'] !== 'test' && env['WALLET_SERVICE_INSECURE_DEV'] !== '1') {
    throw new Error('FETCH_ALLOW_PRIVATE_FOR_TESTS=1 is refused: it is only allowed with NODE_ENV=test or WALLET_SERVICE_INSECURE_DEV=1.');
  }
  return true;
}

function orExit<T>(f: () => T): T {
  try {
    return f();
  } catch (err) {
    console.error(`Wallet service startup error: ${(err as Error).message}`);
    process.exit(1);
  }
}

let cached: WalletServiceConfig | null = null;

export function loadConfig(): WalletServiceConfig {
  if (cached) return cached;

  const secretsBackend = optionalEnv('SECRETS_BACKEND', 'webcrypto');
  if (secretsBackend !== 'webcrypto' && secretsBackend !== 'kms') {
    console.error(`Wallet service startup error: SECRETS_BACKEND must be 'webcrypto' or 'kms', got '${secretsBackend}'.`);
    process.exit(1);
  }

  const config: WalletServiceConfig = {
    DATABASE_URL: requireEnv('DATABASE_URL'),
    SECRETS_BACKEND: secretsBackend,
    WEBCRYPTO_MASTER_KEY: process.env['WEBCRYPTO_MASTER_KEY'],
    KMS_KEY_ID: process.env['KMS_KEY_ID'],
    AWS_REGION: process.env['AWS_REGION'],
    SESSION_TOKEN_SECRET: requireEnv('SESSION_TOKEN_SECRET'),
    KV_BACKEND: optionalEnv('KV_BACKEND', 'postgres') as WalletServiceConfig['KV_BACKEND'],
    WEBAUTHN_RP_ID: requireEnv('WEBAUTHN_RP_ID'),
    WEBAUTHN_ORIGIN: requireEnv('WEBAUTHN_ORIGIN'),
    PORT: Number(optionalEnv('PORT', '3000')),
    LOG_LEVEL: optionalEnv('LOG_LEVEL', 'info') as WalletServiceConfig['LOG_LEVEL'],
    SENDGRID_API_KEY: process.env['SENDGRID_API_KEY'],
    SENDGRID_FROM_EMAIL: process.env['SENDGRID_FROM_EMAIL'],
    TWILIO_ACCOUNT_SID: process.env['TWILIO_ACCOUNT_SID'],
    TWILIO_AUTH_TOKEN: process.env['TWILIO_AUTH_TOKEN'],
    TWILIO_FROM_NUMBER: process.env['TWILIO_FROM_NUMBER'],
    WALLET_SERVICE_ID: requireEnv('WALLET_SERVICE_ID'),
    WALLET_SERVICE_ENDPOINT: requireEnv('WALLET_SERVICE_ENDPOINT'),
    WALLET_SERVICE_PRIVATE_KEY: requireEnv('WALLET_SERVICE_PRIVATE_KEY'),
    PEER_LIST: parsePeerList(optionalEnv('PEER_LIST', '[]')),
    RELAY_BASE_URL: requireEnv('RELAY_BASE_URL'),
    TRUSTED_RELAY_IPS: parseTrustedRelayIps(process.env['TRUSTED_RELAY_IPS']),
    OHTTP_CORS_ORIGINS: parseOhttpCorsOriginsOrExit(process.env['OHTTP_CORS_ORIGINS']),
    ACCOUNT_CREATION_RATE_LIMIT: parseAccountCreationRateLimit(process.env['ACCOUNT_CREATION_RATE_LIMIT']),
    FETCH_RATE_LIMIT_PER_HOST: orExit(() => parsePositiveIntEnv('FETCH_RATE_LIMIT_PER_HOST', process.env['FETCH_RATE_LIMIT_PER_HOST'], 60)),
    FETCH_RATE_LIMIT_GLOBAL: orExit(() => parsePositiveIntEnv('FETCH_RATE_LIMIT_GLOBAL', process.env['FETCH_RATE_LIMIT_GLOBAL'], 600)),
    FETCH_RATE_LIMIT_FAILURES: orExit(() => parsePositiveIntEnv('FETCH_RATE_LIMIT_FAILURES', process.env['FETCH_RATE_LIMIT_FAILURES'], 600)),
    NOTICE_DELAY_MIN_SECONDS: orExit(() => parsePositiveIntEnv('NOTICE_DELAY_MIN_SECONDS', process.env['NOTICE_DELAY_MIN_SECONDS'], 300)),
    NOTICE_DELAY_MAX_SECONDS: orExit(() => parsePositiveIntEnv('NOTICE_DELAY_MAX_SECONDS', process.env['NOTICE_DELAY_MAX_SECONDS'], 21600)),
    REQUIRE_RANDOM_WALLET_ID: process.env['REQUIRE_RANDOM_WALLET_ID'] === '1' || process.env['REQUIRE_RANDOM_WALLET_ID'] === 'true',
    FETCH_MAX_CONCURRENT: orExit(() => parsePositiveIntEnv('FETCH_MAX_CONCURRENT', process.env['FETCH_MAX_CONCURRENT'], 32)),
    FETCH_ALLOW_PRIVATE_FOR_TESTS: orExit(() => parseFetchAllowPrivate(process.env)),
    FETCH_DOH_URL: orExit(() => parseDohUrl(process.env['FETCH_DOH_URL'])),
    FETCH_BLOCKED_DOMAINS: orExit(() => parseBlockedDomains(process.env['FETCH_BLOCKED_DOMAINS'])),
    ADMIN_API_KEY: requireEnv('ADMIN_API_KEY'),
    MATRIX_SERVER_NAME: optionalEnv('MATRIX_SERVER_NAME', 'matrix.internal'),
    MATRIX_SYNAPSE_URL: optionalEnv('MATRIX_SYNAPSE_URL', 'http://synapse:8008'),
    MATRIX_ENFORCEMENT_USER_ID: optionalEnv('MATRIX_ENFORCEMENT_USER_ID', '@matrix-policy-bot:matrix.internal'),
    PRESS_URL: orExit(() => parsePressUrl(process.env['PRESS_URL'] || undefined, process.env['PRESS_GATEWAY_HOSTS'])),
    PRESS_PINS: orExit(() => parsePressPins(process.env)),
  };

  if (secretsBackend === 'webcrypto' && !config.WEBCRYPTO_MASTER_KEY) {
    console.error('Wallet service startup error: WEBCRYPTO_MASTER_KEY is required when SECRETS_BACKEND=webcrypto.');
    process.exit(1);
  }
  if (secretsBackend === 'kms' && !config.KMS_KEY_ID) {
    console.error('Wallet service startup error: KMS_KEY_ID is required when SECRETS_BACKEND=kms.');
    process.exit(1);
  }
  if (config.KV_BACKEND !== 'cloudflare-kv' && config.KV_BACKEND !== 'postgres') {
    console.error(`Wallet service startup error: KV_BACKEND must be 'cloudflare-kv' or 'postgres', got '${config.KV_BACKEND}'.`);
    process.exit(1);
  }

  if (config.FETCH_ALLOW_PRIVATE_FOR_TESTS) {
    console.warn('Wallet service: FETCH_ALLOW_PRIVATE_FOR_TESTS=1, the oblivious fetcher may reach private addresses. Test use only.');
  }

  cached = config;
  return config;
}

/** Test-only: clears the cached config so tests can reload with different env vars. */
export function resetConfigCache(): void {
  cached = null;
}
