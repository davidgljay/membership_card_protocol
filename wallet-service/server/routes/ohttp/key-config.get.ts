/**
 * GET /ohttp/key-config — client-sdk implementation plan Step 1.4c.
 * Unauthenticated: returns the wallet service's current HPKE public key
 * and suite identifiers, which client-sdk's ObliviousProtocolTransport
 * (Step 1.4a) fetches and caches on a TTL. `target_id` is this wallet
 * service's fixed relay-registry target (OQ-SDK-7: single preferred
 * wallet-service instance per SDK configuration).
 *
 * The only wallet-service route with CORS (wallet.md §7.9, 2026-12-15): a
 * browser wallet fetches this directly from an `OHTTP_CORS_ORIGINS` origin.
 */

import { loadConfig } from '../../../src/config.js';
import { getKeyConfig } from '../../../src/ohttp-gateway.js';
import { keyConfigCorsHeaders } from '../../../src/ohttp-cors.js';

export default defineEventHandler(async (event) => {
  const config = loadConfig();
  setResponseHeaders(event, keyConfigCorsHeaders(getRequestHeader(event, 'origin'), config.OHTTP_CORS_ORIGINS));
  return getKeyConfig(config.WALLET_SERVICE_ID);
});
