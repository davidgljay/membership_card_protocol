/**
 * OPTIONS /ohttp/key-config — CORS preflight for GET /ohttp/key-config only
 * (wallet.md §7.9, 2026-12-15). 204 with CORS headers for an
 * `OHTTP_CORS_ORIGINS` origin asking for GET; otherwise 403 with none.
 */

import { loadConfig } from '../../../src/config.js';
import { keyConfigPreflight } from '../../../src/ohttp-cors.js';

export default defineEventHandler((event) => {
  const config = loadConfig();
  const decision = keyConfigPreflight(
    getRequestHeader(event, 'origin'),
    getRequestHeader(event, 'access-control-request-method'),
    config.OHTTP_CORS_ORIGINS
  );
  setResponseHeaders(event, decision.headers);
  setResponseStatus(event, decision.status ?? 204);
  return null;
});
