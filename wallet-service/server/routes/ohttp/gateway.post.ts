/**
 * POST /ohttp/gateway — client-sdk implementation plan Step 1.4c. The
 * single generic entry point the relay's oblivious-forwarding endpoint
 * (Step 1.4b) POSTs to. Decapsulates the request body, dispatches
 * in-process (src/ohttp-router.ts) to the corresponding route's own logic
 * — a direct function call, not a second HTTP round-trip — and
 * encapsulates the result back through the same HPKE context.
 */

import { getPool } from '../../db/client.js';
import { decapsulate } from '../../../src/ohttp-gateway.js';
import { dispatch } from '../../../src/ohttp-router.js';
import { clientIp } from '../../utils/client-ip.js';

interface GatewayRequestBody {
  enc?: string;
  ciphertext?: string;
}

export default defineEventHandler(async (event) => {
  const body = await readBody<GatewayRequestBody>(event);
  if (!body?.enc || !body?.ciphertext) {
    throw createError({ statusCode: 400, statusMessage: 'enc and ciphertext are required.' });
  }

  const { envelope, encapsulateResponse } = await decapsulate({
    enc: body.enc,
    ciphertext: body.ciphertext,
  });

  // The gateway's own event only ever sees whatever forwarded this request
  // (in production, the relay) — so IP-based rate limiting here is scoped
  // to the aggregate of traffic through that relay, not the originating
  // device. This is an accepted consequence of oblivious routing (Goal 7).
  // X-Forwarded-For is honoured only from a configured relay
  // (TRUSTED_RELAY_IPS); from anyone else a client could pick its own "IP"
  // per request (src/client-ip.ts). No limit that could lock a holder out is
  // keyed on this IP alone (H3, review 2).
  const ip = clientIp(event);

  const responseEnvelope = await dispatch(envelope, { pool: getPool(), ip });
  return encapsulateResponse(responseEnvelope);
});
