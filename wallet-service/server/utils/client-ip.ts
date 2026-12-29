/**
 * The client IP of a Nitro request for rate limiting: the TCP peer, or, only
 * when that peer is a configured relay (`TRUSTED_RELAY_IPS`), the address it
 * put last in `X-Forwarded-For`. See src/client-ip.ts.
 */
import { loadConfig } from '../../src/config.js';
import { resolveClientIp } from '../../src/client-ip.js';

export function clientIp(event: Parameters<typeof getRequestIP>[0]): string {
  return resolveClientIp({
    socketIp: getRequestIP(event), // the socket address: never a header
    forwardedFor: getRequestHeader(event, 'x-forwarded-for'),
    trustedRelays: loadConfig().TRUSTED_RELAY_IPS,
  });
}
