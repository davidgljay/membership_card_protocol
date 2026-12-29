/**
 * How the wallet reads a login site's public JSON: the `request_uri`
 * (card_login.md step 10) and `/.well-known/membership-login` (§Service
 * Discovery). By default through oblivious fetch (oblivious_transport.md
 * §Oblivious Fetch, wallet.md §7.9 `GET /fetch`; approved by David
 * 2026-12-15): the wallet service's gateway fetches the site, so the site
 * never sees this device's IP and the relay never sees the site.
 *
 * `bypass: true` with `fetch` reads the site directly. Tests only, as for
 * other oblivious calls.
 */
import { obliviousFetch, obliviousFetchJson, type ObliviousProtocolTransport } from '@membership-card-protocol/app-sdk';

export type LoginSiteFetchOptions =
  | { /** The wallet's oblivious transport: login-site fetches go through its wallet service's gateway. */ transport: ObliviousProtocolTransport; bypass?: false; fetch?: undefined }
  | { /** Tests only: fetch the site directly. */ bypass: true; fetch: typeof globalThis.fetch; transport?: ObliviousProtocolTransport };

export async function fetchLoginSiteJson<T>(url: string, options: LoginSiteFetchOptions): Promise<{ ok: true; value: T } | { ok: false; reason: string }> {
  // A missing transport is a wiring mistake, not an unavailable site: say so loudly.
  if (options.bypass === true ? typeof options.fetch !== 'function' : !options.transport) {
    throw new Error('login-site fetches need the oblivious transport (or bypass: true with fetch, for tests only)');
  }
  let result;
  try {
    result =
      options.bypass === true
        ? await obliviousFetch({ request: () => Promise.reject(new Error('bypass')) }, url, { bypass: true, fetch: options.fetch })
        : await obliviousFetch(options.transport, url);
  } catch (e) {
    const code = (e as { code?: unknown }).code;
    return { ok: false, reason: typeof code === 'string' ? code : String(e) };
  }
  if (result.status !== 200) return { ok: false, reason: `site returned ${result.status}` };
  try {
    return { ok: true, value: obliviousFetchJson<T>(result) };
  } catch {
    return { ok: false, reason: 'body is not JSON' };
  }
}
