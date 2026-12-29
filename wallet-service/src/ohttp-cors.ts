/**
 * CORS for `GET /ohttp/key-config` only (wallet.md §7.9, approved by David
 * 2026-12-15). A browser wallet fetches this service's OHTTP key config
 * directly (never through the relay), so the page's origin must be allowed
 * to read it. Exact-origin allowlist from `OHTTP_CORS_ORIGINS`: the request's
 * `Origin` is reflected only on an exact match; never `*`, never
 * credentials; `Vary: Origin` always. No other route sends CORS headers.
 */

export function parseOhttpCorsOrigins(raw: string | undefined): string[] {
  const out: string[] = [];
  for (const entry of (raw ?? '').split(',')) {
    const o = entry.trim();
    if (!o) continue;
    let url: URL | null = null;
    try {
      url = new URL(o);
    } catch {
      url = null;
    }
    if (o === '*' || o === 'null' || !url || url.origin !== o) {
      throw new Error(`OHTTP_CORS_ORIGINS must list exact origins (scheme://host[:port]), got '${o}'.`);
    }
    if (!out.includes(o)) out.push(o);
  }
  return out;
}

export interface CorsDecision {
  /** 204 for an allowed preflight, 403 for a refused one; undefined for the GET itself (status unchanged). */
  status?: 204 | 403;
  headers: Record<string, string>;
}

function allowed(origin: string | undefined, allowlist: readonly string[]): string | null {
  return origin !== undefined && allowlist.includes(origin) ? origin : null;
}

/** Headers for the `GET /ohttp/key-config` response. */
export function keyConfigCorsHeaders(origin: string | undefined, allowlist: readonly string[]): Record<string, string> {
  const o = allowed(origin, allowlist);
  return o ? { Vary: 'Origin', 'Access-Control-Allow-Origin': o } : { Vary: 'Origin' };
}

/** The `OPTIONS /ohttp/key-config` preflight: 204 with headers for an allowed origin asking for GET, else 403 with none. */
export function keyConfigPreflight(
  origin: string | undefined,
  requestedMethod: string | undefined,
  allowlist: readonly string[]
): CorsDecision {
  const o = allowed(origin, allowlist);
  if (!o || (requestedMethod !== undefined && requestedMethod !== 'GET')) {
    return { status: 403, headers: { Vary: 'Origin' } };
  }
  return {
    status: 204,
    headers: {
      Vary: 'Origin',
      'Access-Control-Allow-Origin': o,
      'Access-Control-Allow-Methods': 'GET',
      'Access-Control-Max-Age': '600',
    },
  };
}
