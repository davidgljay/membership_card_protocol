import type { ObliviousProtocolTransport } from '@membership-card-protocol/app-sdk';

/**
 * Shared JSON request/response helper for every wallet-service call in this
 * module — extracted from `setupWallet.ts` (Step 2.1) so `recovery.ts`
 * (Step 2.4) can reuse the same throw-on-non-2xx convention instead of
 * duplicating it.
 */
export async function requestJson<T>(
  transport: ObliviousProtocolTransport,
  method: 'GET' | 'POST' | 'PUT' | 'DELETE',
  path: string,
  body?: unknown,
  headers?: Record<string, string>
): Promise<T> {
  const response = await transport.request(
    { kind: 'wallet_service' },
    {
      method,
      path,
      ...(body !== undefined
        ? { body: new TextEncoder().encode(JSON.stringify(body)), headers: { 'content-type': 'application/json', ...headers } }
        : headers
          ? { headers }
          : {}),
    }
  );
  if (response.status < 200 || response.status >= 300) {
    throw new Error(`${path}: ${method} returned status ${response.status}`);
  }
  return JSON.parse(new TextDecoder().decode(response.body)) as T;
}

export interface ServiceOutcome<T> {
  status: number;
  /** Parsed JSON body: the handler's fields on 2xx, `{ error }` otherwise (wallet-service OHTTP/H3 shape). */
  body: T & { error?: string };
  retryAfterSeconds?: number;
}

/**
 * Like {@link requestJson} but never throws on a non-2xx status: device and
 * transfer calls (`wallet.md §7.12`) use 409/410/425 for expected states the
 * caller must branch on. Still throws on a transport failure.
 */
export async function requestOutcome<T>(
  transport: ObliviousProtocolTransport,
  method: 'GET' | 'POST' | 'PUT' | 'DELETE',
  path: string,
  body?: unknown,
  headers?: Record<string, string>,
  /** Zero the raw response bytes after parsing (bodies that carry `service_secret` / `device_wrapper`). */
  wipeResponseBody = false
): Promise<ServiceOutcome<T>> {
  const response = await transport.request(
    { kind: 'wallet_service' },
    {
      method,
      path,
      ...(body !== undefined
        ? { body: new TextEncoder().encode(JSON.stringify(body)), headers: { 'content-type': 'application/json', ...headers } }
        : headers
          ? { headers }
          : {}),
    }
  );
  let parsed: unknown = {};
  if (response.body && response.body.length > 0) {
    try {
      parsed = JSON.parse(new TextDecoder().decode(response.body));
    } catch {
      parsed = {};
    }
    // A body carrying secrets (service_secret, device_wrapper) is not left
    // behind in the raw response bytes once parsed.
    if (wipeResponseBody) response.body.fill(0);
  }
  const retryHeader = response.headers?.['retry-after'] ?? response.headers?.['Retry-After'];
  const retry = retryHeader !== undefined ? Number(retryHeader) : NaN;
  return {
    status: response.status,
    body: (parsed ?? {}) as T & { error?: string },
    ...(Number.isFinite(retry) ? { retryAfterSeconds: retry } : {}),
  };
}

export function isOk(status: number): boolean {
  return status >= 200 && status < 300;
}
