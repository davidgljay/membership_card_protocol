/**
 * An `ObliviousProtocolTransport` that runs every request through the REAL
 * wallet-service handlers in-process (Step 1.10's wire-format check), against
 * the Postgres named by `DATABASE_URL` (run with `source /tmp/wsenv.sh`, or any
 * env that wallet-service's own multi-device tests accept).
 *
 * Routing mirrors production: everything the OHTTP router (`src/ohttp-router.ts`
 * `dispatch`) serves goes through `dispatch` with the same base64url envelope.
 * Three endpoints the SDK needs are not in that router today (a gap reported
 * with Step 1.10): `POST /auth/passkey/challenge`, `POST /auth/passkey/login` and
 * `GET /accounts/{card_hash}/service-secret`. Those call their handlers directly
 * and are shaped exactly as the router shapes everything else (`{ error }` on
 * failure, the handler's fields minus `ok` on success).
 *
 * The wallet-service modules are imported lazily so that a run without a
 * database never loads them.
 */
import type { ObliviousProtocolTransport, RequestOptions, ObliviousResponse } from '@membership-card-protocol/app-sdk';

const WS = '../../../../../wallet-service';

export interface InProcessService {
  transport: ObliviousProtocolTransport;
  /** Fresh source IP per call, so the service's per-IP rate limits don't bite across tests. */
  pool: import('pg').Pool;
  /** Moves a pending security action's execute_at into the past and runs the executor. */
  elapseAndExecute(actionId: string): Promise<void>;
  /** Opens a recovery window for a backup registration (what `POST /recovery` would create). */
  createRecoveryWindow(backupId: string): Promise<{ id: string }>;
  query<T = Record<string, unknown>>(sql: string, params?: unknown[]): Promise<T[]>;
  close(): Promise<void>;
}

const encodeBody = (body: unknown) => (body === undefined || body === null ? undefined : Buffer.from(JSON.stringify(body), 'utf-8').toString('base64url'));

function response(status: number, body: unknown, headers: Record<string, string> = {}): ObliviousResponse {
  return { status, headers, body: body === undefined ? new Uint8Array() : new TextEncoder().encode(JSON.stringify(body)) };
}

type Outcome = { ok: true; [k: string]: unknown } | { ok: false; statusCode: number; statusMessage: string; retryAfterSeconds?: number };

function fromOutcome(o: Outcome): ObliviousResponse {
  if (o.ok) {
    const { ok: _ok, ...rest } = o;
    void _ok;
    return response(200, rest);
  }
  return response(o.statusCode, { error: o.statusMessage }, o.retryAfterSeconds !== undefined ? { 'retry-after': String(o.retryAfterSeconds) } : {});
}

export async function startInProcessService(): Promise<InProcessService> {
  // `pg` is wallet-service's dependency, not wallet-sdk's: resolve it from there.
  const { createRequire } = await import('node:module');
  const { Pool } = createRequire(new URL(`${WS}/package.json`, import.meta.url))('pg') as typeof import('pg');
  const router = await import(`${WS}/src/ohttp-router.js`);
  const login = await import(`${WS}/src/routes/passkey-login.js`);
  const devices = await import(`${WS}/src/routes/devices.js`);
  const exec = await import(`${WS}/src/security/execute.js`);
  const recovery = await import(`${WS}/server/db/recovery.js`);

  const pool = new Pool({ connectionString: process.env['DATABASE_URL'] });
  const ip = () => `10.${(Math.random() * 255) | 0}.${(Math.random() * 255) | 0}.${(Math.random() * 255) | 0}`;

  const transport: ObliviousProtocolTransport = {
    async request(_dest, options: RequestOptions) {
      const method = options.method ?? 'GET';
      const path = options.path ?? '/';
      const bodyJson = options.body && options.body.length > 0 ? JSON.parse(new TextDecoder().decode(options.body)) : undefined;
      const authorization = options.headers?.['authorization'];

      if (method === 'POST' && path === '/auth/passkey/challenge') {
        return fromOutcome(await login.handleLoginChallenge({ pool, body: bodyJson }));
      }
      if (method === 'POST' && path === '/auth/passkey/login') {
        return fromOutcome(await login.handleLogin({ pool, body: bodyJson }));
      }
      const secretMatch = /^\/accounts\/([^/]+)\/service-secret$/.exec(path);
      if (method === 'GET' && secretMatch) {
        return fromOutcome(await devices.handleServiceSecretGet({ pool, cardHash: secretMatch[1], authorizationHeader: authorization }));
      }

      const envelope = {
        method,
        path,
        ...(authorization ? { headers: { authorization } } : {}),
        ...(bodyJson !== undefined ? { body: encodeBody(bodyJson) } : {}),
      };
      const res = (await router.dispatch(envelope, { pool, ip: ip() })) as { status: number; headers?: Record<string, string>; body?: string };
      return {
        status: res.status,
        headers: res.headers ?? {},
        body: res.body ? new Uint8Array(Buffer.from(res.body, 'base64url')) : new Uint8Array(),
      };
    },
  };

  return {
    transport,
    pool,
    async elapseAndExecute(actionId: string) {
      await pool.query(`UPDATE pending_security_actions SET execute_at = now() - interval '1 second' WHERE id = $1`, [actionId]);
      await exec.executeDueActions(pool, null);
    },
    async createRecoveryWindow(backupId: string) {
      const row = (await recovery.createRecoveryWindow(pool, backupId)) as { id: string };
      return { id: row.id };
    },
    async query<T>(sql: string, params: unknown[] = []) {
      return (await pool.query(sql, params)).rows as T[];
    },
    async close() {
      await pool.end();
    },
  };
}
