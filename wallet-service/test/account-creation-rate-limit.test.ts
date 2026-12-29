/**
 * POST /accounts/challenge and POST /accounts share one per-IP counter,
 * ACCOUNT_CREATION_RATE_LIMIT per hour. The default (5) is the production
 * value. Only the integration stack raises it, because there every client
 * reaches the service from one address (the OHTTP relay, or the host's port
 * mapping).
 */
import { describe, it, expect, beforeAll, afterAll, afterEach } from 'vitest';
import { Pool } from 'pg';
import { randomBytes } from 'node:crypto';
import { handleAccountsChallenge } from '../src/routes/accounts-challenge.js';
import { handleAccountsCreate } from '../src/routes/accounts-create.js';
import {
  DEFAULT_ACCOUNT_CREATION_RATE_LIMIT,
  parseAccountCreationRateLimit,
  resetConfigCache,
} from '../src/config.js';

const DATABASE_URL =
  process.env['DATABASE_URL'] ?? 'postgres://wallet_service:wallet_service@localhost:5433/wallet_service';

function freshIp(): string {
  const b = randomBytes(2);
  return `198.18.${b[0]}.${b[1]}`;
}

describe('account-creation rate limit', () => {
  let pool: Pool;
  const saved = process.env['ACCOUNT_CREATION_RATE_LIMIT'];

  beforeAll(() => {
    pool = new Pool({ connectionString: DATABASE_URL });
  });

  afterEach(() => {
    if (saved === undefined) delete process.env['ACCOUNT_CREATION_RATE_LIMIT'];
    else process.env['ACCOUNT_CREATION_RATE_LIMIT'] = saved;
    resetConfigCache();
  });

  afterAll(async () => {
    await pool.end();
  });

  it('defaults to 5 per IP per hour; the 6th call is refused with 429', async () => {
    delete process.env['ACCOUNT_CREATION_RATE_LIMIT'];
    resetConfigCache();
    expect(DEFAULT_ACCOUNT_CREATION_RATE_LIMIT).toBe(5);
    const ip = freshIp();
    for (let i = 0; i < 5; i++) {
      expect((await handleAccountsChallenge({ pool, ip })).ok).toBe(true);
    }
    const sixth = await handleAccountsChallenge({ pool, ip });
    expect(sixth.ok).toBe(false);
    expect(sixth.ok === false && sixth.statusCode).toBe(429);
    // Another address is unaffected.
    expect((await handleAccountsChallenge({ pool, ip: freshIp() })).ok).toBe(true);
  });

  it('POST /accounts counts against the same budget as /accounts/challenge', async () => {
    delete process.env['ACCOUNT_CREATION_RATE_LIMIT'];
    resetConfigCache();
    const ip = freshIp();
    for (let i = 0; i < 5; i++) {
      expect((await handleAccountsChallenge({ pool, ip })).ok).toBe(true);
    }
    const create = await handleAccountsCreate({ pool, ip, rawBody: { challenge: 'x' } });
    expect(create.ok).toBe(false);
    expect(create.ok === false && create.statusCode).toBe(429);
  });

  it('ACCOUNT_CREATION_RATE_LIMIT overrides the default', async () => {
    process.env['ACCOUNT_CREATION_RATE_LIMIT'] = '8';
    resetConfigCache();
    const ip = freshIp();
    for (let i = 0; i < 8; i++) {
      expect((await handleAccountsChallenge({ pool, ip })).ok).toBe(true);
    }
    const ninth = await handleAccountsChallenge({ pool, ip });
    expect(ninth.ok === false && ninth.statusCode).toBe(429);
  });

  it('accepts only a positive integer', () => {
    expect(parseAccountCreationRateLimit(undefined)).toBe(5);
    expect(parseAccountCreationRateLimit('')).toBe(5);
    expect(parseAccountCreationRateLimit('1000')).toBe(1000);
    for (const bad of ['0', '-1', '2.5', 'abc', 'Infinity']) {
      expect(() => parseAccountCreationRateLimit(bad)).toThrow(/positive integer/);
    }
  });
});
