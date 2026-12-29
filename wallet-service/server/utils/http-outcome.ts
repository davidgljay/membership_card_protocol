/**
 * Maps a framework-agnostic handler's `{ ok: false }` outcome onto an H3 error,
 * carrying Retry-After for 425/429 (see src/routes/outcome.ts).
 */
import type { Fail } from '../../src/routes/outcome.js';

export function throwIfFailed<T extends { ok: boolean }>(event: Parameters<typeof setResponseHeader>[0], outcome: T): asserts outcome is Extract<T, { ok: true }> {
  if (outcome.ok) return;
  const f = outcome as unknown as Fail;
  if (f.retryAfterSeconds !== undefined) setResponseHeader(event, 'Retry-After', f.retryAfterSeconds);
  throw createError({ statusCode: f.statusCode, statusMessage: f.statusMessage, ...(f.extra ? { data: f.extra } : {}) });
}

export function stripOk<T extends { ok: true }>(outcome: T): Omit<T, 'ok'> {
  const { ok: _ok, ...rest } = outcome;
  return rest;
}
