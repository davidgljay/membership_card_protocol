// SPDX-License-Identifier: Apache-2.0
// Production wiring (code review C8, C9; security-review-code-2): the outside clock, the off-site backup and the link to the independent holder, built from
// the environment, and the one runner that ships the journal AND hands the holder its head in the same step. Runtime-neutral (only `fetch`).
import { b64u, canonBytes, hex, sigKeygen, unb64u, unhex, verifyObject } from '../../press-core/src/index.js';
import { backupKeyFrom, Backup, type OffsiteStore } from './backup.js';
import type { JournalHeadNote, PressService } from './press.js';

export type Fetch = (url: string, init?: { method?: string; headers?: Record<string, string>; body?: Uint8Array | string }) => Promise<{ ok: boolean; status: number; arrayBuffer(): Promise<ArrayBuffer>; json(): Promise<unknown> }>;
/** R2 (code review 3): no call to an outside service may wait longer than this */
export const OUTSIDE_CALL_TIMEOUT_MS = 5_000;
/** Wrap a fetch so that a call that does not answer within `ms` fails (and the connection is dropped where the runtime supports it). */
export function withTimeout(fetchFn: Fetch, ms = OUTSIDE_CALL_TIMEOUT_MS): Fetch {
  // S2 (code review 4): the limit covers the whole call, body included. The timer is kept until the body has been read.
  return async (url, init) => {
    const ac = typeof AbortController === 'function' ? new AbortController() : null;
    let fire!: (e: Error) => void; const dead = new Promise<never>((_, rej) => { fire = rej; });
    dead.catch(() => undefined);
    const timer = setTimeout(() => { try { ac?.abort(); } catch { /* ignore */ } fire(new Error('OUTSIDE_TIMEOUT')); }, ms);
    const i = ac ? { ...(init ?? {}), signal: ac.signal } : init;
    try {
      const r = await Promise.race([fetchFn(url, i as never), dead]);
      const body = <T>(f: () => Promise<T>) => async (): Promise<T> => { try { return await Promise.race([f(), dead]); } finally { clearTimeout(timer); } };
      return { ok: r.ok, status: r.status, arrayBuffer: body(() => r.arrayBuffer()), json: body(() => r.json()) };
    } catch (e) { clearTimeout(timer); throw e; }
  };
}
const raceTimeout = <T>(p: Promise<T>, ms: number, fallback: T): Promise<T> => new Promise((resolve) => { const t = setTimeout(() => resolve(fallback), ms); p.then((v) => { clearTimeout(t); resolve(v); }, () => { clearTimeout(t); resolve(fallback); }); });
/** the byte length of a signature public key; a holder key of any other length cannot verify an acknowledgement, so the press does not start with it (C8) */
const HOLDER_KEY_BYTES = sigKeygen().publicKey.length;
export const CTX_HEAD_ACK = 'mcp/backup/v1/journal-head-ack';

/** What the holder returns for a journal-head note: its signature over `{net, press, head}`. Only an acknowledged note counts as handed over. */
export interface HolderEndpoint { send(note: JournalHeadNote): Promise<boolean> }
export class HolderLink implements HolderEndpoint {
  constructor(private url: string, private holderPk: Uint8Array, private net: string, private fetchFn: Fetch) {}
  async send(note: JournalHeadNote): Promise<boolean> {
    try {
      const r = await this.fetchFn(this.url, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(note) });
      if (!r.ok) return false;
      const a = (await r.json()) as { head?: number; signature?: string };
      if (a.head !== note.head || typeof a.signature !== 'string') return false;
      return verifyObject(CTX_HEAD_ACK, { net: this.net, press: note.press, head: note.head }, unb64u(a.signature), this.holderPk);
    } catch { return false; }
  }
}

/** An off-site store behind an HTTPS endpoint: `PUT base/name`, `GET base/name`, `GET base/` listing one name per line. Bearer token. */
export class HttpOffsite implements OffsiteStore {
  constructor(private base: string, private token: string, private fetchFn: Fetch) {}
  private h = () => ({ authorization: 'Bearer ' + this.token });
  async put(name: string, bytes: Uint8Array) { const r = await this.fetchFn(`${this.base}/${name}`, { method: 'PUT', headers: this.h(), body: bytes }); if (!r.ok) throw new Error('OFFSITE_PUT_' + r.status); }
  async get(name: string) { const r = await this.fetchFn(`${this.base}/${name}`, { headers: this.h() }); if (r.status === 404) return undefined; if (!r.ok) throw new Error('OFFSITE_GET_' + r.status); return new Uint8Array(await r.arrayBuffer()); }
  async list() { const r = await this.fetchFn(`${this.base}/`, { headers: this.h() }); if (!r.ok) throw new Error('OFFSITE_LIST_' + r.status); return new TextDecoder().decode(await r.arrayBuffer()).split('\n').filter(Boolean).sort(); }
}

/** Times from outside this machine: each URL answers `{"now": <ms>}`. `times()` gives the fresh answers; empty means the clock does not work. */
export class OutsideClock {
  /** the last good answer of each source; one source that fails keeps its earlier answer until it is `maxAgeMs` old */
  private seen = new Map<string, { at: number; t: number }>();
  constructor(private urls: string[], private fetchFn: Fetch, private now: () => number, private maxAgeMs = 5 * 60_000, private limitMs = OUTSIDE_CALL_TIMEOUT_MS + 1_000) {}
  async refresh(): Promise<void> {
    // S2: one overall limit for the refresh, whatever the fetch does; a source that stalls adds nothing
    await raceTimeout(Promise.all(this.urls.map(async (u) => {
      try { const r = await this.fetchFn(u); if (!r.ok) return; const j = (await r.json()) as { now?: unknown }; if (typeof j.now === 'number' && Number.isFinite(j.now)) this.seen.set(u, { at: this.now(), t: j.now }); } catch { /* a source that does not answer adds nothing, and costs nothing it had */ }
    })), this.limitMs, undefined);
  }
  times = (): number[] => [...this.seen.values()].filter((x) => this.now() - x.at <= this.maxAgeMs).map((x) => x.t + (this.now() - x.at));
}

/**
 * Ship the journal and hand the holder the head, in one step (spec PR 10.1, W74). The note is sent whether or not the shipment worked: a freeze made while the
 * off-site store is down is then still known to the holder, and a restore from the older copy closes. If either half fails an alarm is raised.
 */
export class Shipper {
  constructor(private svc: Pick<PressService, 'journalHeadNote' | 'raiseAlarm'>, private backup: { ship(now: number): Promise<boolean> }, private holder: HolderEndpoint, private limitMs = 2 * OUTSIDE_CALL_TIMEOUT_MS) {}
  async ship(now: number): Promise<boolean> {
    // R2: the two halves run at once and each has a limit, so a holder that never answers neither keeps the backup from running nor the caller waiting
    const [noted, shipped] = await Promise.all([
      raceTimeout((async () => this.holder.send(await this.svc.journalHeadNote()))(), this.limitMs, false),
      raceTimeout((async () => this.backup.ship(now))(), this.limitMs, false),
    ]);
    if (!noted) await this.svc.raiseAlarm('holder_link_failed', now);
    if (!shipped) await this.svc.raiseAlarm('backup_failed', now);
    return noted && shipped;
  }
}

/** The environment of a production press (secrets and endpoints; nothing here is in `wrangler.jsonc`). */
export interface ProductionEnv {
  /** comma-separated HTTPS URLs that answer `{"now": ms}` */ OUTSIDE_TIME_URLS?: string;
  BACKUP_URL?: string; BACKUP_TOKEN?: string; /** 32-byte hex seed of the backup key */ BACKUP_KEY_SEED?: string;
  HOLDER_URL?: string; /** base64url public key of the independent holder */ HOLDER_PUBLIC_KEY?: string;
}
export interface Wiring { clock?: OutsideClock; shipper?: Shipper; missing: string[] }
/** Build what the environment allows; each part that is not fully configured is named in `missing` and the press stays closed. */
export function wireProduction(env: ProductionEnv, svc: Pick<PressService, 'journalHeadNote' | 'raiseAlarm'>, id: { net: string; press: string; certSecret: Uint8Array }, rawFetch: Fetch, now: () => number, opts: { timeoutMs?: number } = {}): Wiring {
  const fetchFn = withTimeout(rawFetch, opts.timeoutMs ?? OUTSIDE_CALL_TIMEOUT_MS);
  const missing: string[] = [];
  const urls = (env.OUTSIDE_TIME_URLS ?? '').split(',').map((x) => x.trim()).filter(Boolean);
  const okUrl = (u: string | undefined) => !!u && /^https:\/\//.test(u);
  const clock = urls.length > 0 && urls.every(okUrl) ? new OutsideClock(urls, fetchFn, now) : undefined;
  if (!clock) missing.push('outside_clock');
  let backup: Backup | undefined;
  try {
    if (okUrl(env.BACKUP_URL) && env.BACKUP_TOKEN && env.BACKUP_KEY_SEED) backup = new Backup(svc as never, new HttpOffsite(env.BACKUP_URL!.replace(/\/$/, ''), env.BACKUP_TOKEN, fetchFn), backupKeyFrom(unhex(env.BACKUP_KEY_SEED, 32)), id.net, id.press, id.certSecret);
  } catch { /* a bad seed leaves the backup unwired */ }
  if (!backup) missing.push('backup');
  let holder: HolderLink | undefined;
  try { if (okUrl(env.HOLDER_URL) && env.HOLDER_PUBLIC_KEY) { const pk = unb64u(env.HOLDER_PUBLIC_KEY); if (pk.length === HOLDER_KEY_BYTES) holder = new HolderLink(env.HOLDER_URL!, pk, id.net, fetchFn); } } catch { /* bad key */ }
  if (!holder) missing.push('holder_link');
  return { ...(clock ? { clock } : {}), ...(backup && holder ? { shipper: new Shipper(svc, backup, holder, 2 * (opts.timeoutMs ?? OUTSIDE_CALL_TIMEOUT_MS)) } : {}), missing };
}
void b64u; void canonBytes; void hex;
