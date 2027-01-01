// SPDX-License-Identifier: Apache-2.0
// Production wiring (code review C8, C9; security-review-code-2): the outside clock, the off-site backup and the link to the independent holder, built from
// the environment, and the one runner that ships the journal AND hands the holder its head in the same step. Runtime-neutral (only `fetch`).
import { b64u, canonBytes, hex, sigKeygen, unb64u, unhex, verifyObject } from '../../press-core/src/index.js';
import { backupKeyFrom, Backup, type OffsiteStore } from './backup.js';
import type { JournalHeadNote, PressService } from './press.js';
import { CTX_HEAD_ACK } from './holder.js';

export type Fetch = (url: string, init?: { method?: string; headers?: Record<string, string>; body?: Uint8Array | string }) => Promise<{ ok: boolean; status: number; headers?: { get(name: string): string | null }; arrayBuffer(): Promise<ArrayBuffer>; json(): Promise<unknown> }>;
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
      return { ok: r.ok, status: r.status, ...(r.headers ? { headers: r.headers } : {}), arrayBuffer: body(() => r.arrayBuffer()), json: body(() => r.json()) };
    } catch (e) { clearTimeout(timer); throw e; }
  };
}
const raceTimeout = <T>(p: Promise<T>, ms: number, fallback: T): Promise<T> => new Promise((resolve) => { const t = setTimeout(() => resolve(fallback), ms); p.then((v) => { clearTimeout(t); resolve(v); }, () => { clearTimeout(t); resolve(fallback); }); });
/** the byte length of a signature public key; a holder key of any other length cannot verify an acknowledgement, so the press does not start with it (C8) */
const HOLDER_KEY_BYTES = sigKeygen().publicKey.length;
export { CTX_HEAD_ACK };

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
  /** create only: `If-None-Match: *`, so a name that exists is never replaced (412) */
  async put(name: string, bytes: Uint8Array) { const r = await this.fetchFn(`${this.base}/${name}`, { method: 'PUT', headers: { ...this.h(), 'if-none-match': '*' }, body: bytes }); if (r.status === 412 || r.status === 409) throw new Error('OFFSITE_EXISTS'); if (!r.ok) throw new Error('OFFSITE_PUT_' + r.status); }
  async remove(name: string) { if (name.startsWith('manifest-')) throw new Error('OFFSITE_APPEND_ONLY'); const r = await this.fetchFn(`${this.base}/${name}`, { method: 'DELETE', headers: this.h() }); if (!r.ok && r.status !== 404) throw new Error('OFFSITE_DELETE_' + r.status); }
  async get(name: string) { const r = await this.fetchFn(`${this.base}/${name}`, { headers: this.h() }); if (r.status === 404) return undefined; if (!r.ok) throw new Error('OFFSITE_GET_' + r.status); return new Uint8Array(await r.arrayBuffer()); }
  async list() { const r = await this.fetchFn(`${this.base}/`, { headers: this.h() }); if (!r.ok) throw new Error('OFFSITE_LIST_' + r.status); return new TextDecoder().decode(await r.arrayBuffer()).split('\n').filter(Boolean).sort(); }
}

/**
 * Times from outside this machine (option B, owner decision 2026-12-31): the `Date` header of an HTTPS answer from each of three unrelated providers
 * (a configurable list). A Worker cannot use UDP, so there is no NTP or Roughtime in the alpha. `times()` gives the fresh answers; their median is
 * compared with the press clock by the health test (state.ts), and nothing else. The header has a resolution of one second, which is far inside the 5 minutes.
 */
export class OutsideClock {
  /** the last good answer of each source; one source that fails keeps its earlier answer until it is `maxAgeMs` old */
  private seen = new Map<string, { at: number; t: number }>();
  constructor(private urls: string[], private fetchFn: Fetch, private now: () => number, private maxAgeMs = 5 * 60_000, private limitMs = OUTSIDE_CALL_TIMEOUT_MS + 1_000) {}
  async refresh(): Promise<void> {
    // S2: one hard overall limit for the whole refresh, whatever any fetch does; a source that stalls adds nothing
    await raceTimeout(Promise.all(this.urls.map(async (u) => {
      try {
        const r = await this.fetchFn(u, { method: 'HEAD', headers: { 'cache-control': 'no-store' } });
        const d = r.headers?.get('date'); const t = d ? Date.parse(d) : NaN;
        if (Number.isFinite(t)) this.seen.set(u, { at: this.now(), t });
      } catch { /* a source that does not answer adds nothing, and costs nothing it had */ }
    })), this.limitMs, undefined);
  }
  times = (): number[] => [...this.seen.values()].filter((x) => this.now() - x.at <= this.maxAgeMs).map((x) => x.t + (this.now() - x.at));
}

/**
 * Ship the journal and hand the holder the head, in one step (spec PR 10.1, W74). The note is sent whether or not the shipment worked: a freeze made while the
 * off-site store is down is then still known to the holder, and a restore from the older copy closes. If either half fails an alarm is raised.
 */
export class Shipper {
  constructor(private svc: Pick<PressService, 'journalHeadNote' | 'raiseAlarm'> & { pressState?: () => Promise<string>; noteShipment?: (now: number) => Promise<void> }, private backup: { ship(now: number): Promise<boolean> }, private holder: HolderEndpoint, private limitMs = 2 * OUTSIDE_CALL_TIMEOUT_MS) {}
  async ship(now: number): Promise<boolean> {
    // B2: a press that is CLOSED (an empty store) hands nothing to the holder and writes nothing off-site
    if (this.svc.pressState && (await this.svc.pressState()) === 'CLOSED') return false;
    // R2: the two halves run at once and each has a limit, so a holder that never answers neither keeps the backup from running nor the caller waiting
    const [noted, shipped] = await Promise.all([
      raceTimeout((async () => this.holder.send(await this.svc.journalHeadNote()))(), this.limitMs, false),
      raceTimeout((async () => this.backup.ship(now))(), this.limitMs, false),
    ]);
    if (!noted) await this.svc.raiseAlarm('holder_link_failed', now);
    if (!shipped) await this.svc.raiseAlarm('backup_failed', now);
    // a shipment with the holder's acknowledgement is the second half of the health test (state.ts)
    if (noted && shipped) await this.svc.noteShipment?.(now);
    return noted && shipped;
  }
}

/** The environment of a production press (secrets and endpoints; nothing here is in `wrangler.jsonc`). */
export interface ProductionEnv {
  /** comma-separated HTTPS URLs of at least THREE unrelated providers; the `Date` header of each answer is the time (state.ts: median, 5-minute tolerance) */ OUTSIDE_TIME_URLS?: string;
  BACKUP_URL?: string; BACKUP_TOKEN?: string; /** 32-byte hex seed of the backup key */ BACKUP_KEY_SEED?: string;
  HOLDER_URL?: string; /** base64url public key of the independent holder */ HOLDER_PUBLIC_KEY?: string;
}
/** the pieces the restore ceremony needs, from the same environment */
export interface RestoreKit { offsite: OffsiteStore; key: Uint8Array; holderKey: Uint8Array }
export interface Wiring { clock?: OutsideClock; shipper?: Shipper; restoreKit?: RestoreKit; /** for `PressConfig.initGuard` (G8) */ initGuard?: () => Promise<boolean>; missing: string[] }
/** the number of unrelated time providers a production press needs; the median of fewer cannot outvote one false source */
export const MIN_TIME_PROVIDERS = 3;
/** Build what the environment allows; each part that is not fully configured is named in `missing`, and the adapter then refuses to start (there is no half-configured state). */
export function wireProduction(env: ProductionEnv, svc: Pick<PressService, 'journalHeadNote' | 'raiseAlarm'> & { pressState?: () => Promise<string>; noteShipment?: (now: number) => Promise<void> }, id: { net: string; press: string; certSecret: Uint8Array }, rawFetch: Fetch, now: () => number, opts: { timeoutMs?: number } = {}): Wiring {
  const fetchFn = withTimeout(rawFetch, opts.timeoutMs ?? OUTSIDE_CALL_TIMEOUT_MS);
  const missing: string[] = [];
  const urls = (env.OUTSIDE_TIME_URLS ?? '').split(',').map((x) => x.trim()).filter(Boolean);
  const okUrl = (u: string | undefined) => !!u && /^https:\/\//.test(u);
  const clock = urls.length >= MIN_TIME_PROVIDERS && new Set(urls.map((u) => { try { return new URL(u).hostname; } catch { return u; } })).size === urls.length && urls.every(okUrl) ? new OutsideClock(urls, fetchFn, now) : undefined;
  if (!clock) missing.push('outside_clock');
  let backup: Backup | undefined, offsite: OffsiteStore | undefined, bkey: Uint8Array | undefined;
  try {
    if (okUrl(env.BACKUP_URL) && env.BACKUP_TOKEN && env.BACKUP_KEY_SEED) { offsite = new HttpOffsite(env.BACKUP_URL!.replace(/\/$/, ''), env.BACKUP_TOKEN, fetchFn); bkey = backupKeyFrom(unhex(env.BACKUP_KEY_SEED, 32)); backup = new Backup(svc as never, offsite, bkey, id.net, id.press, id.certSecret); }
  } catch { /* a bad seed leaves the backup unwired */ }
  if (!backup) missing.push('backup');
  let holder: HolderLink | undefined, holderKey: Uint8Array | undefined;
  try { if (okUrl(env.HOLDER_URL) && env.HOLDER_PUBLIC_KEY) { const pk = unb64u(env.HOLDER_PUBLIC_KEY); if (pk.length === HOLDER_KEY_BYTES) { holder = new HolderLink(env.HOLDER_URL!, pk, id.net, fetchFn); holderKey = pk; } } } catch { /* bad key */ }
  if (!holder) missing.push('holder_link');
  return { ...(clock ? { clock } : {}), ...(offsite && bkey && holderKey ? { restoreKit: { offsite, key: bkey, holderKey } } : {}), ...(backup ? { initGuard: () => backup!.hasManifest() } : {}), ...(backup && holder ? { shipper: new Shipper(svc, backup, holder, 2 * (opts.timeoutMs ?? OUTSIDE_CALL_TIMEOUT_MS)) } : {}), missing };
}
void b64u; void canonBytes; void hex;
