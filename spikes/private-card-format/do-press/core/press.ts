import type { Storage, Tx } from './storage.js';
import { Signer, digest, sha3hex, verifySig } from './crypto.js';
import type { Certificate, Certified, DeletionOrder, Dump, Entry, PressApi, Result, RevocationOrder, UpdateReq } from './types.js';

export const CHUNK = 100 * 1024; // < 128 KiB DO KV-backend value limit (unverified in-sandbox, see README)
const p10 = (n: number) => String(n).padStart(10, '0');
const p5 = (n: number) => String(n).padStart(5, '0');

/** Storage layout (see README). */
export const K = {
  head: (c: string) => `c/${c}/head`,
  entry: (c: string, v: number) => `c/${c}/e/${p10(v)}`,
  del: (c: string, v: number) => `c/${c}/del/${p10(v)}`,
  order: (c: string) => `c/${c}/order`,
  blobPrefix: (h: string) => `b/${h}/`,
  didPrefix: (h: string) => `d/${h}/`,
  log: (seq: number) => `log/${p10(seq)}`,
  logHead: 'meta/log_head',
  lastTime: 'meta/last_time',
  journal: (id: string) => `journal/${id}`,
};
const fail = (code: any, msg: string): Result<any> => ({ ok: false, code, msg });

async function putChunked(tx: Tx, prefix: string, bytes: Uint8Array) {
  const n = Math.max(1, Math.ceil(bytes.length / CHUNK));
  for (let i = 0; i < n; i++) await tx.put(prefix + p5(i), bytes.slice(i * CHUNK, (i + 1) * CHUNK));
}
async function getChunked(tx: Tx, prefix: string): Promise<Uint8Array | null> {
  const parts = await tx.list<Uint8Array>(prefix);
  if (!parts.length) return null;
  const out = new Uint8Array(parts.reduce((a, [, p]) => a + p.length, 0));
  let o = 0; for (const [, p] of parts) { out.set(p, o); o += p.length; }
  return out;
}
async function delChunked(tx: Tx, prefix: string) { for (const [k] of await tx.list(prefix)) await tx.delete(k); }

export interface PressOpts { storage: Storage; signer: Signer; clock: () => number; pressId?: string }

/** Runtime-neutral press core. No Cloudflare or Node imports. */
export class PressCore implements PressApi {
  constructor(private o: PressOpts) {}
  private get s() { return this.o.storage; }
  async pubkey() { return this.o.signer.pub; }

  /** Build + certify the next entry inside tx. Caller already did the order check. */
  private async appendTx(tx: Tx, r: UpdateReq): Promise<Result<{ cert: Certificate; entry: Entry }>> {
    const head = await tx.get<Certified>(K.head(r.card));
    if (!head) {
      if (r.version !== 0) return fail('version-gap', `no card; genesis must be version 0, got ${r.version}`);
      if (r.prev !== null) return fail('bad-prev', 'genesis prev must be null');
    } else {
      const latest = head.entry.version;
      if (r.version <= latest) return fail('tie-lost', `version ${r.version} already taken (latest ${latest})`);
      if (r.version !== latest + 1) return fail('version-gap', `expected ${latest + 1}, got ${r.version}`);
      if (r.prev !== head.cert.entry) return fail('bad-prev', 'prev != digest of latest entry');
    }
    const now = this.o.clock();
    const last = (await tx.get<number>(K.lastTime)) ?? -Infinity;
    if (now < last) return fail('clock-regression', `press clock ${now} < last certified ${last}`);
    const entry: Entry = { card: r.card, version: r.version, blob: sha3hex(r.blob), did_log: sha3hex(r.did_log), prev: r.prev };
    const ed = digest(entry);
    const body = { entry: ed, time: now };
    const cert: Certificate = { ...body, press: this.o.signer.pub, sig: this.o.signer.sign(body) };
    const lh = await tx.get<{ seq: number; hash: string }>(K.logHead);
    const seq = lh ? lh.seq + 1 : 0;
    const logEntry = { seq, card: r.card, version: r.version, entry: ed, time: now, prev_log: lh ? lh.hash : null };
    await putChunked(tx, K.blobPrefix(entry.blob), r.blob);
    await putChunked(tx, K.didPrefix(entry.did_log), r.did_log);
    await tx.put(K.entry(r.card, r.version), { entry, cert } satisfies Certified);
    await tx.put(K.head(r.card), { entry, cert } satisfies Certified);
    await tx.put(K.log(seq), logEntry);
    await tx.put(K.logHead, { seq, hash: digest(logEntry) });
    await tx.put(K.lastTime, now);
    return { ok: true, cert, entry };
  }

  async update(r: UpdateReq) {
    return this.s.transaction(async (tx) => {
      const ord = await tx.get<{ expires: number }>(K.order(r.card));
      if (ord) {
        if (this.o.clock() < ord.expires) return fail('order-pending', 'revocation order pending; ordinary updates refused');
        await tx.delete(K.order(r.card)); // expired by press clock
      }
      return this.appendTx(tx, r);
    });
  }

  head(card: string) { return this.s.get<Certified>(K.head(card)).then((x) => x ?? null); }
  entry(card: string, v: number) { return this.s.get<Certified>(K.entry(card, v)).then((x) => x ?? null); }

  async getBlob(card: string, version: number): Promise<Result<{ blob: Uint8Array }>> {
    const e = await this.entry(card, version);
    if (!e) return fail('no-such-version', 'unknown version');
    if (await this.s.get(K.del(card, version))) return fail('deleted', 'content deleted by order');
    const b = await this.s.transaction((tx) => getChunked(tx, K.blobPrefix(e.entry.blob)));
    return b ? { ok: true, blob: b } : fail('deleted', 'content missing');
  }

  async placeRevocationOrder(o: RevocationOrder) {
    return this.s.transaction(async (tx) => {
      if (!(await tx.get(K.head(o.card)))) return fail('no-such-card', 'unknown card');
      const expires = this.o.clock() + o.ttlMs;
      await tx.put(K.order(o.card), { id: o.id, expires }); // one-shot
      return { ok: true as const, expires };
    });
  }

  async executeRevocationOrder(card: string, revoked: { blob: Uint8Array; did_log: Uint8Array }) {
    return this.s.transaction(async (tx) => {
      const ord = await tx.get<{ expires: number }>(K.order(card));
      if (!ord || this.o.clock() >= ord.expires) {
        if (ord) await tx.delete(K.order(card));
        return fail('no-order', 'no live revocation order');
      }
      const head = await tx.get<Certified>(K.head(card));
      // press builds the revoked version on top of whatever is current (retry-free: we hold the txn)
      const res = await this.appendTx(tx, { card, version: head!.entry.version + 1, prev: head!.cert.entry, ...revoked });
      if (res.ok) await tx.delete(K.order(card)); // one-shot: removed on execution
      return res;
    });
  }

  async deletionOrder(o: DeletionOrder) {
    return this.s.transaction(async (tx) => {
      const head = await tx.get<Certified>(K.head(o.card));
      if (!head) return fail('no-such-card', 'unknown card');
      const latest = head.entry.version;
      for (const v of o.versions) {
        if (v === latest) return fail('latest-not-deletable', `version ${v} is the latest; post a newer version first`);
        if (v > latest || v < 0) return fail('no-such-version', `version ${v}`);
      }
      const keepHashes = new Set<string>();
      for (let v = 0; v <= latest; v++) if (!o.versions.includes(v) && !(await tx.get(K.del(o.card, v)))) keepHashes.add((await tx.get<Certified>(K.entry(o.card, v)))!.entry.blob);
      const time = this.o.clock();
      for (const v of o.versions) {
        const e = (await tx.get<Certified>(K.entry(o.card, v)))!;
        if (!keepHashes.has(e.entry.blob)) await delChunked(tx, K.blobPrefix(e.entry.blob)); // content part only
        await tx.put(K.del(o.card, v), { order: o.id, time }); // proof part (entry, cert, DID log) + hash stay
      }
      await tx.put(K.journal(o.id), o);
      return { ok: true as const, deleted: o.versions };
    });
  }

  async verify(card: string) {
    const errors: string[] = [];
    const head = await this.head(card);
    if (!head) return { ok: false, errors: ['no such card'] };
    const pub = this.o.signer.pub;
    let prevDigest: string | null = null, lastTime = -Infinity;
    for (let v = 0; v <= head.entry.version; v++) {
      const c = await this.entry(card, v);
      if (!c) { errors.push(`v${v}: missing`); break; }
      const { entry, cert } = c;
      if (entry.version !== v || entry.card !== card) errors.push(`v${v}: wrong version/card field`);
      if (entry.prev !== prevDigest) errors.push(`v${v}: prev mismatch`);
      const d = digest(entry);
      if (cert.entry !== d) errors.push(`v${v}: certificate does not cover entry`);
      if (cert.press !== pub || !verifySig(pub, { entry: cert.entry, time: cert.time }, cert.sig)) errors.push(`v${v}: bad signature`);
      if (cert.time < lastTime) errors.push(`v${v}: time went backwards`);
      lastTime = cert.time; prevDigest = d;
      const dl = await this.s.transaction((tx) => getChunked(tx, K.didPrefix(entry.did_log)));
      if (!dl || sha3hex(dl) !== entry.did_log) errors.push(`v${v}: DID log missing/hash mismatch`);
      if (await this.s.get(K.del(card, v))) {
        const b = await this.s.transaction((tx) => getChunked(tx, K.blobPrefix(entry.blob)));
        if (b && !(await this.sharedBlob(card, v, entry.blob))) errors.push(`v${v}: deleted content still present`);
      } else {
        const b = await this.s.transaction((tx) => getChunked(tx, K.blobPrefix(entry.blob)));
        if (!b || sha3hex(b) !== entry.blob) errors.push(`v${v}: blob missing/hash mismatch`);
      }
    }
    const h = await this.s.get<Certified>(K.head(card));
    if (digest(h!.entry) !== (await this.entry(card, head.entry.version))?.cert.entry) errors.push('head != last entry');
    // global log chain
    const logs = await this.s.list<any>('log/');
    let prev: string | null = null;
    logs.forEach(([, l], i) => { if (l.seq !== i || l.prev_log !== prev) errors.push(`log ${i}: chain break`); prev = digest(l); });
    const lh = await this.s.get<{ seq: number; hash: string }>(K.logHead);
    if (logs.length && (!lh || lh.hash !== prev || lh.seq !== logs.length - 1)) errors.push('log head mismatch');
    return { ok: errors.length === 0, errors };
  }
  private async sharedBlob(card: string, v: number, hash: string) {
    const head = (await this.head(card))!;
    for (let u = 0; u <= head.entry.version; u++) if (u !== v && !(await this.s.get(K.del(card, u))) && (await this.entry(card, u))!.entry.blob === hash) return true;
    return false;
  }

  async exportAll(): Promise<Dump> { return this.s.list(''); }
  async exportDeletionJournal() { return (await this.s.list<DeletionOrder>('journal/')).map(([, v]) => v); }
  async importAll(d: Dump) {
    await this.s.transaction(async (tx) => { for (const [k, v] of d) await tx.put(k, v); });
    return d.length;
  }
  async replayDeletions(j: DeletionOrder[]) {
    let applied = 0, skipped = 0;
    for (const o of j) { const r = await this.deletionOrder(o); r.ok ? applied++ : skipped++; }
    return { applied, skipped };
  }
}
