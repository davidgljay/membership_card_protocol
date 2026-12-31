// SPDX-License-Identifier: Apache-2.0
// The press's own sealing keys (PR 8.1, 8.6; R4-H4, R5-L3; rows 124, 218, 254): the keys content keys are sealed to are published by the
// press itself, signed by its certificate key. Secrets live under `ss/`, which is NOT journaled and not shipped off-site (a restored or standby
// press publishes a fresh set): the secret is destroyed by deleting the row. Rotation runs from `tick`.
import { DAY_MS, SEALING_MAX_DAYS, genRecipient, rotationDue, signSealingKeys, b64u, type SealingKeySet } from '../../press-core/src/index.js';
import type { Tx } from './storage.js';
import type { PressConfig } from './types.js';
import type { SealKey } from './core.js';
import { iso, pad10 } from './util.js';

const rowOf = (k: SealKey) => ({ ...k });
export async function loadSealing(tx: Tx): Promise<SealKey[]> { return (await tx.list<SealKey>('ss/k/')).map(([, v]) => v).sort((a, b) => a.seq - b.seq); }
export async function publishSet(tx: Tx, cfg: PressConfig, now: number, keys: SealKey[]): Promise<SealingKeySet> {
  const seq = ((await tx.get<number>('ss/seq')) ?? 0) + 1;
  const set = signSealingKeys({ v: 1, kind: 'press-sealing-keys', net: cfg.net, press: cfg.pressId, seq, issued_at: iso(now),
    keys: keys.map((k) => ({ alg: 'X-Wing' as const, key: k.pub, valid_from: iso(k.valid_from), valid_until: iso(k.valid_until) })) }, cfg.certKey.secretKey);
  await tx.put('ss/seq', seq); await tx.put(`ss/set/${pad10(seq)}`, set);
  return set;
}
/** Key 1 is generated at random on first use (M9, PR 13): no seed can recreate it after its row is destroyed. It is valid for 31 days from then. */
export async function ensureSealing(tx: Tx, cfg: PressConfig, now: number): Promise<SealKey[]> {
  let keys = await loadSealing(tx);
  if (keys.length === 0) {
    const r = genRecipient();
    const k: SealKey = { seq: 1, pub: b64u(r.publicKey), sec: b64u(r.secretKey), valid_from: now, valid_until: now + SEALING_MAX_DAYS * DAY_MS };
    await tx.put(`ss/k/${pad10(1)}`, rowOf(k)); keys = [k]; await publishSet(tx, cfg, now, keys);
  }
  return keys;
}
/** Publish the next key once the newest is within 7 days of expiry (or when forced, at a takeover); destroy a key only after a newer one is published and its own validity has ended. */
export async function rotateSealing(tx: Tx, cfg: PressConfig, now: number, force = false): Promise<{ published: boolean; destroyed: number }> {
  let keys = await ensureSealing(tx, cfg, now);
  const newest = keys[keys.length - 1]!;
  let published = false, destroyed = 0;
  if (force || rotationDue({ alg: 'X-Wing', key: newest.pub, valid_from: iso(newest.valid_from), valid_until: iso(newest.valid_until) }, now)) {
    const r = genRecipient();
    const k: SealKey = { seq: newest.seq + 1, pub: b64u(r.publicKey), sec: b64u(r.secretKey), valid_from: now, valid_until: now + SEALING_MAX_DAYS * DAY_MS };
    await tx.put(`ss/k/${pad10(k.seq)}`, rowOf(k)); keys = [...keys, k]; published = true;
  }
  const top = keys[keys.length - 1]!;
  for (const k of keys) if (k.seq < top.seq && now > k.valid_until && top.valid_from <= now) { await tx.delete(`ss/k/${pad10(k.seq)}`); destroyed++; }
  if (published || destroyed) await publishSet(tx, cfg, now, await loadSealing(tx));
  return { published, destroyed };
}
export async function latestSet(tx: Tx): Promise<SealingKeySet | null> {
  const seq = await tx.get<number>('ss/seq'); return seq ? ((await tx.get<SealingKeySet>(`ss/set/${pad10(seq)}`)) ?? null) : null;
}
