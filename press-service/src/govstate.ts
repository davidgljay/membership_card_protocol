// SPDX-License-Identifier: Apache-2.0
// The press's view of governance (PR 8): the chain it has adopted, expiry gating, alerts, the holder's counter-signatures.
import {
  FormatError, activeGovernance, verifyRecordWitness, allowedUnderRecord, expiryAlerts, recordHash, unb64u, verifyRecordAgainst, isExpired,
  type ActionClass, type GovRecord, type RecordPackage, type Evidence,
} from '../../press-core/src/index.js';
import type { Ctx } from './core.js';
import { Refuse } from './core.js';
import { verifyCheckpointWitness, type CheckpointWitness } from './holder.js';
import { HOUR } from './util.js';

export interface StoredRecord { pkg: RecordPackage; ev: Evidence }
/** The chain the press holds. Empty means the press runs ungoverned (no genesis configured). */
export async function loadChain(c: Ctx): Promise<StoredRecord[]> {
  const stored = await c.tx.get<StoredRecord[]>('gov/chain');
  if (stored && stored.length) return stored;
  return c.cfg.genesis ? [{ pkg: { record: c.cfg.genesis, witness: [] }, ev: { builtIn: true } }] : [];
}
export const currentRecord = async (c: Ctx): Promise<GovRecord | null> => {
  const ch = await loadChain(c); const v = c.govVersion;
  return ch.find((r) => r.pkg.record.version === v)?.pkg.record ?? (ch.length ? ch[ch.length - 1]!.pkg.record : null);
};
/**
 * M4: the version certificates name. The latest record whose trust-adding part is already active (not_before, the holder's witness plus its delay, or the
 * fallback delay), never merely the latest adopted one. Without a stored chain, the built-in version.
 */
export async function activeVersion(tx: { get<T>(k: string): Promise<T | undefined> }, cfg: { genesis?: GovRecord; govVersion: number }, now: number): Promise<number> {
  const stored = await tx.get<StoredRecord[]>('gov/chain');
  if (!stored || stored.length < 2) return stored?.[0]?.pkg.record.version ?? cfg.govVersion;
  try {
    return activeGovernance(stored.map((x) => ({ pkg: x.pkg, ev: x.ev })), now, recordHash(stored[0]!.pkg.record), (r) => { const i = stored.findIndex((x) => x.pkg.record.version === r.version); return holderKeyOf(stored[i]?.pkg.record); }).record.version;
  } catch { return (await tx.get<number>('gov/adopted')) ?? cfg.govVersion; }
}
export const holderKeyOf = (r: GovRecord | undefined): Uint8Array | null => (r && r.auditors[0] ? unb64u(r.auditors[0].public_key) : null);

/** Expired record: only trust-reducing actions and recovery-key rotations pass (PR 8.5, tests 120, 144, 217). The caller has passed the permission check. */
export async function govGate(c: Ctx, action: ActionClass): Promise<void> {
  const r = await currentRecord(c); if (!r) return;
  if (!allowedUnderRecord(r, c.now, action).ok) c.fail('GOVERNANCE_EXPIRED');
  if (action === 'trust_adding') {
    // the holder must keep counter-signing: alarm after 1 hour (tick), trust-adding writes refused after 24 hours (PR 3.2, test 222)
    const last = (await c.tx.get<number>('gov/cosign')) ?? (await firstSeenOf(c));
    if (holderKeyOf(r) && c.now - last > 24 * HOUR) c.fail('HOLDER_NOT_COUNTERSIGNING');
  }
}
async function firstSeenOf(c: Ctx): Promise<number> {
  const s = await c.tx.get<number>('gov/since');
  if (s !== undefined) return s;
  await c.tx.put('gov/since', c.now);   // the baseline of the counter-signature clock: the first governed write or tick
  return c.now;
}

export async function adopt(c: Ctx, pkg: RecordPackage): Promise<{ version: number }> {
  const chain = await loadChain(c);
  if (chain.length === 0) throw new Refuse('NO_GOVERNANCE');
  const rec = pkg.record;
  const same = chain.find((x) => x.pkg.record.version === rec.version);
  if (same) {
    if (recordHash(same.pkg.record) !== recordHash(rec)) { await c.alarm('governance_two_records_same_version', { version: rec.version }); throw new Refuse('GOV_VERSION_KNOWN'); }
    // M4: the same record again. A copy posted first without the holder's witness does not block the witnessed one: a valid witness is added
    const idx = chain.indexOf(same); const before = chain[idx - 1]?.pkg.record; const hk = holderKeyOf(before);
    const have = same.pkg.witness[0]; const got = pkg.witness.find((w) => hk && verifyRecordWitness(w, same.pkg.record, hk));
    if (got && !(have && hk && verifyRecordWitness(have, same.pkg.record, hk))) {
      chain[idx] = { pkg: { ...same.pkg, witness: [got] }, ev: { ...same.ev, witness: got } };
      await c.tx.put('gov/chain', chain);
      return { version: rec.version };
    }
    throw new Refuse('GOV_VERSION_KNOWN');
  }
  const prev = chain[chain.length - 1]!.pkg.record;
  try { verifyRecordAgainst(prev, rec); } catch (e) { throw new Refuse(e instanceof FormatError ? e.code : 'GOV_INVALID'); }
  // M4: only a witness that verifies against the holder named in the previous record is kept
  const hk = holderKeyOf(prev); const good = pkg.witness.find((w) => hk && verifyRecordWitness(w, rec, hk));
  const ev: Evidence = { firstSeen: c.now, witness: good ?? null };
  chain.push({ pkg: { ...pkg, witness: good ? [good] : [] }, ev });
  await c.tx.put('gov/chain', chain);
  await c.tx.put('gov/adopted', rec.version);
  if (!(await c.tx.get('gov/since'))) await c.tx.put('gov/since', c.now);
  return { version: rec.version };
}

export async function acceptWitness(c: Ctx, w: CheckpointWitness): Promise<void> {
  const r = await currentRecord(c); const pk = holderKeyOf(r ?? undefined);
  if (!pk || !verifyCheckpointWitness(w, pk) || w.press !== c.cfg.pressId) throw new Refuse('WITNESS_INVALID');
  const seen = Date.parse(w.seen_at);
  if (seen > c.now + 5 * 60_000) throw new Refuse('WITNESS_IN_FUTURE');
  const prev = (await c.tx.get<number>('gov/cosign')) ?? 0;
  if (seen > prev) await c.tx.put('gov/cosign', seen);
}

/** Alerts due now: expiry at 30, 14, 3 days; no holder counter-signature for 1 hour. Each raised once. */
export async function raiseAlerts(c: Ctx): Promise<void> {
  const r = await currentRecord(c); if (!r) return;
  for (const d of expiryAlerts(r, c.now)) {
    const k = `gov/alert/${r.version}/${d}`;
    if (!(await c.tx.get(k))) { await c.tx.put(k, c.now); await c.alarm('governance_expiry', { days: d, version: r.version, expired: isExpired(r, c.now) }); }
  }
  if (holderKeyOf(r)) {
    const last = (await c.tx.get<number>('gov/cosign')) ?? (await firstSeenOf(c));
    const k = `gov/alert/cosign/${Math.floor(last / 1000)}`;
    if (c.now - last >= HOUR && !(await c.tx.get(k))) { await c.tx.put(k, c.now); await c.alarm('holder_not_countersigning', { since: new Date(last).toISOString() }); }
  }
}
export { activeGovernance };
