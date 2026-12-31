// SPDX-License-Identifier: Apache-2.0
// DID log fixtures (test-matrix section 1 item 8): valid logs, and one bad log per refusal of tests 172, 173, 185, 97,
// serialised, for our own verifier and for the second implementation (canonical bytes of each log).
import { hex, utf8 } from '../src/bytes.js';
import { canonicalize, type Json } from '../src/jcs.js';
import { appendRawEntry, createDidLog, updateDidLog, type DidKeys, type RecoveryKeys } from '../src/did-build.js';
import { type DidLog, nextKeyHash, toMultikey, verifyDidLog } from '../src/did.js';
import { genRecipient } from '../src/envelope.js';
import { sigKeygen } from '../src/sig.js';

const seedOf = (n: number) => new Uint8Array(32).fill(n);
const T0 = Date.parse('2026-12-31T08:00:00Z');
const keys = (n: number): DidKeys => ({ updateKey: sigKeygen(seedOf(n)), card: sigKeygen(seedOf(n + 1)), kemPublicKey: genRecipient(seedOf(n + 2)).publicKey });
const rec = (n: number): RecoveryKeys => ({ signing: sigKeygen(seedOf(n)), receivingPublicKey: genRecipient(seedOf(n + 1)).publicKey });

export async function didFixtures(): Promise<Record<string, unknown>> {
  const k1 = keys(40), k2 = keys(50), k3 = keys(60), r1 = rec(70), det = true;
  const base = createDidLog({ host: 'did.membershipcard.io', path: ['c1'], keys: k1, nextDaily: k2.updateKey, recovery: r1, versionTime: T0, deterministic: det });
  const rotated = updateDidLog(base.log, { signKey: k2.updateKey, newKeys: { ...k2, updateKey: k2.updateKey }, nextDaily: k3.updateKey, versionTime: T0 + 60_000, deterministic: det }).log;
  const moved = updateDidLog(rotated, { signKey: k3.updateKey, newKeys: { ...k3, updateKey: k3.updateKey }, nextDaily: keys(80).updateKey, move: { host: 'cards.example.org', path: ['c1'] }, versionTime: T0 + 120_000, deterministic: det }).log;
  const r2 = rec(90);
  const recovered = updateDidLog(base.log, { signKey: r1.signing, newKeys: { updateKey: r1.signing, card: sigKeygen(seedOf(100)), kemPublicKey: genRecipient(seedOf(101)).publicKey }, nextDaily: keys(110).updateKey, newRecovery: r2, versionTime: T0 + 60_000, deterministic: det }).log;
  const none = createDidLog({ host: 'did.membershipcard.io', path: ['c2'], keys: keys(120), nextDaily: keys(130).updateKey, versionTime: T0, deterministic: det });
  const goodParams = (log: DidLog, signer: DidKeys) => ({ updateKeys: [toMultikey(signer.updateKey.publicKey)], nextKeyHashes: [(log[0]!.parameters.nextKeyHashes as string[])[0]!, nextKeyHash(toMultikey(sigKeygen(seedOf(140)).publicKey))] }) as Record<string, Json>;
  const bad = (name: string, log: DidLog): [string, DidLog] => [name, log];
  const first = (paramsOverride: Record<string, Json>) => createDidLog({ host: 'did.membershipcard.io', path: ['c3'], keys: k1, nextDaily: k2.updateKey, recovery: r1, versionTime: T0, deterministic: det, paramsOverride }).log;
  const logs: [string, DidLog][] = [
    ['valid-create', base.log], ['valid-rotated', rotated], ['valid-moved', moved], ['valid-recovered', recovered], ['valid-no-recovery', none.log],
    bad('bad-deactivated', appendRawEntry(base.log, { parameters: { ...goodParams(base.log, k2), deactivated: true }, signKey: k2.updateKey, versionTime: T0 + 60_000, deterministic: det })),
    bad('bad-witness', appendRawEntry(base.log, { parameters: { ...goodParams(base.log, k2), witness: { witnesses: [{ id: 'did:key:w' }], threshold: 1 } }, signKey: k2.updateKey, versionTime: T0 + 60_000, deterministic: det })),
    bad('bad-method-change', appendRawEntry(base.log, { parameters: { ...goodParams(base.log, k2), method: 'did:webvh:1.0' }, signKey: k2.updateKey, versionTime: T0 + 60_000, deterministic: det })),
    bad('bad-portable-false', appendRawEntry(base.log, { parameters: { ...goodParams(base.log, k2), portable: false }, signKey: k2.updateKey, versionTime: T0 + 60_000, deterministic: det })),
    bad('bad-missing-updatekeys', appendRawEntry(base.log, { parameters: { nextKeyHashes: goodParams(base.log, k2).nextKeyHashes as Json }, signKey: k2.updateKey, versionTime: T0 + 60_000, deterministic: det })),
    bad('bad-two-updatekeys', appendRawEntry(base.log, { parameters: { ...goodParams(base.log, k2), updateKeys: [toMultikey(k2.updateKey.publicKey), toMultikey(k3.updateKey.publicKey)] }, signKey: k2.updateKey, versionTime: T0 + 60_000, deterministic: det })),
    bad('bad-uncommitted-key', appendRawEntry(base.log, { parameters: { ...goodParams(base.log, k3), updateKeys: [toMultikey(k3.updateKey.publicKey)] }, signKey: k3.updateKey, versionTime: T0 + 60_000, deterministic: det })),
    bad('bad-recovery-hash-moved', appendRawEntry(base.log, { parameters: { updateKeys: [toMultikey(k2.updateKey.publicKey)], nextKeyHashes: [nextKeyHash(toMultikey(sigKeygen(seedOf(150)).publicKey)), nextKeyHash(toMultikey(k3.updateKey.publicKey))] }, signKey: k2.updateKey, versionTime: T0 + 60_000, deterministic: det })),
    bad('bad-time-earlier', appendRawEntry(base.log, { parameters: goodParams(base.log, k2), signKey: k2.updateKey, versionTime: T0 - 60_000, deterministic: det })),
    bad('bad-time-future', appendRawEntry(base.log, { parameters: goodParams(base.log, k2), signKey: k2.updateKey, versionTime: T0 + 3_600_000, deterministic: det })),
    bad('bad-first-deactivated', first({ deactivated: true })),
    bad('bad-first-portable-false', first({ portable: false })),
    bad('bad-first-method-1-0', first({ method: 'did:webvh:1.0' })),
    bad('bad-first-witness', first({ witness: { witnesses: [{ id: 'w' }], threshold: 1 } })),
    bad('bad-none-replaced-alone', updateDidLog(none.log, { signKey: keys(130).updateKey, newKeys: keys(130), nextDaily: keys(160).updateKey, recoveryHashOverride: nextKeyHash(toMultikey(sigKeygen(seedOf(170)).publicKey)), versionTime: T0 + 60_000, deterministic: det }).log),
  ];
  const now = T0 + 120_000;
  const out: Record<string, unknown> = {};
  for (const [name, log] of logs) {
    const r = verifyDidLog(log, { now, expectedCard: undefined });
    out[name] = { entries: log, canonical: hex(utf8(canonicalize(log as unknown as Json))), jsonl: log.map((e) => JSON.stringify(e)).join('\n') + '\n', expect_ok: name.startsWith('valid'), our_verifier_ok: r.ok, our_verifier_errors: r.errors };
  }
  return { 'did-logs': { spec: 'PCF 3.2, 4.8 DID logs; tests 15, 97, 98, 172, 173, 185, 125, 206. press_clock_ms: ' + now, press_clock_ms: now, logs: out } };
}
