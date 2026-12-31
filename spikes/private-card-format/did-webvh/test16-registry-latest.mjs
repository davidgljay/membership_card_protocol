// Spec test 16: a truncated / old log is detected when the registry's latest versionId is supplied.
// A truncated log is still a perfectly valid log (hash chain + proofs verify), so webvh alone cannot see it.
import * as O from './own.mjs';
import { resolveDIDFromLog } from '@interop/did-method-webvh';

// The check function (library-agnostic): verify cryptographically, then compare to the registry's value.
export async function verifyWithRegistry(logText, registryLatestVersionId) {
  const log = logText.trim().split('\n').map(JSON.parse);
  const r = await resolveDIDFromLog(log).then((x) => x, (e) => ({ doc: null, err: e.message }));   // library: full webvh verification
  if (!r.doc) return { ok: false, reason: 'log invalid: ' + (r.err || r.meta?.problemDetails?.detail || r.meta?.error) };
  const own = O.verifyLog(log, { registryLatestVersionId });                                         // own verifier: same + registry check
  const latest = r.meta.versionId;
  if (registryLatestVersionId && latest !== registryLatestVersionId) {
    const stale = parseInt(latest, 10) < parseInt(registryLatestVersionId, 10);
    return { ok: false, reason: stale ? `STALE_OR_TRUNCATED: log ends at ${latest}, registry latest is ${registryLatestVersionId}` : `MISMATCH: log ends at ${latest}, registry latest is ${registryLatestVersionId}`, ownVerifier: own.errors };
  }
  return { ok: own.ok, reason: own.ok ? 'ok' : own.errors.join('; '), latest };
}

const [k1, k2, k3, k4] = [O.newKey(), O.newKey(), O.newKey(), O.newKey()];
let { log } = O.create({ host: 'did.membershipcard.io', path: ['card1'], key: k1, nextKey: k2 });
({ log } = O.update(log, { signKey: k2, newKey: k2, nextKey: k3 }));
({ log } = O.update(log, { signKey: k3, newKey: k3, nextKey: k4 }));  // revocation-ish / key change at version 3
const toText = (l) => l.map((e) => JSON.stringify(e)).join('\n') + '\n';
const registry = log[2].versionId;  // registry knows version 3
const cases = [
  ['full log, registry=3', toText(log), registry, true],
  ['truncated to v2 (host serves old log), registry=3', toText(log.slice(0, 2)), registry, false],
  ['truncated to v1, registry=3', toText(log.slice(0, 1)), registry, false],
  ['same length, different hash (fork), registry=3', toText([...log.slice(0, 2), { ...log[2], versionId: '3-QmFORKED' }]), registry, false],
  ['NO registry value supplied, truncated to v2 (webvh alone cannot tell)', toText(log.slice(0, 2)), undefined, true],
];
let bad = 0;
for (const [name, text, reg, expectOk] of cases) {
  const r = await verifyWithRegistry(text, reg); const pass = r.ok === expectOk; if (!pass) bad++;
  console.log(pass ? 'PASS' : 'FAIL', name, '->', r.ok ? 'accepted' : 'rejected', '|', r.reason.slice(0, 110));
}
console.log(bad ? 'test16 FAILED' : 'test16 OK');
process.exit(bad ? 1 : 0);
