// Own implementation: build ML-DSA-44-only portable did:webvh log, rotate with pre-rotation, move; verify with (1) own verifier, (2) library resolver.
import * as O from './own.mjs';
import { resolveDIDFromLog } from '@interop/did-method-webvh';
import { sizes } from './lib.mjs';
import fs from 'node:fs';
const k1 = O.newKey(), k2 = O.newKey(), k3 = O.newKey(), k4 = O.newKey();
let { log, did } = O.create({ host: 'did.membershipcard.io', path: ['card1'], key: k1, nextKey: k2 });
console.log('multikey prefix:', k1.mk.slice(0, 3), 'len', k1.mk.length);
console.log('create   own-verify:', O.verifyLog(log).ok);
({ log } = O.update(log, { signKey: k2, newKey: k2, nextKey: k3 }));
console.log('rotate   own-verify:', O.verifyLog(log).ok, ' size', sizes(log));
fs.writeFileSync('out-own-onekeychange.jsonl', log.map((e) => JSON.stringify(e)).join('\n') + '\n');
const scid = log[0].parameters.scid;
({ log, did: did } = O.update(log, { signKey: k3, newKey: k3, nextKey: k4, move: { host: 'cards.example.org', path: ['card1'] } }));
const v = O.verifyLog(log); console.log('move     own-verify:', v.ok, v.errors, 'scid same:', did.split(':')[2] === scid, did.slice(0, 20) + '…' + did.slice(-25));
for (const [label, l] of [['own log, library resolver', log]]) {
  const r = await resolveDIDFromLog(l); console.log(label, r.doc ? 'RESOLVED versionId ' + r.meta.versionId : 'FAILED ' + JSON.stringify(r.meta));
}
// negative: wrong key signs a rotation (k1 old key after pre-rotation) must fail in both
const bad = O.update(O.create({ host: 'example.com', path: ['x'], key: k1, nextKey: k2 }).log, { signKey: k1, newKey: k1 }).log;
console.log('rotation not committed -> own:', O.verifyLog(bad).ok, O.verifyLog(bad).errors[0]);
const rb = await resolveDIDFromLog(bad).catch((e) => ({ doc: null, err: e.message })); console.log('                  -> library:', rb.doc ? 'ACCEPTED (!)' : 'rejected: ' + (rb.err || JSON.stringify(rb.meta.problemDetails?.detail || rb.meta.error)));
// reverse: library-built log verified by own verifier
const lib = fs.readFileSync('out-lib-mldsa-full.jsonl', 'utf8').trim().split('\n').map(JSON.parse);
const lv = O.verifyLog(lib); console.log('library-built log, own verifier:', lv.ok, lv.errors);
fs.writeFileSync('out-own-full.jsonl', log.map((e) => JSON.stringify(e)).join('\n') + '\n');
