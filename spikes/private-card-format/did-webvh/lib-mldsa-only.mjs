// Test 15 via @interop/did-method-webvh 5.24.0: ML-DSA-44 ONLY (did:webvh:1.1)
import { createDID, updateDID, resolveDIDFromLog, deriveNextKeyHash } from '@interop/did-method-webvh';
import { mldsaKey, sizes, step, results } from './lib.mjs';
import fs from 'node:fs';

const k1 = await mldsaKey(), k2 = await mldsaKey(), k3 = await mldsaKey();
const vm = (k) => [{ type: 'Multikey', publicKeyMultibase: k.pub }];
let log, did;

await step('(a) create 1.1, ML-DSA-44 only, portable=true, with next-key commitment', async () => {
  const r = await createDID({ address: 'did.membershipcard.io', paths: ['card1'], method: 'did:webvh:1.1', portable: true,
    signer: k1.signer, updateKeys: [k1.pub], verificationMethods: vm(k1), nextKeyHashes: [await deriveNextKeyHash(k2.pub)] });
  log = r.log; did = r.did; console.log('   ', did.slice(0, 60) + '...', 'method=', log[0].parameters.method);
});
await step('(d1) resolve from log after create', async () => { const r = await resolveDIDFromLog(log); if (!r.doc) throw new Error(JSON.stringify(r.meta)); });
await step('(b) rotate to ML-DSA-44 next key (pre-rotation), commit to next-next', async () => {
  const r = await updateDID({ log, signer: k2.signer, updateKeys: [k2.pub], verificationMethods: vm(k2), nextKeyHashes: [await deriveNextKeyHash(k3.pub)] });
  log = r.log; const v = await resolveDIDFromLog(log); if (!v.doc) throw new Error(JSON.stringify(v.meta));
  console.log('   resolved versionId', v.meta.versionId, 'prerotation', v.meta.prerotation);
});
fs.writeFileSync('out-lib-mldsa-onekeychange.jsonl', log.map((e) => JSON.stringify(e)).join('\n') + '\n');
console.log('   size one key change:', sizes(log));
const scid = log[0].parameters.scid;
await step('(c) portable move to new host (SCID unchanged, old DID in alsoKnownAs)', async () => {
  const r = await updateDID({ log, signer: k3.signer, address: 'cards.example.org', paths: ['card1'], updateKeys: [k3.pub], verificationMethods: vm(k3), nextKeyHashes: [await deriveNextKeyHash((await mldsaKey()).pub)] });
  log = r.log; const v = await resolveDIDFromLog(log); if (!v.doc) throw new Error(JSON.stringify(v.meta));
  console.log('   new did', v.did.slice(0, 70) + '...'); console.log('   scid same:', v.meta.scid === scid, ' alsoKnownAs has old:', JSON.stringify(v.doc.alsoKnownAs)?.includes(did) );
  if (v.meta.scid !== scid) throw new Error('scid changed');
});
await step('(d2) resolve final log; tamper (drop entry 2 body) must fail', async () => {
  const v = await resolveDIDFromLog(log); if (!v.doc) throw new Error('final resolve failed');
  const bad = structuredClone(log); bad[1].parameters = { ...bad[1].parameters, updateKeys: [k1.pub] };
  const t = await resolveDIDFromLog(bad).catch((e) => ({ doc: null, err: e.message }));
  if (t.doc) throw new Error('tampered log verified!'); console.log('   tampered rejected:', (t.err || t.meta?.error || '').toString().slice(0, 100));
});
fs.writeFileSync('out-lib-mldsa-full.jsonl', log.map((e) => JSON.stringify(e)).join('\n') + '\n');
console.log(JSON.stringify(results.map(r=>[r.name.slice(0,4),r.ok])));
