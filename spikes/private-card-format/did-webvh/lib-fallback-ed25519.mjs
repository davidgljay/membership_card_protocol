// FALLBACK via library: did:webvh:1.0, update key = Ed25519 (log signing, pre-rotation), card verification method = ML-DSA-44 Multikey.
// Run with any library version >= 5.x (tested 5.24.0 here, 5.22.1 in ../old522 copy via run-fallback-on-5.22.1.sh).
import { createDID, updateDID, resolveDIDFromLog, deriveNextKeyHash } from '@interop/did-method-webvh';
import { ed25519Key, sizes, step, results } from './lib.mjs';
import { ml_dsa44 } from '@noble/post-quantum/ml-dsa.js';
import { base64urlnopad } from '@scure/base';
import fs from 'node:fs';
const METHOD = process.env.METHOD || 'did:webvh:1.0';
const cardKey = () => { const k = ml_dsa44.keygen(); return { ...k, mk: 'u' + base64urlnopad.encode(new Uint8Array([0x90, 0x24, ...k.publicKey])) }; };
const vm = (c) => [{ type: 'Multikey', publicKeyMultibase: c.mk }];
const u1 = ed25519Key(), u2 = ed25519Key(), u3 = ed25519Key(), u4 = ed25519Key();
const c1 = cardKey(), c2 = cardKey();
let log, did;
await step('(a) create ' + METHOD + ', portable, Ed25519 updateKey, ML-DSA-44 card VM, Ed25519 next-key commitment', async () => {
  const r = await createDID({ address: 'did.membershipcard.io', paths: ['card1'], method: METHOD, portable: true, signer: u1.signer,
    updateKeys: [u1.pub], verificationMethods: vm(c1), nextKeyHashes: [await deriveNextKeyHash(u2.pub)] });
  log = r.log; did = r.did;
});
await step('(d1) resolve; VM in doc is ML-DSA-44', async () => {
  const r = await resolveDIDFromLog(log); if (!r.doc) throw new Error(JSON.stringify(r.meta));
  const k = r.doc.verificationMethod[0].publicKeyMultibase; console.log('   VM key prefix', k.slice(0, 3), 'equals card key:', k === c1.mk);
});
await step('(b) rotate update key via pre-rotation (u2 revealed, u3 committed) AND card key c1->c2', async () => {
  const r = await updateDID({ log, signer: u2.signer, updateKeys: [u2.pub], verificationMethods: vm(c2), nextKeyHashes: [await deriveNextKeyHash(u3.pub)] });
  log = r.log; const v = await resolveDIDFromLog(log); if (!v.doc) throw new Error(JSON.stringify(v.meta));
  console.log('   VM now c2:', v.doc.verificationMethod[0].publicKeyMultibase === c2.mk, ' prerotation:', v.meta.prerotation);
});
fs.writeFileSync('out-fallback-onekeychange.jsonl', log.map((e) => JSON.stringify(e)).join('\n') + '\n');
console.log('   size one key change (card key rotated):', sizes(log));
const scid = log[0].parameters.scid;
await step('(c) portable move (SCID same, old DID in alsoKnownAs)', async () => {
  const r = await updateDID({ log, signer: u3.signer, address: 'cards.example.org', paths: ['card1'], updateKeys: [u3.pub], nextKeyHashes: [await deriveNextKeyHash(u4.pub)] });
  log = r.log; const v = await resolveDIDFromLog(log); if (!v.doc) throw new Error(JSON.stringify(v.meta));
  console.log('   scid same:', v.meta.scid === scid, 'alsoKnownAs has old:', JSON.stringify(v.doc.alsoKnownAs).includes(did));
});
await step('(d2) final resolve + tamper rejected', async () => {
  const v = await resolveDIDFromLog(log); if (!v.doc) throw new Error('resolve failed');
  const bad = structuredClone(log); bad[1].state.verificationMethod[0].publicKeyMultibase = c1.mk;
  const t = await resolveDIDFromLog(bad).then((x) => x.doc ? 'ACCEPTED' : 'rejected', () => 'rejected'); if (t === 'ACCEPTED') throw new Error('tamper accepted'); 
});
console.log('   final size:', sizes(log));
console.log('SUMMARY', results.map((r) => (r.ok ? 'PASS ' : 'FAIL ') + r.name.slice(0, 3)).join(' | '));
