// OWN minimal did:webvh 1.1-style log builder/verifier (no @interop/did-method-webvh code). Only @noble/*.
// Follows did:webvh 1.0 mechanics (JCS, SHA-256 multihash base58btc, SCID, versionId chain, updateKeys,
// nextKeyHashes, portable, DataIntegrityProof) with the 1.1-draft ML-DSA-44 suite as implemented by the library:
//   cryptosuite 'mldsa44-jcs-2024', multikey = 'u' + base64url(varint(0x1210) || 1312-byte pk), proofValue = 'u' + base64url(sig)
//   proof input = SHA-256(JCS(proof options w/o proofValue)) || SHA-256(JCS(entry w/o proof))   (same layout as eddsa-jcs-2022)
import { ml_dsa44 } from '@noble/post-quantum/ml-dsa.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { base58 } from '@scure/base';
import { base64urlnopad } from '@scure/base';

const te = new TextEncoder();
export const jcs = (v) => { // RFC 8785 for the JSON subset used here (strings, ints, bools, null, arrays, objects)
  if (v === null || typeof v !== 'object') return JSON.stringify(v);
  if (Array.isArray(v)) return '[' + v.map(jcs).join(',') + ']';
  return '{' + Object.keys(v).sort().map((k) => JSON.stringify(k) + ':' + jcs(v[k])).join(',') + '}';
};
const mh = (bytes) => base58.encode(new Uint8Array([0x12, 0x20, ...sha256(bytes)]));
const hashJ = (obj) => mh(te.encode(jcs(obj)));
const MLDSA44_PUB = new Uint8Array([0x90, 0x24]); // varint(0x1210)
export const toMultikey = (pk) => 'u' + base64urlnopad.encode(new Uint8Array([...MLDSA44_PUB, ...pk]));
export const fromMultikey = (mk) => {
  if (mk[0] !== 'u') throw new Error('not base64url multikey');
  const b = base64urlnopad.decode(mk.slice(1));
  if (b[0] !== 0x90 || b[1] !== 0x24) throw new Error('not an ML-DSA-44 multikey (codec 0x1210)');
  return b.slice(2);
};
export const nextKeyHash = (mk) => mh(te.encode(mk));
export const newKey = () => { const k = ml_dsa44.keygen(); return { sk: k.secretKey, pk: k.publicKey, mk: toMultikey(k.publicKey) }; };

const now = (after) => { let t = Date.now(); if (after) t = Math.max(t, Date.parse(after) + 1000); return new Date(t).toISOString().replace(/\.\d+Z$/, 'Z'); }; // spec: versionTime strictly increasing
const subst = (o, from, to) => JSON.parse(JSON.stringify(o).split(from).join(to));

function sign(entryNoProof, key) {
  const proofOpts = { type: 'DataIntegrityProof', cryptosuite: 'mldsa44-jcs-2024', verificationMethod: `did:key:${key.mk}#vm`,
    created: now(), proofPurpose: 'assertionMethod' };
  const input = new Uint8Array([...sha256(te.encode(jcs(proofOpts))), ...sha256(te.encode(jcs(entryNoProof)))]);
  const sig = ml_dsa44.sign(input, key.sk);
  return { ...proofOpts, proofValue: 'u' + base64urlnopad.encode(sig) };
}
const docFor = (did, key, extra = {}) => ({
  '@context': ['https://www.w3.org/ns/did/v1', 'https://w3id.org/security/multikey/v1'],
  id: did, controller: did,
  verificationMethod: [{ type: 'Multikey', publicKeyMultibase: key.mk, id: `${did}#key-1`, controller: did }],
  authentication: [`${did}#key-1`], ...extra });

export function create({ host, path, key, nextKey, portable = true }) {
  const P = '{SCID}';
  const addr = [host, ...path].join(':');
  const params = { method: 'did:webvh:1.1', scid: P, updateKeys: [key.mk], portable, nextKeyHashes: nextKey ? [nextKeyHash(nextKey.mk)] : [], watchers: [], witness: {}, deactivated: false };
  const tmpl = { versionId: P, versionTime: now(), parameters: params, state: docFor(`did:webvh:${P}:${addr}`, key) };
  const scid = hashJ(tmpl);
  let e = subst(tmpl, P, scid);
  const entryHash = hashJ(e); // e.versionId is currently the SCID
  e = { ...e, versionId: `1-${entryHash}` };
  e = { ...e, proof: [sign(e, key)] };
  return { log: [e], did: e.state.id };
}
// params: { key: signer (must be in effective updateKeys), nextKey, newKey (becomes updateKeys), move: {host,path} }
export function update(log, { signKey, newKey: nk, nextKey, move }) {
  const prev = log[log.length - 1]; const prevDid = prev.state.id; const scid = log[0].parameters.scid;
  const n = parseInt(prev.versionId, 10) + 1;
  const parts = prevDid.split(':'); const host = move?.host ?? parts[3]; const path = move?.path ?? parts.slice(4);
  const did = `did:webvh:${scid}:${[host, ...path].join(':')}`;
  const aka = move ? [...new Set([...(prev.state.alsoKnownAs || []), prevDid])] : prev.state.alsoKnownAs;
  const params = { updateKeys: [nk.mk], nextKeyHashes: nextKey ? [nextKeyHash(nextKey.mk)] : [] };
  const state = docFor(did, nk, aka ? { alsoKnownAs: aka } : {});
  let e = { versionId: prev.versionId, versionTime: now(prev.versionTime), parameters: params, state };
  e = { ...e, versionId: `${n}-${hashJ(e)}` };
  e = { ...e, proof: [sign(e, signKey)] };
  return { log: [...log, e], did };
}

// Full verification from the log alone. Returns { ok, did, versionId, scid, entries, errors }.
// opts.registryLatestVersionId: test 16 - the registry's claimed latest versionId; mismatch => fail.
export function verifyLog(log, opts = {}) {
  const errors = []; const fail = (m) => { errors.push(m); };
  let prevVersionId, updateKeys = [], nextHashes = [], scid, portable = false, deactivated = false, method;
  for (let i = 0; i < log.length; i++) {
    const e = log[i]; const { proof, ...noProof } = e;
    const n = parseInt(e.versionId, 10);
    if (n !== i + 1) fail(`entry ${i + 1}: version number ${n}`);
    // hash chain / SCID
    const claimed = e.versionId.split('-')[1];
    if (i === 0) {
      scid = e.parameters.scid; method = e.parameters.method; portable = !!e.parameters.portable;
      const tmpl = subst({ ...noProof, versionId: scid }, scid, '{SCID}');
      if (hashJ(tmpl) !== scid) fail('entry 1: SCID does not match hash of first entry');
      if (hashJ({ ...noProof, versionId: scid }) !== claimed) fail('entry 1: entryHash mismatch');
    } else if (hashJ({ ...noProof, versionId: prevVersionId }) !== claimed) fail(`entry ${i + 1}: entryHash/chain mismatch`);
    // authorised keys
    const p = e.parameters; const prerot = nextHashes.length > 0;
    const newUK = p.updateKeys ?? updateKeys;
    if (prerot && i > 0 && p.updateKeys) for (const k of p.updateKeys) if (!nextHashes.includes(nextKeyHash(k))) fail(`entry ${i + 1}: updateKey not committed in previous nextKeyHashes`);
    const authorised = prerot ? newUK : (i === 0 ? newUK : updateKeys);
    // proof
    const pr = [proof].flat()[0];
    if (!pr || pr.cryptosuite !== 'mldsa44-jcs-2024' || pr.proofPurpose !== 'assertionMethod') fail(`entry ${i + 1}: bad proof shape`);
    else {
      const mk = pr.verificationMethod.replace(/^did:key:/, '').split('#')[0];
      if (!authorised.includes(mk)) fail(`entry ${i + 1}: proof key not in authorised updateKeys`);
      const { proofValue, ...opt } = pr;
      const input = new Uint8Array([...sha256(te.encode(jcs(opt))), ...sha256(te.encode(jcs(noProof)))]);
      let okSig = false; try { okSig = ml_dsa44.verify(base64urlnopad.decode(proofValue.slice(1)), input, fromMultikey(mk)); } catch (x) { fail(`entry ${i + 1}: ${x.message}`); }
      if (!okSig) fail(`entry ${i + 1}: ML-DSA-44 signature invalid`);
    }
    if (i > 0 && !(Date.parse(e.versionTime) > Date.parse(log[i - 1].versionTime))) fail(`entry ${i + 1}: versionTime not increasing`);
    if (i > 0) { // moves only if portable; state id must keep same SCID
      const prevId = log[i - 1].state.id;
      if (e.state.id !== prevId) { if (!portable) fail(`entry ${i + 1}: DID changed but not portable`); if (e.state.id.split(':')[2] !== scid) fail('SCID changed'); if (!(e.state.alsoKnownAs || []).includes(prevId)) fail(`entry ${i + 1}: old DID missing from alsoKnownAs`); }
    }
    if (p.updateKeys) updateKeys = p.updateKeys; else if (i === 0) updateKeys = [];
    if (p.nextKeyHashes) nextHashes = p.nextKeyHashes;
    if (p.deactivated) deactivated = true;
    prevVersionId = e.versionId;
  }
  const latest = log[log.length - 1]?.versionId;
  // test 16: registry latest versionId. Log shorter/older than registry claim => truncated/stale host.
  if (opts.registryLatestVersionId) {
    const rn = parseInt(opts.registryLatestVersionId, 10), ln = parseInt(latest, 10);
    if (latest !== opts.registryLatestVersionId) fail(ln < rn ? `STALE/TRUNCATED: log ends at ${latest}, registry says ${opts.registryLatestVersionId}` : `log has ${latest}, registry says ${opts.registryLatestVersionId} (log ahead of registry or forked)`);
  }
  return { ok: errors.length === 0, did: log[log.length - 1]?.state.id, versionId: latest, scid, entries: log.length, errors };
}
