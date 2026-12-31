// SPDX-License-Identifier: Apache-2.0
// Byte-vector fixture generator (test-matrix section 1, test 159). Everything is deterministic: fixed seeds,
// fixed nonces, deterministic ML-DSA signatures. `npm run gen-fixtures` rewrites ../fixtures; test/fixtures.test.ts
// regenerates in memory and fails on any difference; fixtures/second_impl.py reproduces the hash inputs independently.
import { b64u, hex, u64be, utf8 } from '../src/bytes.js';
import { canonBytes, canonicalize } from '../src/jcs.js';
import { aadFor, aadHash, cardId, cardIdHex, didLogHash, encKey, entryDigest, H, keyCommitment, NONE_RECOVERY_COMMITMENT, NONE_RECOVERY_KEM_HASH, L } from '../src/hash.js';
import { aeadSeal } from '../src/aead.js';
import { canonicalEnvelopeList, envelopesHash, envContext, genRecipient, sealEnvelope } from '../src/envelope.js';
import { blobHash, buildBlob, headerCore } from '../src/blob.js';
import { allowEntry, allowListHash, fetchKeyFor, fetchPubHash, signFetchProof, signKeyPossession, signUpdateHeader, PUBLIC_UPDATE_KIND } from '../src/requests.js';
import { sigKeygen, signObject } from '../src/sig.js';
import { buildVersion, ZERO_PREV, signIssuanceDirect } from '../src/version.js';
import { CTX } from '../src/hash.js';
import { didFixtures } from './did-fixtures.js';

const fill = (n: number, b: number) => new Uint8Array(n).fill(b);
const seed = (b: number) => fill(32, b);

export type Fixtures = Record<string, unknown>;

export async function generateFixtures(): Promise<Fixtures> {
  const out: Fixtures = {};
  const NET = 'mcp-test-net';

  // 1. labelled hash vectors (PCF 4.0): label, parts (hex), output (hex)
  const hv = (name: string, label: string, parts: Uint8Array[]) => ({ name, label, parts: parts.map(hex), output: hex(H(label, ...parts)) });
  const aad3 = aadFor(NET, cardId('QmExampleScid0001'), 3, 'proof');
  out['hash-vectors'] = {
    spec: 'PCF 4.0 test vectors and worked example',
    vectors: [
      hv('vector 1: card id', L.id, [utf8('QmExampleScid0001')]),
      hv('vector 2: did_log', L.didLog, [utf8('3-QmExampleVersionId'), fill(32, 0x11)]),
      hv('vector 3a: aad_hash input', L.aad, [fill(32, 3)]),
      hv('vector 3b: key_commitment', L.commit, [fill(32, 1), fill(24, 2), utf8('proof'), H(L.aad, fill(32, 3))]),
      hv('worked example: aad_hash', L.aad, [aad3]),
      hv('worked example: key_commitment', L.commit, [fill(32, 1), fill(24, 2), utf8('proof'), aadHash(aad3)]),
      hv('none recovery value', L.noRecovery, []),
      hv('none recovery kem value', L.noRecoveryKem, []),
      hv('sorted-id part list', 'mcp/test/v1/ids', [fill(32, 1), fill(32, 2)]),
      hv('u64be version input', 'mcp/test/v1/version', [u64be(3)]),
      hv('empty part', 'mcp/test/v1/empty', [new Uint8Array(0)]),
      // round 0.10 (W62): labels the code introduced and PCF 4.0 now lists
      hv('log interior node (mcp/log/v1/node)', 'mcp/log/v1/node', [fill(32, 1), fill(32, 2)]),
      hv('log empty tree (mcp/log/v1/empty)', 'mcp/log/v1/empty', []),
      hv('freeze order private hash (mcp/revocation/v1/order-hash)', 'mcp/revocation/v1/order-hash', [fill(40, 7)]),
      hv('offer details hash (mcp/offer/v1/details)', 'mcp/offer/v1/details', [fill(16, 3), fill(40, 8)]),
      hv('offer id (mcp/offer/v1/id)', 'mcp/offer/v1/id', [fill(60, 9)]),
      hv('deletion object id (mcp/deletion/v1/obj)', 'mcp/deletion/v1/obj', [fill(32, 4), fill(32, 5)]),
    ],
    none_recovery_commitment: NONE_RECOVERY_COMMITMENT, none_recovery_commitment_spec_text: 'z' + NONE_RECOVERY_COMMITMENT, none_recovery_kem_hash: NONE_RECOVERY_KEM_HASH,
    card_id_example: { scid: 'QmExampleScid0001', card_id: cardIdHex('QmExampleScid0001') },
    did_log_example: { version_id: '3-QmExampleVersionId', blob: hex(fill(32, 0x11)), did_log: hex(didLogHash('3-QmExampleVersionId', fill(32, 0x11))) },
  };

  // 2. AAD, commitment, encryption key and committing-AEAD known answers
  const K = seed(1), nonce = fill(24, 2), card = cardId('QmExampleScid0001'), aad = aadFor(NET, card, 3, 'proof');
  const sealed = aeadSeal(K, 'proof', aad, utf8('{"hello":"card"}'), nonce);
  out['aead'] = {
    spec: 'PCF 4.0 aad, key_commitment, encryption key; XChaCha20-Poly1305', net: NET, card_id: hex(card), version: 3, label: 'proof',
    K: hex(K), nonce: hex(nonce), aad: hex(aad), aad_hash: hex(aadHash(aad)), key_commitment: hex(keyCommitment(K, nonce, 'proof', aadHash(aad))),
    enc_key: hex(encKey(K, nonce, aadHash(aad))), plaintext: hex(utf8('{"hello":"card"}')), ciphertext: hex(sealed.ciphertext),
  };

  // 3. envelope (deterministic form) and envelope list
  const r1 = genRecipient(seed(5)), r2 = genRecipient(seed(6));
  const ectx = { net: NET, card, version: 3, nonce };
  const e1 = sealEnvelope(K, r1.publicKey, ectx, 'deterministic'), e2 = sealEnvelope(K, r2.publicKey, ectx, 'deterministic');
  const rkh1 = H(L.rkh, r1.publicKey);
  out['envelope'] = {
    spec: 'PCF 4.0 envelope, recipient tag, envelope list', net: NET, card_id: hex(card), version: 3, nonce: hex(nonce), K: hex(K),
    recipient_public_key_hash_input_label: L.rkh, recipient_key_hash: hex(rkh1), context: hex(envContext(NET, card, 3, rkh1)),
    recipient_1_public_key: hex(r1.publicKey), recipient_2_public_key: hex(r2.publicKey),
    envelope_1: { tag: hex(e1.tag), sealed: hex(e1.sealed) }, envelope_2: { tag: hex(e2.tag), sealed: hex(e2.sealed) },
    canonical_envelope_list: hex(canonicalEnvelopeList([e1, e2])), envelopes_hash: hex(envelopesHash([e1, e2])),
  };

  // 4. blob header core and blob hash
  const ids = { net: NET, card, version: 3 };
  const pb = buildBlob(K, ids, 'proof', utf8('{"x":1}'), [e1, e2], nonce), cb = buildBlob(K, ids, 'content', utf8('{"x":2}'), [], nonce);
  out['blob'] = {
    spec: 'PCF 4.0 byte layouts: header core and blob hash',
    proof: { header_core: hex(pb.headerBytes), ciphertext: hex(pb.ciphertext), blob_hash: hex(pb.hash), nonce: hex(nonce), key_commitment: hex(pb.header.keyCommitment), envelopes_hash: hex(envelopesHash([e1, e2])) },
    content: { header_core: hex(cb.headerBytes), ciphertext: hex(cb.ciphertext), blob_hash: hex(cb.hash), nonce: hex(nonce), key_commitment: hex(cb.header.keyCommitment) },
    check: hex(blobHash('proof', headerCore(pb.header), pb.ciphertext)),
  };

  // 5. a full deterministic version 0 and 1 (direct issuance), registry entries, update header, fetch proof
  const holder = { scid: 'QmHolder0001', sig: sigKeygen(seed(11)), kem: genRecipient(seed(12)), ref: '1-QmHolderKey' };
  const issuer = { scid: 'QmIssuer0001', sig: sigKeygen(seed(13)), kem: genRecipient(seed(14)), ref: '1-QmIssuerKey' };
  const holderCard = cardIdHex(holder.scid), issuerCard = cardIdHex(issuer.scid);
  const policy = { scid: 'QmPolicy0001', version: 1 };
  const content = { salt: b64u(fill(16, 7)), fields: { name: 'Alice' }, authors: { name: holderCard }, notes: [] as { id: string; author: string; text: string }[] };
  const body = (version: number, prev: string, cc: string, block?: ReturnType<typeof signIssuanceDirect>) => {
    const terms = { net: NET, scid: holder.scid, policy, issuer: { scid: issuer.scid }, subcard_epoch: 0, content_commit: cc };
    return {
      v: 1 as const, net: NET, scid: holder.scid, version, prev, policy, issuer: { scid: issuer.scid }, valid_until: null, revoked: false, revoked_at: null,
      revoked_at_original: null, revocation_code: null, subcard_epoch: 0, recovery_commitment: NONE_RECOVERY_COMMITMENT, recovery_receiving_key: null,
      rotation_kind: 'routine' as const, compromised_since: null, successor: null, replaces: null, update_code: 300, key_possession: [], ancestors: [],
      issuance_block: block ?? signIssuanceDirect(terms, issuer.sig.secretKey, issuer.ref, holder.sig.secretKey, holder.ref, true),
      updater_ref: { card: holderCard, key_ref: holder.ref, signer: 'current' as const },
    };
  };
  const nonces = { proof: fill(24, 21), content: fill(24, 22) };
  const recipients = [issuer.kem.publicKey, holder.kem.publicKey];
  const pass1 = buildVersion({ K, body: body(0, ZERO_PREV, '00'.repeat(32)), content, recipients: [], updaterSk: holder.sig.secretKey, nonces, deterministicSignatures: true, allowWeakKey: true }, '1-QmLog');
  const v0 = buildVersion({ K, body: body(0, ZERO_PREV, pass1.proof.content_commit), content, recipients, updaterSk: holder.sig.secretKey, nonces, deterministicSignatures: true, allowWeakKey: true }, '1-QmLog');
  const v1 = buildVersion({ K, body: body(1, hex(v0.entryDigestBytes), v0.proof.content_commit, v0.proof.issuance_block), content, recipients, updaterSk: holder.sig.secretKey, nonces, deterministicSignatures: true, allowWeakKey: true }, '2-QmLog');
  const fk = fetchKeyFor(K), allowNonce = fill(16, 9);
  const allowEntries = [allowEntry(allowNonce, issuerCardBytes(issuerCard)), allowEntry(allowNonce, issuerCardBytes(holderCard))];
  const uh = signUpdateHeader({
    v: 1, net: NET, kind: 'update', entry_digest: hex(entryDigest(v1.entry)), updater: holderCard, key_ref: holder.ref, signer: 'current', update_kind: PUBLIC_UPDATE_KIND,
    expires_at: '2026-12-31T12:10:00Z', fetch_pub_hash: hex(fetchPubHash(fk.publicKey)), allow_list_hash: hex(allowListHash(allowNonce, allowEntries)),
  }, holder.sig.secretKey, true);
  const fp = signFetchProof({ net: NET, press: 'press-1', card: holderCard, purpose: 'blob', time: '2026-12-31T12:00:00Z', nonce: b64u(fill(16, 3)) }, K, true);
  const kp = signKeyPossession(NET, holderCard, 1, 'sig', sigKeygen(seed(15)), true);
  const pubs = { holder_sig: hex(holder.sig.publicKey), issuer_sig: hex(issuer.sig.publicKey), holder_kem: hex(holder.kem.publicKey), issuer_kem: hex(issuer.kem.publicKey) };
  out['card-version'] = {
    spec: 'PCF 4.1, 4.2, 4.8: registry entries, proof part, content part, issuance block (direct)', net: NET, K: hex(K), public_keys: pubs,
    holder: { scid: holder.scid, card: holderCard, key_ref: holder.ref }, issuer: { scid: issuer.scid, card: issuerCard, key_ref: issuer.ref },
    versions: [v0, v1].map((v) => ({
      proof_part: v.proof, proof_part_canonical: hex(canonBytes(v.proof)), signed_body: hex(canonBytes((({ content_ct_hash: _a, updater_signature: _b, issuer_signature: _c, padding: _p, ...r }) => (void _a, void _b, void _c, void _p, r))(v.proof))),
      content_part: v.content, content_part_canonical: hex(canonBytes(v.content)), content_commit_input_label: L.content,
      proof_blob: { header_core: hex(v.proofBlob.headerBytes), ciphertext: hex(v.proofBlob.ciphertext), blob_hash: hex(v.proofBlob.hash), envelopes: v.proofBlob.envelopes.map((e) => ({ tag: hex(e.tag), sealed: hex(e.sealed) })) },
      content_blob: { header_core: hex(v.contentBlob.headerBytes), ciphertext: hex(v.contentBlob.ciphertext), blob_hash: hex(v.contentBlob.hash) },
      entry: v.entry, entry_canonical: hex(canonBytes(v.entry)), entry_digest: hex(v.entryDigestBytes),
    })),
    did_log_versions: ['1-QmLog', '2-QmLog'],
  };
  out['update-header'] = { spec: 'PCF 4.4', header: uh.header, header_canonical: hex(canonBytes(uh.header)), signature: uh.signature, allow_nonce: hex(allowNonce), allowed_recipient_cards: [issuerCard, holderCard], allow_entries: allowEntries.map(hex), allow_list_hash: hex(allowListHash(allowNonce, allowEntries)), fetch_public_key: hex(fk.publicKey), fetch_pub_hash: hex(fetchPubHash(fk.publicKey)) };
  out['fetch-proof'] = { spec: 'PCF 6.3', proof: fp.proof, canonical: hex(canonBytes(fp.proof)), signature: fp.signature, context: CTX.fetch };
  out['key-possession'] = { spec: 'PCF 4.0', net: NET, card: holderCard, version: 1, entry: kp, context: CTX.possession };

  // 6. other signed objects of 4.8 (canonical bytes only)
  const sk = sigKeygen(seed(16));
  const objs: Record<string, unknown> = {
    'policy-parties': { key_recipients: [{ card: issuerCard, scid: issuer.scid }], parties: { issuers: [{ card: issuerCard, scid: issuer.scid }], revokers: 'all_under_policy', updaters: null, link_signers: [], new_cards_per_day: 200 } },
    'policy-parties-list': { key_recipients: [{ card: issuerCard, scid: issuer.scid }, { card: holderCard, scid: holder.scid }], parties: { issuers: [{ card: issuerCard, scid: issuer.scid }], revokers: [{ card: issuerCard, scid: issuer.scid }, { card: holderCard, scid: holder.scid }], updaters: [{ card: issuerCard, scid: issuer.scid }], link_signers: [{ card: issuerCard, scid: issuer.scid }], new_cards_per_day: 200 } },
    'policy-document': { v: 1, key_recipients: [{ card: issuerCard, scid: issuer.scid }], parties: { issuers: [{ card: issuerCard, scid: issuer.scid }], revokers: 'all_under_policy', updaters: null, link_signers: [], new_cards_per_day: 200 },
      auditors: [{ card: holderCard, scid: holder.scid }], deletion_permissions: { holder_may: true, named: [issuerCard] }, subcard_capabilities: ['login'], subcard_max_validity_days: 365, max_active_subcards: 64,
      accept_t1: true, dns_admin: false, allow_open_offers: true, open_offer_limits: { max_acceptances_cap: 1000, max_validity_days: 90, allow_unbounded: false, max_active_offers_per_issuer: 20, claim_rate_cap_per_minute: 1200 } },
    'offer-core': { v: 2, net: NET, offer_type: 'open', issuer: { scid: issuer.scid, key_ref: issuer.ref }, policy: { scid: 'QmPolicy0001', version: 1 }, max_acceptances: 100, expires_at: '2027-03-31T12:00:00Z',
      claim_rate_per_minute: 300, details_hash: hex(fill(32, 12)), offer_nonce: b64u(fill(16, 13)), issuer_signature: b64u(fill(64, 14)) },
    'successor-link': { v: 1, kind: 'successor', net: NET, old_card: holderCard, new_card: issuerCard, old_version: 3, key_ref: issuer.ref, signer: 'issuer', signature: b64u(signObject(CTX.successor, { v: 1, kind: 'successor', net: NET, old_card: holderCard, new_card: issuerCard, old_version: 3, key_ref: issuer.ref, signer: 'issuer' }, sk.secretKey, true)) },
    'header-challenge': { v: 1, kind: 'header-challenge', net: NET, card: holderCard, requester: issuerCard, press: 'press-1', nonce: b64u(fill(16, 4)), time: '2026-12-31T12:00:00Z', signer: 'current' },
    'header-challenge-recovery': { v: 1, kind: 'header-challenge', net: NET, card: holderCard, requester: holderCard, press: 'press-1', nonce: b64u(fill(16, 4)), time: '2026-12-31T12:00:00Z', signer: 'recovery', recovery_public_key: b64u(sk.publicKey) },
    'recovery-hold': { v: 1, kind: 'recovery-hold', net: NET, card: holderCard, version: 3, order_id: hex(fill(32, 5)), signed_at: '2026-12-31T12:00:00Z', expires_at: '2026-12-31T12:10:00Z', recovery_public_key: b64u(sk.publicKey), signature: b64u(fill(8, 1)) },
    'issued-ack': { v: 1, kind: 'issued-ack', net: NET, issuer: issuerCard, up_to_seq: 9, signed_at: '2026-12-31T12:00:00Z', signer: 'recovery', recovery_public_key: b64u(sk.publicKey), signature: b64u(fill(8, 2)) },
    'issued-card-item': { v: 1, kind: 'issued-card', net: NET, seq: 4, sealed: b64u(fill(48, 6)) },
    'registry-entry-deletion': { kind: 'deletion', net: NET, obj: hex(fill(32, 8)), version: 0, blob: hex(fill(32, 9)), did_log: hex(fill(32, 10)), prev: ZERO_PREV },
  };
  out['objects'] = Object.fromEntries(Object.entries(objs).map(([k, o]) => [k, { object: o, canonical: hex(canonBytes(o)), text: canonicalize(o), entry_digest_if_registry_entry: hex(H(L.entry, canonBytes(o))) }]));

  Object.assign(out, await didFixtures());
  return out;
}
function issuerCardBytes(h: string) { const b = new Uint8Array(32); for (let i = 0; i < 32; i++) b[i] = parseInt(h.slice(2 * i, 2 * i + 2), 16); return b; }
