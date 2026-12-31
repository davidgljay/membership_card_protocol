#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Second, independent implementation of the PCF 4.0 hash and layout rules (test 159, 195, 229).

Uses only hashlib/hmac/json and `cryptography` (ChaCha20-Poly1305, with XChaCha built here from HChaCha20).
It shares no code with press-core and recomputes, from the committed fixtures: every labelled hash, the AAD,
key commitment, encryption key, XChaCha20-Poly1305 ciphertext, envelope list and hash, blob header cores,
blob hashes, canonical JSON of every object, registry entry digests, did_log, the allowed-recipient list hash
and the fetch public key hash. It cannot check ML-DSA signatures or X-Wing (no standard-library support).
Run: python3 fixtures/second_impl.py        Exit code 0 when everything reproduces.
"""
import hashlib, hmac, json, struct, sys, base64, os
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

D = os.path.join(os.path.dirname(os.path.abspath(__file__)))
load = lambda n: json.load(open(os.path.join(D, n + '.json')))
u32 = lambda n: struct.pack('>I', n)
u64 = lambda n: struct.pack('>Q', n)
lp = lambda b: u32(len(b)) + b
def H(label, *parts):
    l = label.encode()
    return hashlib.sha3_256(u32(len(l)) + l + b''.join(lp(p) for p in parts)).digest()
def hkdf(ikm, salt, info, n):
    prk = hmac.new(salt if salt else b'\x00' * 32, ikm, hashlib.sha3_256).digest()
    out, t, i = b'', b'', 1
    while len(out) < n:
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha3_256).digest(); out += t; i += 1
    return out[:n]
def canon(v):  # RFC 8785 for strings, safe integers, booleans, null, arrays, objects
    return json.dumps(v, sort_keys=True, separators=(',', ':'), ensure_ascii=False)
def b64u(b): return base64.urlsafe_b64encode(b).rstrip(b'=').decode()
h = bytes.fromhex

# --- HChaCha20 / XChaCha20-Poly1305 (draft-irtf-cfrg-xchacha) ---
def rotl(x, n): return ((x << n) & 0xffffffff) | (x >> (32 - n))
def hchacha20(key, nonce16):
    s = list(struct.unpack('<4I', b'expand 32-byte k')) + list(struct.unpack('<8I', key)) + list(struct.unpack('<4I', nonce16))
    def qr(a, b, c, d):
        s[a] = (s[a] + s[b]) & 0xffffffff; s[d] = rotl(s[d] ^ s[a], 16)
        s[c] = (s[c] + s[d]) & 0xffffffff; s[b] = rotl(s[b] ^ s[c], 12)
        s[a] = (s[a] + s[b]) & 0xffffffff; s[d] = rotl(s[d] ^ s[a], 8)
        s[c] = (s[c] + s[d]) & 0xffffffff; s[b] = rotl(s[b] ^ s[c], 7)
    for _ in range(10):
        qr(0, 4, 8, 12); qr(1, 5, 9, 13); qr(2, 6, 10, 14); qr(3, 7, 11, 15)
        qr(0, 5, 10, 15); qr(1, 6, 11, 12); qr(2, 7, 8, 13); qr(3, 4, 9, 14)
    return struct.pack('<8I', *(s[0:4] + s[12:16]))
def xchacha_encrypt(key, nonce24, aad, pt):
    return ChaCha20Poly1305(hchacha20(key, nonce24[:16])).encrypt(b'\x00' * 4 + nonce24[16:], pt, aad)

fails = []
def check(name, got, want):
    if got != want: fails.append(name); print('FAIL', name, '\n  got ', got, '\n  want', want)
    else: print('ok  ', name)

hv = load('hash-vectors')
for v in hv['vectors']:
    check('H ' + v['name'], H(v['label'], *[h(p) for p in v['parts']]).hex(), v['output'])
check('card id', H('mcp/card/v1/id', hv['card_id_example']['scid'].encode()).hex(), hv['card_id_example']['card_id'])
e = hv['did_log_example']
check('did_log', H('mcp/registry/v1/did-log', e['version_id'].encode(), h(e['blob'])).hex(), e['did_log'])
check('fixed vector 1', hv['vectors'][0]['output'], 'ad48c1667073e4602f2e0dc0091e1ef19b5d75bf1c3c5df292e462dd96e55a41')
check('fixed vector 3b', hv['vectors'][3]['output'], '4995ef3cf00e0b510e57c3ca0e4648eb96907932ef2ea775061978a94b1e7dfc')
check('none kem value', hv['vectors'][7]['output'], '181c166b2765e012ed9fd22765ae0416f660fe9c73f4d391c673fa72444642a2')
# did:webvh multihash text of the "none" recovery value (base58btc, prefix z)
A = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'
def b58(b):
    n = int.from_bytes(b, 'big'); s = ''
    while n: n, r = divmod(n, 58); s = A[r] + s
    return '1' * (len(b) - len(b.lstrip(b'\x00'))) + s
check('none commitment text (library form)', b58(b'\x12\x20' + H('mcp/card/v1/no-recovery')), hv['none_recovery_commitment'])
check('none commitment text (spec form, z prefix)', 'z' + hv['none_recovery_commitment'], hv['none_recovery_commitment_spec_text'])
check('none commitment text (spec form is the printed one)', hv['none_recovery_commitment_spec_text'], 'zQmaLb9etXq9hGW1iNd1uu6M3kvTqVdbb3iKLpkymNJUpye')

a = load('aead')
card = h(a['card_id'])
aad = lp(a['net'].encode()) + lp(card) + lp(u64(a['version'])) + lp(a['label'].encode())
check('aad', aad.hex(), a['aad'])
ah = H('mcp/blob/v1/aad', aad)
check('aad_hash', ah.hex(), a['aad_hash'])
check('key_commitment', H('mcp/blob/v1/commit', h(a['K']), h(a['nonce']), a['label'].encode(), ah).hex(), a['key_commitment'])
ek = hkdf(h(a['K']), h(a['nonce']), b'mcp/blob/v1/enc' + ah, 32)
check('enc key', ek.hex(), a['enc_key'])
check('xchacha20-poly1305 ciphertext', xchacha_encrypt(ek, h(a['nonce']), aad, h(a['plaintext'])).hex(), a['ciphertext'])

en = load('envelope')
rk1 = H('mcp/blob/v1/rkh', h(en['recipient_1_public_key']))
check('recipient key hash', rk1.hex(), en['recipient_key_hash'])
check('env context', H('mcp/blob/v1/env', en['net'].encode(), h(en['card_id']), u64(en['version']), rk1).hex(), en['context'])
envs = sorted([en['envelope_1'], en['envelope_2']], key=lambda e: h(e['tag']))
lst = canon([{'tag': b64u(h(e['tag'])), 'sealed': b64u(h(e['sealed']))} for e in envs])
check('canonical envelope list', lst.encode().hex(), en['canonical_envelope_list'])
check('envelopes_hash', H('mcp/blob/v1/envs', lst.encode()).hex(), en['envelopes_hash'])

def header(label, nonce, commit, envh=None):
    return b'\x01' + lp(label.encode()) + nonce + commit + (envh or b'')
bl = load('blob')
check('proof header core', header('proof', h(bl['proof']['nonce']), h(bl['proof']['key_commitment']), h(bl['proof']['envelopes_hash'])).hex(), bl['proof']['header_core'])
check('proof blob hash', H('mcp/blob/v1/proof', h(bl['proof']['header_core']), h(bl['proof']['ciphertext'])).hex(), bl['proof']['blob_hash'])
check('content header core', header('content', h(bl['content']['nonce']), h(bl['content']['key_commitment'])).hex(), bl['content']['header_core'])
check('content blob hash', H('mcp/blob/v1/content', h(bl['content']['header_core']), h(bl['content']['ciphertext'])).hex(), bl['content']['blob_hash'])

cv = load('card-version')
for i, v in enumerate(cv['versions']):
    p = v['proof_part']; c = v['content_part']
    check(f'v{i} proof part canonical', canon(p).encode().hex(), v['proof_part_canonical'])
    body = {k: x for k, x in p.items() if k not in ('content_ct_hash', 'updater_signature', 'issuer_signature', 'padding')}
    check(f'v{i} signed body', canon(body).encode().hex(), v['signed_body'])
    check(f'v{i} content part canonical', canon(c).encode().hex(), v['content_part_canonical'])
    cwo = {k: x for k, x in c.items() if k != 'padding'}
    salt = base64.urlsafe_b64decode(c['salt'] + '==')
    check(f'v{i} content_commit', H('mcp/card/v1/content', salt, canon(cwo).encode()).hex(), p['content_commit'])
    check(f'v{i} padded to 1024', len(canon(c).encode()) % 1024, 0)
    check(f'v{i} proof part padded to 1024', len(canon(p).encode()) % 1024, 0)
    check(f'v{i} blob hash', H('mcp/blob/v1/proof', h(v['proof_blob']['header_core']), h(v['proof_blob']['ciphertext'])).hex(), v['proof_blob']['blob_hash'])
    check(f'v{i} content_ct_hash', H('mcp/blob/v1/content', h(v['content_blob']['header_core']), h(v['content_blob']['ciphertext'])).hex(), p['content_ct_hash'])
    check(f'v{i} envelopes_hash in header', v['proof_blob']['header_core'][-64:], H('mcp/blob/v1/envs', canon([{'tag': b64u(h(e['tag'])), 'sealed': b64u(h(e['sealed']))} for e in sorted(v['proof_blob']['envelopes'], key=lambda e: h(e['tag']))]).encode()).hex())
    check(f'v{i} entry canonical', canon(v['entry']).encode().hex(), v['entry_canonical'])
    check(f'v{i} entry digest', H('mcp/registry/v1/entry', canon(v['entry']).encode()).hex(), v['entry_digest'])
    check(f'v{i} entry.blob', v['entry']['blob'], v['proof_blob']['blob_hash'])
    check(f'v{i} entry.did_log', v['entry']['did_log'], H('mcp/registry/v1/did-log', cv['did_log_versions'][i].encode(), h(v['proof_blob']['blob_hash'])).hex())
    check(f'v{i} entry.obj', v['entry']['obj'], H('mcp/card/v1/id', p['scid'].encode()).hex())
check('v1 prev = digest of v0', cv['versions'][1]['proof_part']['prev'], cv['versions'][0]['entry_digest'])

uh = load('update-header')
check('update header canonical', canon(uh['header']).encode().hex(), uh['header_canonical'])
ents = [H('mcp/blob/v1/allow', h(uh['allow_nonce']), h(c)).hex() for c in uh['allowed_recipient_cards']]
check('allow entries', ents, uh['allow_entries'])
check('allow_list_hash', H('mcp/blob/v1/allow-list', h(uh['allow_nonce']), *sorted(h(e) for e in ents)).hex(), uh['allow_list_hash'])
check('fetch_pub_hash', H('mcp/fetch/v1/pub', h(uh['fetch_public_key'])).hex(), uh['fetch_pub_hash'])
check('update header entry_digest', uh['header']['entry_digest'], cv['versions'][1]['entry_digest'])
fp = load('fetch-proof')
check('fetch proof canonical', canon(fp['proof']).encode().hex(), fp['canonical'])
for name, o in load('objects').items():
    check('object ' + name, canon(o['object']).encode().hex(), o['canonical'])
    check('object digest ' + name, H('mcp/registry/v1/entry', canon(o['object']).encode()).hex(), o['entry_digest_if_registry_entry'])
# round 0.10 (W60): the policy document: every named party's card id is H(scid), the document is versioned, unknown members would be refused by the schema
pd = load('objects')['policy-document']['object']
check('policy document version', pd['v'], 1)
for lst in (pd['key_recipients'], pd['parties']['issuers'], pd['auditors']):
    for r in lst: check('policy party card id ' + r['scid'], H('mcp/card/v1/id', r['scid'].encode()).hex(), r['card'])
check('policy document members', sorted(pd.keys()), sorted(['v', 'key_recipients', 'parties', 'auditors', 'deletion_permissions', 'subcard_capabilities', 'subcard_max_validity_days', 'max_active_subcards', 'accept_t1', 'dns_admin', 'allow_open_offers', 'open_offer_limits']))
oc = load('objects')['offer-core']['object']
check('offer core members (no claim code, no free text)', sorted(oc.keys()), sorted(['v', 'net', 'offer_type', 'issuer', 'policy', 'max_acceptances', 'expires_at', 'claim_rate_per_minute', 'details_hash', 'offer_nonce', 'issuer_signature']))
for extra in ('did-logs',):
    if os.path.exists(os.path.join(D, extra + '.json')):
        for name, l in load(extra)['logs'].items():
            check('did log canonical ' + name, canon(l['entries']).encode().hex(), l['canonical'])
print('\n%d failures' % len(fails)); sys.exit(1 if fails else 0)
