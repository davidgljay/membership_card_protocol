import { it, expect } from 'vitest';
import { ml_dsa44 } from '@noble/post-quantum/ml-dsa.js';
import * as S from '../src/seal';
import * as card from '../src/card';
import * as aead from '../src/aead';
import { randomBytes, enc } from '../src/util';

function time<T>(n: number, f: () => T): number { f(); const t = performance.now(); for (let i = 0; i < n; i++) f(); return (performance.now() - t) / n; }

it('sizes and timings (informational; asserts sizes)', () => {
  const r = S.genRecipient(), K = randomBytes(32), ctx = enc.encode('c');
  const sk = ml_dsa44.keygen();
  const env = S.sealDeterministic(S.pub(r), K, ctx);
  const c = card.buildCard(K, { did: 'did:webvh:S:h', version: 1, policy: 'p', issuer: 'i', revoked: false, revokedFrom: null, ancestors: 'a' }, { n: 'x' }, sk.secretKey);
  const small = aead.seal(K, 1, new Uint8Array(100));
  const out: Record<string, unknown> = {
    aeadOverheadBytes: aead.OVERHEAD, envelopeBytes: env.length, envelopeOverheadOverKey: env.length - 32,
    recipientPublicKeyBytes: r.kemPk.length + r.xPk.length, proofBlobBytes: c.proofBlob.length, contentBlobBytes: c.contentBlob!.length,
    twoEnvelopesInEntryBytes: 2 * env.length, mlDsa44SigBytes: ml_dsa44.sign(new Uint8Array(1), sk.secretKey).length,
    ms: {
      aead_seal_1KiB: +time(200, () => aead.seal(K, 1, new Uint8Array(1024))).toFixed(3),
      aead_seal_plus_open_1KiB: +time(200, () => aead.open(K, 1, aead.seal(K, 1, new Uint8Array(1024)))).toFixed(3),
      recipient_keygen: +time(10, () => S.genRecipient()).toFixed(3),
      seal_deterministic: +time(30, () => S.sealDeterministic(S.pub(r), K, ctx)).toFixed(3),
      unseal: +time(30, () => S.unseal(env, r, ctx)).toFixed(3),
      verifyEnvelope: +time(30, () => S.verifyEnvelope(env, S.pub(r), K, ctx)).toFixed(3),
      buildCard_incl_mldsa_sign: +time(10, () => card.buildCard(K, { did: 'd', version: 1, policy: 'p', issuer: 'i', revoked: false, revokedFrom: null, ancestors: 'a' }, { n: 'x' }, sk.secretKey)).toFixed(3),
      checkCard_incl_mldsa_verify: +time(30, () => card.checkCard(K, c, sk.publicKey)).toFixed(3),
    },
  };
  console.log('BENCH ' + JSON.stringify(out, null, 1));
  expect(small.length).toBe(100 + aead.OVERHEAD);
  expect(env.length).toBe(1227);
});
