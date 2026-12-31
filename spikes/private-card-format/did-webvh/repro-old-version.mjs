// Reproduces the earlier failure. Run against an install of @interop/did-method-webvh@5.22.1 (what npm picks on Node 22).
// usage: cd /tmp/old522 && node /path/to/repro-old-version.mjs
import { createDID, deriveNextKeyHash, signerFromExternalKey } from '@interop/did-method-webvh';
import { generate } from '@interop/mldsa-multikey';
const kp = await generate({ algorithm: 'ML-DSA-44' }), kp2 = await generate({ algorithm: 'ML-DSA-44' });
const signer = signerFromExternalKey({ publicKeyMultibase: kp.publicKeyMultibase, sign: kp.didKeySigner().sign });
for (const method of [undefined, 'did:webvh:1.1']) {
  try {
    console.log('next-key hash of ML-DSA:', await deriveNextKeyHash(kp2.publicKeyMultibase));
    const r = await createDID({ address: 'example.com', method, portable: true, signer, updateKeys: [kp.publicKeyMultibase],
      verificationMethods: [{ type: 'Multikey', publicKeyMultibase: kp.publicKeyMultibase }], nextKeyHashes: [await deriveNextKeyHash(kp2.publicKeyMultibase)] });
    console.log('method', method, 'OK', r.log[0].parameters.method);
  } catch (e) { console.log('method', method, 'FAILED:', e.message); }
}
