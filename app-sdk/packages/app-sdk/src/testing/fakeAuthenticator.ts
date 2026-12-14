/**
 * A software WebAuthn authenticator for tests: a `PasskeyProvider` backed by
 * real P-256 (ES256) keys, so its assertions verify under
 * @simplewebauthn/server exactly as the wallet service verifies them, with
 * valid "none"-format CBOR attestation objects (attested credential data
 * carrying the COSE public key) and a deterministic per-credential PRF output.
 *
 * Node-only (`node:crypto`), like the rest of this `./testing` subpath. Shared
 * by wallet-sdk's own tests, integration_tests' suites and RN harness, and
 * dev-tests, so every fake passkey produces what a real one would rather than
 * random bytes the SDK and service correctly refuse.
 *
 * `rpId` and `origin` must match the wallet service's `WEBAUTHN_RP_ID` /
 * `WEBAUTHN_ORIGIN` for its assertions to verify there.
 */
import { createHash, createHmac, createSign, generateKeyPairSync, randomBytes, type KeyObject } from 'node:crypto';
import { assertPasskeyUserHandle, type PasskeyProvider, type PasskeyRegisterOptions } from '../providers/PasskeyProvider.js';

const b64u = (b: Uint8Array) => Buffer.from(b).toString('base64url');

function cborHead(major: number, n: number): Uint8Array {
  if (n < 24) return Uint8Array.of((major << 5) | n);
  if (n < 256) return Uint8Array.of((major << 5) | 24, n);
  return Uint8Array.of((major << 5) | 25, n >> 8, n & 0xff);
}
const cborText = (s: string) => {
  const b = new TextEncoder().encode(s);
  return Buffer.concat([cborHead(3, b.length), b]);
};
const cborBytes = (b: Uint8Array) => Buffer.concat([cborHead(2, b.length), b]);

/** A P-256 keypair and its COSE_Key (EC2 / P-256 / ES256: {1:2, 3:-7, -1:1, -2:x, -3:y}). */
export function makeP256CoseKey(): { privateKey: KeyObject; cose: Uint8Array } {
  const { publicKey, privateKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const jwk = publicKey.export({ format: 'jwk' });
  const x = Buffer.from(jwk.x!, 'base64url');
  const y = Buffer.from(jwk.y!, 'base64url');
  const cose = new Uint8Array(
    Buffer.concat([Buffer.from([0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20]), x, Buffer.from([0x22, 0x58, 0x20]), y])
  );
  return { privateKey, cose };
}

/** A "none"-format attestationObject attesting `credentialId` with `cose`. */
export function fakeAttestationObject(credentialId: Uint8Array, cose: Uint8Array = makeP256CoseKey().cose, rpId = 'localhost'): Uint8Array {
  const authData = Buffer.concat([
    createHash('sha256').update(rpId).digest(),
    Buffer.from([0x45]), // UP | UV | AT
    Buffer.from([0, 0, 0, 0]),
    Buffer.alloc(16),
    Buffer.from([credentialId.length >> 8, credentialId.length & 0xff]),
    Buffer.from(credentialId),
    Buffer.from(cose),
  ]);
  return new Uint8Array(
    Buffer.concat([cborHead(5, 3), cborText('fmt'), cborText('none'), cborText('attStmt'), cborHead(5, 0), cborText('authData'), cborBytes(authData)])
  );
}

interface Credential {
  id: Uint8Array;
  privateKey: KeyObject;
  cose: Uint8Array;
  counter: number;
  prfSeed: Buffer;
  /** WebAuthn user handle (`user.id`): the caller's, or 16 random bytes as a real provider picks. */
  userHandle: Uint8Array;
}

export interface FakeAuthenticatorOptions {
  rpId?: string;
  origin?: string;
  /** Return PRF output at all (false: an authenticator without the PRF extension). */
  prf?: boolean;
  /** Return PRF output from register() (false: only from assert(), like some security keys). */
  prfOnRegister?: boolean;
}

/**
 * Holds any number of credentials, all discoverable. `assert()` without a
 * credential ID answers with `discoverable` (set it to model "the synced
 * passkey the platform offers"), else the last registered one. Every
 * assertion returns the credential's user handle, as a real authenticator
 * does for a discoverable credential: the one `register()` was given, or a
 * random one.
 */
export class FakeAuthenticator implements PasskeyProvider {
  readonly rpId: string;
  readonly origin: string;
  prf: boolean;
  prfOnRegister: boolean;
  userVerified = true;
  discoverable: Uint8Array | undefined;
  readonly credentials: Credential[] = [];
  readonly calls: Array<{ op: 'register' | 'assert'; challenge: Uint8Array; credentialId?: Uint8Array; userHandle?: Uint8Array }> = [];

  constructor(opts: FakeAuthenticatorOptions = {}) {
    this.rpId = opts.rpId ?? 'localhost';
    this.origin = opts.origin ?? 'http://localhost:3000';
    this.prf = opts.prf ?? true;
    this.prfOnRegister = opts.prfOnRegister ?? true;
  }

  private find(id: Uint8Array): Credential | undefined {
    return this.credentials.find((c) => Buffer.from(c.id).equals(Buffer.from(id)));
  }

  /** The PRF output this authenticator returns for a credential (what a real one computes from its secret and the salt). */
  prfFor(id: Uint8Array): Uint8Array {
    const c = this.find(id);
    if (!c) throw new Error('unknown credential');
    return new Uint8Array(createHmac('sha256', c.prfSeed).update('card-protocol-passkey-prf-v1').digest());
  }

  coseFor(id: Uint8Array): Uint8Array {
    return this.find(id)!.cose;
  }

  /**
   * Models passkey sync (iCloud Keychain, Google Password Manager): `other`
   * gets credential `id` (default: the last registered one), the same key and
   * the same counter state, and offers it as its discoverable credential. A
   * new device's authenticator then answers a recovery's assertion for the
   * synced backup passkey, as a real synced passkey would (review 3: starting a
   * recovery needs that assertion).
   */
  syncTo(other: FakeAuthenticator, id?: Uint8Array): void {
    const cred = id ? this.find(id) : this.credentials.at(-1);
    if (!cred) throw new Error('syncTo: unknown credential');
    if (!other.find(cred.id)) other.credentials.push(cred);
    other.discoverable = cred.id;
  }

  /**
   * A forged credential for adversarial tests: it claims credential id `id`
   * (another authenticator's, which is public) but signs with a key of its
   * own, so a verifier holding the real public key must refuse it.
   */
  impersonate(id: Uint8Array): void {
    const { privateKey, cose } = makeP256CoseKey();
    this.credentials.push({ id: new Uint8Array(id), privateKey, cose, counter: 1000, prfSeed: randomBytes(32), userHandle: new Uint8Array(randomBytes(16)) });
  }

  /** The user handle a credential was created with. */
  userHandleFor(id: Uint8Array): Uint8Array {
    const c = this.find(id);
    if (!c) throw new Error('unknown credential');
    return new Uint8Array(c.userHandle);
  }

  async register(challenge: Uint8Array, options?: PasskeyRegisterOptions) {
    if (options?.userHandle !== undefined) assertPasskeyUserHandle(options.userHandle);
    const userHandle = options?.userHandle ? new Uint8Array(options.userHandle) : new Uint8Array(randomBytes(16));
    this.calls.push({ op: 'register', challenge, ...(options?.userHandle ? { userHandle: new Uint8Array(userHandle) } : {}) });
    const { privateKey, cose } = makeP256CoseKey();
    const cred: Credential = { id: new Uint8Array(randomBytes(16)), privateKey, cose, counter: 0, prfSeed: randomBytes(32), userHandle };
    this.credentials.push(cred);
    const clientDataJSON = new TextEncoder().encode(
      JSON.stringify({ type: 'webauthn.create', challenge: b64u(challenge), origin: this.origin, crossOrigin: false })
    );
    return {
      credentialId: cred.id,
      attestationObject: fakeAttestationObject(cred.id, cose, this.rpId),
      clientDataJSON,
      ...(this.prf && this.prfOnRegister ? { prfOutput: this.prfFor(cred.id) } : {}),
    };
  }

  async assert(challenge: Uint8Array, credentialId?: Uint8Array) {
    this.calls.push({ op: 'assert', challenge, ...(credentialId ? { credentialId } : {}) });
    const fallback = this.discoverable ?? this.credentials.at(-1)?.id;
    const cred = credentialId ? this.find(credentialId) : fallback && this.find(fallback);
    if (!cred) throw new Error('NotAllowedError: no such credential on this authenticator');
    cred.counter += 1;
    const clientDataJSON = Buffer.from(
      JSON.stringify({ type: 'webauthn.get', challenge: b64u(challenge), origin: this.origin, crossOrigin: false })
    );
    const authData = Buffer.alloc(37);
    createHash('sha256').update(this.rpId).digest().copy(authData, 0);
    authData[32] = this.userVerified ? 0x05 : 0x01;
    authData.writeUInt32BE(cred.counter, 33);
    const signature = createSign('sha256')
      .update(Buffer.concat([authData, createHash('sha256').update(clientDataJSON).digest()]))
      .sign(cred.privateKey);
    return {
      credentialId: cred.id,
      authenticatorData: new Uint8Array(authData),
      clientDataJSON: new Uint8Array(clientDataJSON),
      signature: new Uint8Array(signature),
      userHandle: new Uint8Array(cred.userHandle),
      ...(this.prf ? { prfOutput: this.prfFor(cred.id) } : {}),
    };
  }
}
