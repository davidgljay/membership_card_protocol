/**
 * Shared fakes for the multi-device tests (Step 1.10): in-memory storage and
 * secure-key providers, a wallet app card, a sub-card registry and a card
 * verifier that trusts the device sub-card's self-request. The same shapes as
 * the per-file fakes in `test/wallet/setupWallet.test.ts`.
 */
import { vi } from 'vitest';
import {
  keccak256,
  mlDsa44GenerateKeypair,
  mlDsa44Sign,
  createCardVerifier,
} from '@membership-card-protocol/app-sdk';
import type {
  StorageProvider,
  SecureKeyProvider,
  WalletAppCardIdentity,
  RegisterSubCardFn,
  SignedSubCardDocument,
  IpfsProvider,
  RpcProvider,
  CardVerifier,
  ObliviousProtocolTransport,
  RequestOptions,
} from '@membership-card-protocol/app-sdk';

export function makeStorage(): StorageProvider & { store: Map<string, Uint8Array> } {
  const store = new Map<string, Uint8Array>();
  return {
    store,
    get: async (key: string) => store.get(key),
    set: async (key: string, value: Uint8Array) => {
      store.set(key, value.slice());
    },
    delete: async (key: string) => {
      store.delete(key);
    },
  };
}

export function makeSecureKeyProvider(): SecureKeyProvider & { keys: Map<string, { publicKey: Uint8Array; secretKey: Uint8Array }> } {
  const keys = new Map<string, { publicKey: Uint8Array; secretKey: Uint8Array }>();
  return {
    keys,
    generateKey: vi.fn(async (keyId: string) => {
      const kp = mlDsa44GenerateKeypair();
      keys.set(keyId, kp);
      return kp.publicKey;
    }),
    sign: vi.fn(async (keyId: string, message: Uint8Array) => {
      const kp = keys.get(keyId);
      if (!kp) throw new Error(`no key for keyId ${keyId}`);
      return mlDsa44Sign(kp.secretKey, message);
    }),
    getPublicKey: vi.fn(async (keyId: string) => keys.get(keyId)?.publicKey),
    delete: vi.fn(async (keyId: string) => {
      keys.delete(keyId);
    }),
  };
}

export function makeWalletAppCard(): WalletAppCardIdentity {
  const kp = mlDsa44GenerateKeypair();
  return { cardPointer: keccak256(kp.publicKey), publicKey: kp.publicKey, sign: (m: Uint8Array) => mlDsa44Sign(kp.secretKey, m) };
}

export function makeRegisterSubCard(): { fn: RegisterSubCardFn; documents: SignedSubCardDocument[] } {
  const documents: SignedSubCardDocument[] = [];
  const fn: RegisterSubCardFn = vi.fn(async (doc: SignedSubCardDocument) => {
    documents.push(doc);
    return { registered: true };
  });
  return { fn, documents };
}

const ROOT = 'ff'.repeat(32);

export function makeTrustingCardVerifier(): CardVerifier {
  const ipfs: IpfsProvider = {
    fetch: async () => {
      throw new Error('not used');
    },
  };
  const rpc: RpcProvider = {
    getCardEntry: async () => ({ log_head_cid: 'cid', policy_address: 'policy', last_press_address: 'press', forward_to: null, exists: true }),
    isPolicyAuthorizer: async () => true,
    getPressAuthorization: async () => null,
    getSubCardEntry: async () => null,
    getCardEventLog: async () => [],
    getEasAnnotations: async () => {
      throw new Error('not used');
    },
  };
  return createCardVerifier({
    rpc,
    ipfs,
    appCertificationRoot: ROOT,
    loginServiceCertificationRoot: '5e'.repeat(32),
    trustedRoots: [ROOT],
    fetchAnnotations: false,
  });
}

/** Every request body a transport carried, decoded, for "the service never sees X" checks. */
export interface RecordedRequest {
  method: string;
  path: string;
  headers: Record<string, string>;
  bodyText: string;
}

/** Wraps a transport and records every request (bodies as text) and every response body. */
export function recording(inner: ObliviousProtocolTransport): ObliviousProtocolTransport & {
  requests: RecordedRequest[];
  responses: string[];
} {
  const requests: RecordedRequest[] = [];
  const responses: string[] = [];
  return {
    requests,
    responses,
    async request(dest, options: RequestOptions) {
      requests.push({
        method: options.method ?? 'GET',
        path: options.path ?? '',
        headers: { ...(options.headers ?? {}) },
        bodyText: options.body ? new TextDecoder().decode(options.body) : '',
      });
      const res = await inner.request(dest, options);
      responses.push(res.body ? new TextDecoder().decode(res.body) : '');
      return res;
    },
  };
}

/** Byte-sequence search in recorded text: raw base64url, standard base64 and hex forms of `secret`. */
export function forms(secret: Uint8Array): string[] {
  const b = Buffer.from(secret);
  return [b.toString('base64url'), b.toString('base64').replace(/=+$/, ''), b.toString('hex')];
}

export function textContainsSecret(text: string, secret: Uint8Array): boolean {
  return forms(secret).some((f) => f.length >= 16 && text.includes(f));
}
