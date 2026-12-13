import { vi } from 'vitest';
import {
  mlDsa44GenerateKeypair,
  mlDsa44Sign,
  keccak256,
  type EnvelopeSigner,
  type StorageProvider,
  type ObliviousProtocolTransport,
  type ObliviousResponse,
  type RequestOptions,
  type ObliviousDestination,
} from '@membership-card-protocol/app-sdk';
import type { DetailsProfile } from '../../src/details/profile.js';

export const keypair = mlDsa44GenerateKeypair();
export const signer: EnvelopeSigner = { publicKey: keypair.publicKey, sign: (m) => mlDsa44Sign(keypair.secretKey, m) };
export const OWN_CARD = keccak256(keypair.publicKey);
export const ISSUER = 'ab'.repeat(32);
export const PRESS = 'cd'.repeat(32);

export function memoryStorage(): StorageProvider & { store: Map<string, Uint8Array> } {
  const store = new Map<string, Uint8Array>();
  return { store, get: async (k) => store.get(k), set: async (k, v) => void store.set(k, v), delete: async (k) => void store.delete(k) };
}

export function profile(overrides: Partial<DetailsProfile['fields']> = {}): DetailsProfile {
  return {
    card: OWN_CARD,
    updated_at: '2026-12-13T00:00:00Z',
    fields: {
      display_name: { value: 'Ana', share_default: 'on' },
      unit: { value: '4B', share_default: 'on', audience: { chain_includes: 'building-policy' } },
      phone: { value: '+14155550100', share_default: 'ask' },
      note: { value: 'hi', share_default: 'off' },
      ...overrides,
    },
  };
}

export function json(status: number, body: unknown): ObliviousResponse {
  return { status, headers: {}, body: new TextEncoder().encode(JSON.stringify(body)) };
}
export const readBody = (o: RequestOptions): Record<string, unknown> => JSON.parse(new TextDecoder().decode(o.body!)) as Record<string, unknown>;

/** A wallet-service stand-in for the details and photo endpoints (wallet.md §7.11), holding ciphertext only. */
export function stubDetailsService() {
  const s = {
    details: new Map<string, { id: string; blob: string }>(),
    photos: new Map<string, string>(),
    seenAuth: [] as Array<string | undefined>,
    requests: [] as Array<{ method: string; path: string; body?: Record<string, unknown> }>,
    n: 0,
  };
  const transport: ObliviousProtocolTransport = {
    request: vi.fn(async (_d: ObliviousDestination, o: RequestOptions) => {
      const auth = o.headers?.['authorization'];
      s.requests.push({ method: o.method, path: o.path, ...(o.body ? { body: readBody(o) } : {}) });
      let m: RegExpMatchArray | null;
      if ((m = o.path.match(/^\/accounts\/([^/]+)\/details$/)) && o.method === 'PUT') {
        s.seenAuth.push(auth);
        const blob = readBody(o)['encrypted_details_blob'] as string;
        const id = keccak256(new Uint8Array(Buffer.from(blob, 'base64url')));
        s.details.set(m[1]!, { id, blob });
        return json(200, { details_blob_id: id });
      }
      if ((m = o.path.match(/^\/details\/([^/]+)$/)) && o.method === 'GET') {
        const d = s.details.get(m[1]!);
        return d ? json(200, { details_blob_id: d.id, encrypted_blob: d.blob }) : json(404, { error: 'none' });
      }
      if ((m = o.path.match(/^\/accounts\/([^/]+)\/photos$/)) && o.method === 'POST') {
        s.seenAuth.push(auth);
        s.n += 1;
        const id = `photo-${s.n}`;
        s.photos.set(id, readBody(o)['encrypted_blob'] as string);
        return json(200, { blob_id: id, url: `https://ws.example/photos/${id}` });
      }
      if ((m = o.path.match(/^\/accounts\/([^/]+)\/photos\/([^/]+)$/)) && o.method === 'DELETE') {
        s.seenAuth.push(auth);
        return s.photos.delete(m[2]!) ? { status: 204, headers: {}, body: new Uint8Array() } : json(404, { error: 'none' });
      }
      throw new Error(`stub: unhandled ${o.method} ${o.path}`);
    }),
  };
  return { transport, state: s };
}
