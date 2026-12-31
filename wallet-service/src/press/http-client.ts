// SPDX-License-Identifier: Apache-2.0
// The press over HTTP (plan 6.3, copy of `card-verifier/src/http-client.ts` with this package's structural types): `RegistryReader`, `BlobReader` and
// `PressClient` against the routes of `press-service/src/routes.ts`.
// Runtime-neutral (standard `fetch`, no Node API). The caller supplies `fetch`, so a deployment routes it through the OHTTP gateway or Tor;
// this class opens no connection of its own, adds no proxy and sends no identifier: only what the route needs.
// Structured results only: a refusal is `{ ok: false, code }`, a press that cannot be reached is `PRESS_UNREACHABLE`.
import type {
  BlobReader, EntryRecord, FetchProofWire, PressClient, RegistryReader, StatusResult, SubHeadRecord, PressFail, PressOk,
} from './interfaces.js';


export class PressHttpError extends Error { constructor(readonly code: string, readonly status: number) { super(code); } }
/** A parsed response body: the routes answer JSON objects (`{ ok, code, ... }`); a refusal carries `code`. */
type WireBody = { ok?: boolean; code?: string } & Record<string, unknown>;
export interface HttpPressOptions { baseUrl: string; fetch?: typeof fetch }

const b64u = (s: string) => { const bytes = new TextEncoder().encode(s); let bin = ''; for (const b of bytes) bin += String.fromCharCode(b); return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''); };

export class HttpPress implements RegistryReader, BlobReader, PressClient {
  private readonly base: string; private readonly f: typeof fetch;
  constructor(o: HttpPressOptions) { this.base = o.baseUrl.replace(/\/+$/, ''); this.f = o.fetch ?? ((...a) => fetch(...a)); }

  /** One request. Returns the parsed JSON body and the status; a network failure is `PRESS_UNREACHABLE` with status 0. */
  async send(verb: 'GET' | 'POST', path: string, o: { body?: unknown; headers?: Record<string, string> } = {}): Promise<{ status: number; body: WireBody | null }> {
    let res: Response;
    try {
      res = await this.f(this.base + path, { method: verb, headers: { accept: 'application/json', ...(o.body !== undefined ? { 'content-type': 'application/json' } : {}), ...(o.headers ?? {}) }, ...(o.body !== undefined ? { body: JSON.stringify(o.body) } : {}) });
    } catch { return { status: 0, body: { ok: false, code: 'PRESS_UNREACHABLE' } }; }
    let body: WireBody | null = null;
    try { const t = await res.text(); body = t ? (JSON.parse(t) as WireBody | null) : null; } catch { body = { ok: false, code: 'PRESS_BAD_RESPONSE' }; }
    return { status: res.status, body };
  }
  private async read<T>(path: string, query = ''): Promise<T | null> {
    const r = await this.send('GET', path + query);
    if (r.status === 404 && r.body?.code === 'NOT_FOUND') return null;
    if (r.status !== 200) throw new PressHttpError(String(r.body?.code ?? 'PRESS_ERROR'), r.status);
    return r.body as T;
  }
  private id = (s: string) => encodeURIComponent(s);

  // ---- RegistryReader ---------------------------------------------------------------------------------------------------------
  async status(req: { cards: { card: string; proof?: FetchProofWire }[] }): Promise<PressOk<{ results: StatusResult[] }> | PressFail> {
    if (req.cards.length === 0) return { ok: true, results: [] };
    // one combined request: the first card in the path, every card with its proof in one header list; a proof is never in the URL
    const r = await this.send('GET', `/v1/card/${this.id(req.cards[0]!.card)}/status`, { headers: { 'x-fetch-proofs': b64u(JSON.stringify(req.cards)) } });
    if (r.status === 200 && r.body?.ok === true) return r.body as never;
    return { ok: false, code: String(r.body?.code ?? 'PRESS_ERROR') };
  }
  async entry(card: string, version: number): Promise<EntryRecord | null> { return this.read<EntryRecord>(`/v1/card/${this.id(card)}/entry/${version}`); }
  async entries(obj: string, from = 0): Promise<EntryRecord[]> { return (await this.read<EntryRecord[]>(`/v1/obj/${this.id(obj)}/entries`, `?from=${from}`)) ?? []; }
  async subHead(obj: string): Promise<SubHeadRecord | null> {
    const r = await this.send('GET', `/v1/obj/${this.id(obj)}/head`);
    if (r.status === 404) return null;
    if (r.status !== 200) throw new PressHttpError(String(r.body?.code ?? 'PRESS_ERROR'), r.status);
    const b = r.body as unknown as SubHeadRecord;
    return { entry: b.entry, certificate: b.certificate, attestation: b.attestation };
  }
  async appList(): Promise<unknown | null> { const r = await this.read<{ list: unknown }>('/v1/app-list'); return r?.list ?? null; }

  // ---- BlobReader -------------------------------------------------------------------------------------------------------------
  async getBlob(req: { card: string; version?: number; proof: FetchProofWire }): ReturnType<BlobReader['getBlob']> {
    const r = await this.send('POST', `/v1/card/${this.id(req.card)}/blob`, { body: { ...(req.version !== undefined ? { version: req.version } : {}), proof: req.proof } });
    if (r.status === 200 && r.body?.ok === true) return r.body as never;
    return { ok: false, code: String(r.body?.code ?? 'PRESS_ERROR') };
  }
  async getDidLog(card: string, auth?: { scid: string } | { proof: FetchProofWire }) {
    const r = await this.send('POST', `/v1/card/${this.id(card)}/did`, { body: auth ?? {} });
    if (r.status === 404 && r.body?.code === 'NOT_FOUND') return null;
    if (r.status !== 200) throw new PressHttpError(String(r.body?.code ?? 'PRESS_ERROR'), r.status);
    return r.body;
  }

  // ---- PressClient ------------------------------------------------------------------------------------------------------------
  async reportNonCompliance(report: unknown): Promise<{ ok: boolean }> {
    const r = await this.send('POST', '/v1/reports/non-compliance', { body: { report } });
    return { ok: r.status === 200 && r.body?.ok === true };
  }

  // ---- public keys (not part of the three interfaces: a wallet seals to these) --------------------------------------------------
  publicKeys() { return this.read<{ press: string; net: string; cert: string; attest: string }>('/v1/press'); }
  sealingKeys() { return this.read<{ ok: true; set: unknown }>('/v1/press/sealing-keys'); }
}
