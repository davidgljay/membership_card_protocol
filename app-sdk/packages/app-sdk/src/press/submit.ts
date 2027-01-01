// Writes to a press through the oblivious transport (OHTTP in alpha): the same destination descriptor and `request` call every other press-facing sensitive
// call of this package uses (`providers/ObliviousProtocolTransport.ts`). Structured results only: a refusal is `{ ok: false, code }`, never a thrown message
// and never a sentence for a person. No Node API (no Buffer): this runs in browsers and under Hermes.
import type { ObliviousProtocolTransport } from '../providers/ObliviousProtocolTransport.js';
import type { Certificate, HeadAttestation } from './interfaces.js';

export interface PressSubmitOptions { transport: ObliviousProtocolTransport; pressBaseUrl: string }
export type PressWriteResult =
  | { ok: true; certificate: Certificate; attestation: HeadAttestation }
  | { ok: false; code: string; status: number };

async function postJson(path: string, body: unknown, o: PressSubmitOptions): Promise<PressWriteResult> {
  let status: number, parsed: { ok?: boolean; code?: unknown; certificate?: Certificate; attestation?: HeadAttestation } | null;
  try {
    const res = await o.transport.request({ kind: 'press', baseUrl: o.pressBaseUrl }, {
      method: 'POST', path, headers: { 'content-type': 'application/json' }, body: new TextEncoder().encode(JSON.stringify(body)),
    });
    status = res.status;
    try { parsed = JSON.parse(new TextDecoder().decode(res.body)); } catch { parsed = null; }
  } catch { return { ok: false, code: 'PRESS_UNREACHABLE', status: 0 }; }
  if (status >= 200 && status < 300 && parsed?.ok === true && parsed.certificate && parsed.attestation) return { ok: true, certificate: parsed.certificate, attestation: parsed.attestation };
  return { ok: false, code: typeof parsed?.code === 'string' ? parsed.code : 'PRESS_ERROR', status };
}

/** `POST /v1/update` with a version 0 request (press-core `buildCardCreation`): the press answers with the certificate of the new card. */
export const submitCardCreation = (request: unknown, o: PressSubmitOptions): Promise<PressWriteResult> => postJson('/v1/update', request, o);

/** `POST /v1/subcard/register` with a signed registration request (press-core `buildSubcardRegistration`, `subcard-register`, document version 2). */
export const submitSubcardRegistration = (request: unknown, o: PressSubmitOptions): Promise<PressWriteResult> => postJson('/v1/subcard/register', request, o);
