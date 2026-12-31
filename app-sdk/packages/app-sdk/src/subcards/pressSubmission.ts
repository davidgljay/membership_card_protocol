import type { ObliviousProtocolTransport } from '../providers/ObliviousProtocolTransport.js';
import { submitSubcardRegistration, type PressWriteResult } from '../press/submit.js';
import type { RegisterSubCardRequestFn } from './types.js';

/**
 * Press submission for a registration request of the private card format (design 1.4): `POST /v1/subcard/register` with the signed
 * `subcard-register` request, whose `document` is the version 2 sub-card document (`sub`, `holder`, `app`, `sub_signature`, `app_signature`,
 * `holder_signature`) and whose `request_signature` is the holder's. Routed through `ObliviousProtocolTransport` like every other press-facing call.
 *
 * The request is built and signed elsewhere (press-core `buildSubcardRegistration`; the host passes it in): this module only sends it and returns a
 * structured result. The legacy `/sub-card/register` route of the old press and its `{ sub_card_document, holder_signature }` body are gone.
 */
export interface SubmitSubCardRegistrationOptions {
  transport: ObliviousProtocolTransport;
  /** The press to submit through. */
  pressBaseUrl: string;
}

/** The signed registration request as the press reads it. Opaque to this package: it is built by press-core and checked by the press. */
export interface SubCardRegisterRequestWire {
  v: 1; kind: 'subcard-register'; net: string; document: { v: 2; [member: string]: unknown }; primary: { scid: string; version: number };
  sealed_keys: { press: string; sealed: unknown }[]; expires_at: string; sent_at: string; request_signature: string;
}

export type SubCardRegistrationResult = PressWriteResult;

/** `POST /v1/subcard/register`. A refusal is `{ ok: false, code }` (the press's code, or `PRESS_UNREACHABLE`); nothing is thrown for it. */
export function submitSubCardRegistration(request: SubCardRegisterRequestWire, options: SubmitSubCardRegistrationOptions): Promise<SubCardRegistrationResult> {
  return submitSubcardRegistration(request, options);
}

/** The registrar a host hands to flows that register a sub-card: `{ registered, code? }`, the certificate on success. */
export function createPressSubCardRegistrar(options: SubmitSubCardRegistrationOptions): RegisterSubCardRequestFn {
  return async (request) => {
    const r = await submitSubCardRegistration(request as SubCardRegisterRequestWire, options);
    return r.ok ? { registered: true, certificate: r.certificate } : { registered: false, code: r.code };
  };
}
