import type { ObliviousProtocolTransport, RegisterSubCardFn, SignedSubCardDocument } from '@membership-card-protocol/app-sdk';

/**
 * The OLD press's sub-card registration (`POST /api/sub-card/register`, `{ sub_card_document, holder_signature }`), used by the login world only.
 * buildLoginWorld builds its whole world (DNS registration, domain binding, active_subcards directory, device sub-card, verifier chain view) on the legacy
 * stack's press and chain, so the server sub-card must be registered there too; app-sdk's `createPressSubCardRegistrar` now speaks the new
 * `/v1/subcard/register` route only, which the legacy press does not serve.
 */
export function createLegacyPressSubCardRegistrar(options: { transport: ObliviousProtocolTransport; pressBaseUrl: string }): RegisterSubCardFn {
  return async (document: SignedSubCardDocument) => {
    const { holder_signature, ...sub_card_document } = document;
    try {
      const response = await options.transport.request({ kind: 'press', baseUrl: options.pressBaseUrl }, {
        method: 'POST', path: '/api/sub-card/register', headers: { 'content-type': 'application/json' },
        body: new TextEncoder().encode(JSON.stringify({ sub_card_document, holder_signature })),
      });
      return { registered: response.status >= 200 && response.status < 300 };
    } catch {
      return { registered: false };
    }
  };
}
