import type { ObliviousProtocolTransport, RegisterSubCardFn, SignedSubCardDocument } from '@membership-card-protocol/app-sdk';

/**
 * The OLD press's sub-card registration (`POST /api/sub-card/register`, `{ sub_card_document, holder_signature }`), kept here and only here.
 * `setupWallet` still registers the wallet's own device sub-card with the legacy document pipeline (`RegisterSubCardFn`, a `SignedSubCardDocument` of
 * the old format) against the legacy stack's press and chain; app-sdk's `createPressSubCardRegistrar` now speaks the new route only. The new press is
 * exercised by `registerDeviceSubCardOnPress` (privateIssue.ts), not by this.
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
