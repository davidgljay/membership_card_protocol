import { canonicalize, mlDsa44Sign } from '@membership-card-protocol/app-sdk';
import { bytesToBase64Url } from '@membership-card-protocol/app-sdk';
import type { RegisterSubCardFn, SignedSubCardDocument } from '@membership-card-protocol/app-sdk';
import type { SubCardConsentData } from './consent.js';

/**
 * `subcards.md §Sub-Card Request Flow Step 4`: the holder's primary card
 * key countersigns the app-signed request → `holder_signature`, and the
 * completed `SubCardDocument` is submitted for registration.
 *
 * **Self-signing exception:** when the requesting app is the wallet
 * itself, this module is not used at all — `wallet/deviceSubCard.ts`'s
 * `registerDeviceSubCard` (§5.4) calls App SDK's `requestSubCard` +
 * self-authorizes the consent/countersign steps internally, per the
 * deviceSubCard collapse resolution.
 *
 * **Why `approvedCapabilities` cannot narrow the signed document below
 * what the app requested, even though `subcards.md §Capabilities` says
 * "the wallet may grant a subset of what was requested but never more":**
 * `app_signature` is computed by the requesting app over canonical RFC
 * 8785 JSON of the *entire* document, including `capabilities`, before the
 * wallet ever sees it (Step 4.1). `holder_signature` then covers that same
 * document plus `app_signature` itself — meaning both signatures are
 * defined over one fixed, immutable set of field values. If this function
 * silently rewrote `capabilities` to a narrower set before countersigning,
 * the resulting document's `app_signature` would fail to verify against
 * its own `capabilities` field (any verifier recomputes the canonical
 * bytes from the document as stored and checks the signature over
 * exactly that) — an invalid, undeliverable document. A wallet that wants
 * to grant fewer capabilities than requested cannot do so within this
 * document; the only sound options are (a) reject outright, or (b) ask
 * the app to submit a new request for the narrower set, which the app
 * then signs itself. This function enforces this structurally: it
 * requires `approvedCapabilities` to exactly match
 * `consentData.requestedCapabilities`, and returns `{ countersigned:
 * false }` — never a signature — otherwise.
 */

export interface ConsentDecision {
  approved: boolean;
  /** Must exactly equal `consentData.requestedCapabilities` for a countersignature to be produced — see this module's doc. */
  approvedCapabilities: string[];
}

export interface CountersignSubCardRequestOptions {
  consentData: SubCardConsentData;
  decision: ConsentDecision;
  /** The holder's primary card key. Caller-supplied, same shape as every other place in this package that needs it (`recovery.ts`'s `cancelRecovery`, `subCardDeregistration.ts`) — this package has no general "unlock the wallet's primary key" primitive. */
  primarySecretKey: Uint8Array;
  /** Stands in for the real press-submission flow (App SDK's `createPressSubCardRegistrar`), same injected-callback pattern as `deviceSubCard.ts`'s `registerDeviceSubCard`. */
  registerSubCard: RegisterSubCardFn;
  /**
   * The primary card's policy snapshot (D25; `wallet_sdk.md` §6.3 "Scope
   * limit"). The caller already reads it for the consent screen. When it
   * carries `subcard_capabilities`, a request for any capability outside it
   * is refused with `SUBCARD_SCOPE_EXCEEDED` before countersigning. Verifiers
   * and the press enforce the same limit (`card_verifier.md` §7.2 step 13a,
   * press `P-32`), so this is the wallet refusing early, not the only check.
   */
  primaryPolicy?: { subcard_capabilities?: unknown } | null;
}

export type CountersignSubCardRequestOutcome =
  | { countersigned: true; document: SignedSubCardDocument; registered: boolean }
  | { countersigned: false; reason: string; code?: 'SUBCARD_SCOPE_EXCEEDED' };

/**
 * D25 scope attenuation: the capabilities in `capabilities` that the primary
 * card's policy does not allow. Absent `subcard_capabilities` means no limit
 * (returns []); an empty list allows none.
 */
export function subcardScopeExcess(
  capabilities: readonly string[],
  primaryPolicy: { subcard_capabilities?: unknown } | null | undefined
): string[] {
  const limit = primaryPolicy?.subcard_capabilities;
  if (limit === undefined) return [];
  const allowed: unknown[] = Array.isArray(limit) ? limit : [];
  return capabilities.filter((capability) => !allowed.includes(capability));
}

export async function countersignSubCardRequest(
  options: CountersignSubCardRequestOptions
): Promise<CountersignSubCardRequestOutcome> {
  if (!options.decision.approved) {
    return { countersigned: false, reason: 'consent decision was not approved.' };
  }

  const requested = options.consentData.requestedCapabilities;
  const approved = options.decision.approvedCapabilities;
  const exactMatch = requested.length === approved.length && requested.every((capability) => approved.includes(capability));
  if (!exactMatch) {
    return {
      countersigned: false,
      reason:
        'approvedCapabilities must exactly match the requested set — narrowing capabilities would change the signed document and invalidate app_signature. Ask the app to submit a new request for the narrower set instead.',
    };
  }

  const excess = subcardScopeExcess(requested, options.primaryPolicy);
  if (excess.length > 0) {
    return {
      countersigned: false,
      code: 'SUBCARD_SCOPE_EXCEEDED',
      reason: `the primary card's policy does not allow sub-cards these capabilities: ${excess.join(', ')}.`,
    };
  }

  const request = options.consentData.validatedRequest.request;
  const holderSignature = mlDsa44Sign(options.primarySecretKey, canonicalize(request));
  const document: SignedSubCardDocument = { ...request, holder_signature: bytesToBase64Url(holderSignature) };

  const { registered } = await options.registerSubCard(document);
  return { countersigned: true, document, registered };
}
