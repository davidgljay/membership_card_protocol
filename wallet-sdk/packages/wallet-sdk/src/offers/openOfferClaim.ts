import type { Certificate, HeadAttestation, ObliviousProtocolTransport } from '@membership-card-protocol/app-sdk';

/** What the press signs for the claimant and the issuer: the offer, the card and the number of the claim (design 2.7 step 14; press-core `ClaimReceipt`). */
export interface ClaimReceiptWire { net: string; offer_id: string; card_obj: string; claim_no: number; signature: string }

export type SubmitOpenOfferClaimResult =
  | { ok: true; certificate: Certificate; attestation: HeadAttestation; receipt?: ClaimReceiptWire; revalidated?: boolean }
  | { ok: false; code: string; status: number };

/**
 * `POST /v1/offer/claim` (design 2.12, press-core `ClaimRequest`: the version 0 card and the new card key's signature) on the offer's press, through the
 * oblivious transport, so the press never sees the device's address (`open_offer_acceptance_new_wallet.md` Phase 3). The same route table serves the
 * press and this client. A claim is idempotent at the press: the identical signed request gets the stored answer and uses no second place, so a lost
 * answer is retried by sending the same `claim` again while it is valid (5 minutes).
 *
 * Structured results only: a refusal is `{ ok: false, code, status }` with the press's code (`OFFER_FULL`, `OFFER_EXPIRED`, `OFFER_REVOKED`,
 * `OFFER_EPOCH_STALE`, `OFFER_FROZEN`, `OFFER_LINK_STALE`, `SCID_IN_USE`, `RATE_LIMITED`, ...); a press that cannot be reached is `PRESS_UNREACHABLE`.
 */
export async function submitOpenOfferClaim(
  transport: ObliviousProtocolTransport,
  press: { baseUrl: string },
  claim: unknown
): Promise<SubmitOpenOfferClaimResult> {
  let status: number;
  let parsed: { ok?: boolean; code?: unknown; certificate?: Certificate; attestation?: HeadAttestation; receipt?: ClaimReceiptWire; revalidated?: boolean } | null;
  try {
    const res = await transport.request(
      { kind: 'press', baseUrl: press.baseUrl },
      { method: 'POST', path: '/v1/offer/claim', headers: { 'content-type': 'application/json' }, body: new TextEncoder().encode(JSON.stringify(claim)) }
    );
    status = res.status;
    try {
      parsed = JSON.parse(new TextDecoder().decode(res.body));
    } catch {
      parsed = null;
    }
  } catch {
    return { ok: false, code: 'PRESS_UNREACHABLE', status: 0 };
  }
  if (status >= 200 && status < 300 && parsed?.ok === true && parsed.certificate && parsed.attestation) {
    return {
      ok: true, certificate: parsed.certificate, attestation: parsed.attestation,
      ...(parsed.receipt ? { receipt: parsed.receipt } : {}), ...(parsed.revalidated === true ? { revalidated: true } : {}),
    };
  }
  return { ok: false, code: typeof parsed?.code === 'string' ? parsed.code : 'PRESS_ERROR', status };
}
