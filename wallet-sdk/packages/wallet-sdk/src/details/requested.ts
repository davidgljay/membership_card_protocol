import {
  buildMessagePayload,
  signMessageEnvelope,
  attachHolderDetails,
  fanOutMessageToSubCards,
  type EnvelopeSigner,
  type MessageEnvelope,
  type RoutingEnvelope,
  type SubCardRecipient,
} from '@membership-card-protocol/app-sdk';
import { buildHolderDetailsAttachment } from './attachment.js';
import type { DetailsProfile } from './profile.js';

/**
 * Admin details requests (`holder_details.md §3`; `card_protocol_spec.md §4`
 * steps 6 and 11). Requests are declared only on the policy card, as
 * `details_requests`, and name fields and purposes, never values.
 */
export type DetailsRecipients = 'issuer' | 'members' | 'issuer_and_members';

export interface DetailsRequest {
  field: string;
  type?: string;
  purpose: string;
  recipients: DetailsRecipients;
  audience?: Record<string, unknown>;
}

const RECIPIENTS = new Set<string>(['issuer', 'members', 'issuer_and_members']);

/**
 * Reads `details_requests` from a policy snapshot (for example `CardFace.policy`
 * from `readCard`). Malformed entries are dropped rather than trusted; a
 * missing or non-array field is no requests. `x-` custom fields need a `type`.
 */
export function readDetailsRequests(policy: Record<string, unknown> | null | undefined): DetailsRequest[] {
  const raw = policy?.['details_requests'];
  if (!Array.isArray(raw)) return [];
  const out: DetailsRequest[] = [];
  for (const r of raw) {
    if (!r || typeof r !== 'object') continue;
    const e = r as Record<string, unknown>;
    if (typeof e['field'] !== 'string' || typeof e['purpose'] !== 'string' || typeof e['recipients'] !== 'string' || !RECIPIENTS.has(e['recipients'])) continue;
    if (e['field'].startsWith('x-') && typeof e['type'] !== 'string') continue;
    out.push({
      field: e['field'],
      purpose: e['purpose'],
      recipients: e['recipients'] as DetailsRecipients,
      ...(typeof e['type'] === 'string' ? { type: e['type'] } : {}),
      ...(e['audience'] && typeof e['audience'] === 'object' ? { audience: e['audience'] as Record<string, unknown> } : {}),
    });
  }
  return out;
}

/** Requested field names whose `recipients` include the issuer. */
export function requestsForIssuer(requests: readonly DetailsRequest[]): DetailsRequest[] {
  return requests.filter((r) => r.recipients === 'issuer' || r.recipients === 'issuer_and_members');
}

/**
 * Which profile fields go to the issuer: requested for the issuer, present in
 * the profile, and CHOSEN by the holder. With `chosenFields` (the share sheet's
 * result) exactly those requested fields are used; without it, only fields the
 * holder saved as `share_default: "on"`. A field scoped to an `audience` is
 * included by default only if `audienceSatisfied` says the issuer meets it.
 */
export async function fieldsForIssuer(options: {
  requests: readonly DetailsRequest[];
  profile: DetailsProfile;
  chosenFields?: readonly string[];
  audienceSatisfied?: (predicate: Record<string, unknown>) => boolean | Promise<boolean>;
}): Promise<string[]> {
  const out: string[] = [];
  for (const req of requestsForIssuer(options.requests)) {
    const f = options.profile.fields[req.field];
    if (!f) continue;
    if (options.chosenFields) {
      if (options.chosenFields.includes(req.field)) out.push(req.field);
      continue;
    }
    if (f.share_default !== 'on') continue;
    if (f.audience && !(options.audienceSatisfied && (await options.audienceSatisfied(f.audience)))) continue;
    out.push(req.field);
  }
  return [...new Set(out)];
}

export type RequestedDetailsOutcome =
  | { sent: true; envelope: MessageEnvelope; fields: string[] }
  | { sent: false; reason: 'no_requested_fields_chosen' };

/**
 * The post-issuance `holder_details` message (`messaging_protocol.md §25`,
 * reason `requested_at_setup`): sent from the NEW card's device sub-card to the
 * issuer card, once the card is registered and its SCIP received. It carries
 * only fields the policy requested for the issuer and the holder chose.
 *
 * It never goes to the press: `issuerCard` is the only recipient, and the call
 * refuses if it equals `pressCard`. Values never travel in `card_offer_accepted`,
 * the countersigned offer or an `OpenOfferClaimSubmission`, because those reach
 * the press.
 */
export async function sendRequestedDetailsToIssuer(options: {
  policy: Record<string, unknown> | null | undefined;
  profile: DetailsProfile;
  /** The new card's pointer (the sender). */
  ownCard: string;
  /** `issuer_card` from the issued card. */
  issuerCard: string;
  /** If known, the press's card: used only to refuse a mistaken recipient. */
  pressCard?: string;
  signer: EnvelopeSigner;
  protocolVersion: string;
  chosenFields?: readonly string[];
  audienceSatisfied?: (predicate: Record<string, unknown>) => boolean | Promise<boolean>;
  resolveRecipients: (card: string) => Promise<SubCardRecipient[]>;
  send: (envelopes: RoutingEnvelope[]) => Promise<void>;
}): Promise<RequestedDetailsOutcome> {
  if (options.pressCard && options.issuerCard.toLowerCase().replace(/^0x/, '') === options.pressCard.toLowerCase().replace(/^0x/, '')) {
    throw new Error('sendRequestedDetailsToIssuer: holder details are never sent to the press');
  }
  const fields = await fieldsForIssuer({
    requests: readDetailsRequests(options.policy),
    profile: options.profile,
    ...(options.chosenFields ? { chosenFields: options.chosenFields } : {}),
    ...(options.audienceSatisfied ? { audienceSatisfied: options.audienceSatisfied } : {}),
  });
  if (fields.length === 0) return { sent: false, reason: 'no_requested_fields_chosen' };

  const payload = buildMessagePayload({
    type: 'holder_details',
    content: { reason: 'requested_at_setup' },
    recipients: [options.issuerCard],
    senders: [options.ownCard],
    protocolVersion: options.protocolVersion,
  });
  const envelope = await signMessageEnvelope(payload, [options.signer]);
  const attachment = await buildHolderDetailsAttachment({ payload, profile: options.profile, chosenFields: fields, signer: options.signer });
  const withDetails = attachHolderDetails(envelope, attachment);

  const recipients = await options.resolveRecipients(options.issuerCard);
  await options.send(fanOutMessageToSubCards(options.issuerCard, withDetails, recipients));
  return { sent: true, envelope: withDetails, fields };
}
