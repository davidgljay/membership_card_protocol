import {
  assembleCardMessageEnvelope,
  attachHolderDetails,
  detailsAllowedFor,
  signHolderDetails,
  type BuildMessagePayloadOptions,
  type EnvelopeSigner,
  type EnvelopeWithDetails,
  type HolderDetailsAttachment,
  type MessagePayload,
  type MessageType,
} from '@membership-card-protocol/app-sdk';
import { selectFields, type DetailsProfile } from './profile.js';

/**
 * Building the attachment for an outgoing envelope (`holder_details.md §5`,
 * `protocol-objects.md §36`). The fields are exactly the ones the holder left
 * checked on the share sheet, taken from the card's profile; the attachment is
 * signed by the same sub-card key as the envelope and bound to its message ID.
 */

/** Whether `type` may carry details at all. Automated and low-signal types never do. */
export const canCarryDetails = detailsAllowedFor;

/**
 * Signs an attachment for `payload` from the profile's `chosenFields`. Returns
 * null when nothing is chosen (an attachment with no fields is omitted, not
 * sent empty). Throws for an automated message type, an unknown field name, or
 * a value the protocol rejects. `signer` must be the sub-card key that signs
 * (or signed) the envelope, never the primary key.
 */
export async function buildHolderDetailsAttachment(options: {
  payload: MessagePayload;
  profile: DetailsProfile;
  chosenFields: readonly string[];
  signer: EnvelopeSigner;
  sharedAt?: string;
}): Promise<HolderDetailsAttachment | null> {
  if (!detailsAllowedFor(options.payload.type)) {
    throw new Error(`buildHolderDetailsAttachment: "${options.payload.type}" messages must not carry holder details`);
  }
  const fields = selectFields(options.profile, options.chosenFields);
  return signHolderDetails({
    payload: options.payload,
    fields,
    signer: options.signer,
    ...(options.sharedAt ? { sharedAt: options.sharedAt } : {}),
  });
}

/**
 * Builds, signs and attaches in one step: the envelope for `message`, with the
 * holder's chosen details beside it. With no chosen fields the envelope carries
 * no attachment and is exactly what an ordinary send would produce.
 */
export async function assembleEnvelopeWithDetails<T extends MessageType>(options: {
  message: BuildMessagePayloadOptions<T>;
  signer: EnvelopeSigner;
  profile?: DetailsProfile;
  chosenFields?: readonly string[];
  sharedAt?: string;
}): Promise<EnvelopeWithDetails> {
  const envelope = await assembleCardMessageEnvelope(options.message, options.signer);
  if (!options.profile || !options.chosenFields || options.chosenFields.length === 0) return envelope;
  const attachment = await buildHolderDetailsAttachment({
    payload: envelope.payload,
    profile: options.profile,
    chosenFields: options.chosenFields,
    signer: options.signer,
    ...(options.sharedAt ? { sharedAt: options.sharedAt } : {}),
  });
  return attachHolderDetails(envelope, attachment);
}

// ─── Share sheet defaults (holder_details.md §4, §7) ────────────────────────

export interface ShareSheetEntry {
  field: string;
  /** Pre-checked? `on` fields inside their audience only; `ask` and `off` start unchecked. */
  checked: boolean;
  /** `ask` fields are highlighted. */
  highlight: boolean;
  /** True when the field has an audience that some recipient does not satisfy (or could not be verified): the holder may still check it, with a warning. */
  outsideAudience: boolean;
}

/**
 * The share sheet's starting state for one use. `audienceSatisfied` must judge
 * a predicate against every recipient's VERIFIED chain, true only if all
 * satisfy it; when it cannot tell, it must return false (the field is then
 * unchecked, never shared by default). One attachment goes to every recipient,
 * so one out-of-audience recipient drops the field for the whole group.
 */
export async function shareSheetDefaults(
  profile: DetailsProfile,
  audienceSatisfied: (predicate: Record<string, unknown>) => boolean | Promise<boolean>
): Promise<ShareSheetEntry[]> {
  const out: ShareSheetEntry[] = [];
  for (const [field, f] of Object.entries(profile.fields)) {
    const inAudience = f.audience ? await audienceSatisfied(f.audience) : true;
    out.push({
      field,
      checked: f.share_default === 'on' && inAudience,
      highlight: f.share_default === 'ask',
      outsideAudience: !inAudience,
    });
  }
  return out;
}
