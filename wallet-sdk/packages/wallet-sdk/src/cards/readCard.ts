import { readCardFields, type ChainContext } from '@membership-card-protocol/verifier';

/**
 * What a screen needs to draw a card's face before (or instead of) a full
 * verification: its current fields, the policy it was issued under, and its
 * issuer's public key so the granter's face can be read the same way.
 *
 * **Not a verification (G11).** This decrypts the card's current head and
 * fetches its policy snapshot; it checks no signature, chain or revocation.
 * A card may be shown as Verified only from a full `CardVerifier.verifyCard`
 * result. Use this to fill in the face while the status is "checking", and
 * for names, which never carry the Verified mark.
 */
export interface CardFace {
  /** Registry address (keccak256 of the public key, unprefixed hex). */
  address: string;
  /** The card's current fields: genesis overlaid with its latest log entry. */
  fields: Record<string, unknown>;
  /** The plaintext policy snapshot at the card's `policy_id`, or null if it has none or it can't be fetched. */
  policy: Record<string, unknown> | null;
  /** `ancestry_pubkeys[0]`, the card that issued this one, or null for a root. */
  issuerPubkey: string | null;
}

/**
 * Reads a card's face from its public key (base64url). Returns null when the
 * card isn't registered or its head can't be decrypted with that key.
 */
export async function readCard(pubkeyB64: string, ctx: ChainContext): Promise<CardFace | null> {
  const read = await readCardFields(pubkeyB64, ctx);
  if (!read) return null;
  const { address, fields } = read;

  let policy: Record<string, unknown> | null = null;
  const policyId = fields['policy_id'];
  if (typeof policyId === 'string' && policyId !== '') {
    try {
      const parsed: unknown = JSON.parse(new TextDecoder().decode(await ctx.ipfs.fetch(policyId)));
      policy = parsed !== null && typeof parsed === 'object' && !Array.isArray(parsed) ? (parsed as Record<string, unknown>) : null;
    } catch {
      policy = null;
    }
  }

  const ancestry = fields['ancestry_pubkeys'];
  const issuerPubkey = Array.isArray(ancestry) && typeof ancestry[0] === 'string' ? ancestry[0] : null;

  return { address, fields, policy, issuerPubkey };
}
