import { cardIdFromScid, type CardOpener, type PressDeps } from '@membership-card-protocol/app-sdk';

/**
 * What a screen needs to draw a card's face before (or instead of) a full
 * verification: its current fields, the policy it was issued under, and the
 * card that issued it, so the granter's face can be read the same way.
 *
 * **Not a verification (G11).** This opens the card's current version and its
 * policy; it checks no signature, chain or revocation. A card may be shown as
 * Verified only from a full verifier result. Use this to fill in the face
 * while the status is "checking", and for names, which never carry the
 * Verified mark.
 *
 * Step 6.2: the card is named by its card id (the hash of its DID
 * identifier), never by a public key, and is read through the press and
 * verifier client interfaces: the content key comes from `ContentKeySource`,
 * the blob from `BlobReader`, and `CardOpener` (supplied by the card-verifier)
 * opens it. Nothing here derives a key from a public key or fetches from a
 * gateway.
 */
export interface CardFace {
  /** Card id: the labelled hash of the DID identifier, lowercase hex. */
  card: string;
  /** The card's current fields. */
  fields: Record<string, unknown>;
  /** The policy card's fields, or null when the card names none or its key is not held or it will not open. */
  policy: Record<string, unknown> | null;
  /** Card id of the card that issued this one, or null for a root. */
  issuerCard: string | null;
}

/** Codes only. `CARD_UNREADABLE` carries the opener's own code in `detail` (the latest version will not open: do not rely on it). */
export type ReadCardResult =
  | { ok: true; face: CardFace }
  | { ok: false; code: 'KEY_MISSING' | 'CARD_UNREADABLE'; detail?: string };

export type ReadCardDeps = Pick<PressDeps, 'registry' | 'blobs' | 'keys'> & { opener: CardOpener };

/** Reads a card's face from its card id. */
export async function readCard(card: string, deps: ReadCardDeps): Promise<ReadCardResult> {
  const key = await deps.keys.keyFor(card);
  if (!key) return { ok: false, code: 'KEY_MISSING' };
  const rd = { registry: deps.registry, blobs: deps.blobs };
  const opened = await deps.opener.open({ card, key, deps: rd });
  if ('code' in opened) return { ok: false, code: 'CARD_UNREADABLE', detail: opened.code };

  let policy: Record<string, unknown> | null = null;
  if (opened.policy) {
    try {
      const pcard = cardIdFromScid(opened.policy.scid);
      const pkey = await deps.keys.keyFor(pcard);
      const p = pkey ? await deps.opener.open({ card: pcard, key: pkey, deps: rd }) : null;
      policy = p && !('code' in p) ? p.fields : null;
    } catch {
      policy = null;
    }
  }
  const issuerCard = opened.issuer ? cardIdFromScid(opened.issuer.scid) : null;
  return { ok: true, face: { card, fields: opened.fields, policy, issuerCard } };
}
