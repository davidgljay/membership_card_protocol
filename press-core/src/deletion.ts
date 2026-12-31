// SPDX-License-Identifier: Apache-2.0
// Deletion rules of PCF 6.1, 6.2 and 4.3 that need no storage.
import { FormatError } from './bytes.js';
import type { ContentPart } from './version.js';

export type Requester = 'holder' | 'issuer' | 'named_party';
export interface DeletionCheck {
  requester: Requester; holderCard: string; content: ContentPart; version: number; latestVersion: number;
  /** the policy's deletion_permissions says holders may delete; undefined = the policy does not say (default rule) */
  policyLetsHolderDelete?: boolean; frozen: boolean;
}
/** Every card id that wrote something in the content part. */
export function contentAuthors(c: ContentPart): Set<string> {
  const out = new Set<string>(Object.values((c.authors ?? {}) as Record<string, string>));
  for (const n of c.notes) out.add(n.author);
  return out;
}
/**
 * Test 113 and 104. The latest version is never deletable (DELETION_LATEST_VERSION). When the policy does not say: the issuer
 * can delete any version; the holder only a version with no field written by anyone else. No holder deletion during a freeze.
 * A revoked holder may still delete its own older content where the policy lets holders delete (the caller passes the revoked
 * holder as `holder`; revocation alone does not refuse it).
 */
export function checkDeletionOrder(c: DeletionCheck): void {
  if (c.version >= c.latestVersion) throw new FormatError('DELETION_LATEST_VERSION');
  if (c.requester === 'holder') {
    if (c.frozen) throw new FormatError('DELETION_FROZEN');
    if (c.policyLetsHolderDelete === false) throw new FormatError('DELETION_NOT_ALLOWED');
    for (const a of contentAuthors(c.content)) if (a !== c.holderCard) throw new FormatError('DELETION_NOT_ALLOWED', 'content written by another card');
  }
}
/** Envelope deletion (4.3): envelopes of the latest version are never deleted; a holder's order needs the issuer's agreement. */
export function checkEnvelopeDeletion(o: { requester: 'holder' | 'issuer'; versions: number[]; latestVersion: number; issuerAgreement: boolean }): void {
  if (o.versions.some((v) => v >= o.latestVersion)) throw new FormatError('DELETION_LATEST_VERSION');
  if (o.requester === 'holder' && !o.issuerAgreement) throw new FormatError('ISSUER_AGREEMENT_REQUIRED');
}
