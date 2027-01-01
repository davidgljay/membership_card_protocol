// SPDX-License-Identifier: Apache-2.0
// Schemas of the signed and encrypted objects (PCF 4.8) and the other signed objects of 4.0 / 4.4 / 6.3.
import { arr, b64u, bool, date, hex32, int, lit, nullable, obj, oneOfLit, opt, re, str, zeros, any, type S, oneOf } from './schema.js';

const SCID = re(/^[A-Za-z0-9]{1,128}$/);               // identifier text, never prose
const VERSION_ID = re(/^[0-9]{1,6}-[A-Za-z0-9]{1,128}$/); // did:webvh versionId
const MULTIHASH = re(/^[1-9A-HJ-NP-Za-km-z]{40,60}$/);    // did:webvh multihash text (library form, no multibase prefix)
const NET = re(/^[A-Za-z0-9._-]{1,64}$/);
const partyRef = obj({ card: hex32, scid: SCID });
export const kv = { SCID, VERSION_ID, MULTIHASH, NET };

export const registryEntrySchema: S = obj({
  kind: oneOfLit('card', 'subcard', 'offer', 'deletion', 'envelope-deletion'),
  net: NET, obj: hex32, version: int(0), blob: hex32, did_log: hex32, prev: hex32,
});

export const didDocumentSchema: S = obj({
  '@context': arr(str(), 2),
  id: re(/^did:webvh:[A-Za-z0-9]+:[A-Za-z0-9.:-]+$/, 256),
  verificationMethod: arr(obj({ id: re(/^#(sig|kem)-[0-9]+$/, 16), type: lit('Multikey'), controller: str(256), publicKeyMultibase: re(/^u[A-Za-z0-9_-]+$/, 2200) }), 2),
  authentication: arr(re(/^#sig-[0-9]+$/, 16), 1), assertionMethod: arr(re(/^#sig-[0-9]+$/, 16), 1), keyAgreement: arr(re(/^#kem-[0-9]+$/, 16), 1),
  service: arr(obj({ id: lit('#card'), type: lit('McardCard'), serviceEndpoint: str(256) }), 1),
  recoveryReceivingKeyHash: hex32,
  alsoKnownAs: opt(arr(str(256), 8)), // present only after a portable move (did:webvh requires it); SPEC-QUESTIONS Q-alsoknownas
});

const termsBase = { net: NET, scid: SCID, policy: obj({ scid: SCID, version: int(0) }), issuer: obj({ scid: SCID }), subcard_epoch: int(0), content_commit: hex32 };
const sigRef = obj({ key_ref: VERSION_ID, sig: b64u() });
export const issuanceBlockSchema: S = oneOf(
  obj({ form: lit('direct'), terms: obj(termsBase), issuer_signature: sigRef, holder_signature: sigRef }),
  obj({ form: lit('offer'), terms: obj({ ...termsBase, offer_id: hex32 }), offer_core: any, holder_signature: sigRef }),
);

export const successorSchema: S = obj({
  v: lit(1), kind: lit('successor'), net: NET, old_card: hex32, new_card: hex32, old_version: int(0), key_ref: VERSION_ID,
  signer: oneOfLit('issuer', 'issuer_recovery', 'policy_party', 'policy_party_recovery'),
  recovery_public_key: opt(b64u()), signature: b64u(),
});

export const proofPartSchema: S = obj({
  v: lit(1), net: NET, scid: SCID, version: int(0), prev: hex32,
  policy: obj({ scid: SCID, version: int(0) }), issuer: obj({ scid: SCID }),
  valid_until: nullable(date),
  revoked: bool, revoked_at: nullable(date), revoked_at_original: nullable(date), revocation_code: nullable(int(800, 999)),
  subcard_epoch: int(0),
  recovery_commitment: nullable(MULTIHASH), recovery_receiving_key: nullable(b64u()),
  rotation_kind: oneOfLit('routine', 'compromised', 'recovery'), compromised_since: nullable(date),
  successor: nullable(successorSchema), replaces: nullable(hex32),
  update_code: int(100, 999),
  key_possession: arr(obj({ role: oneOfLit('sig', 'update'), key_hash: hex32, signature: b64u() }), 4),
  issuance_block: issuanceBlockSchema,
  ancestors: arr(obj({ card: hex32, scid: SCID, version: int(0), blob: hex32, key: b64u(32) }), 64),
  content_commit: hex32, content_ct_hash: hex32,
  updater_ref: obj({ card: hex32, key_ref: VERSION_ID, signer: oneOfLit('current', 'recovery'), recovery_public_key: opt(b64u()) }),
  updater_signature: b64u(),
  issuer_signature: nullable(sigRef),
  padding: zeros,
});

export const contentPartSchema: S = obj({
  v: lit(1), net: NET, scid: SCID, version: int(0), salt: b64u(16),
  fields: any, authors: any, notes: arr(obj({ id: str(128), author: hex32, text: str(65536) })),
  padding: zeros,
});

export const updateHeaderSchema: S = obj({
  v: lit(1), net: NET, kind: lit('update'), entry_digest: hex32, updater: hex32, key_ref: VERSION_ID,
  signer: oneOfLit('current', 'recovery'), recovery_public_key: opt(b64u()),
  update_kind: int(100, 999), expires_at: date, fetch_pub_hash: hex32, allow_list_hash: hex32,
});

export const fetchProofSchema: S = obj({
  v: lit(1), kind: lit('fetch'), net: NET, press: str(128), card: hex32, purpose: oneOfLit('blob', 'status'), time: date, nonce: nullable(b64u()),
});

export const keyPossessionSchema: S = obj({ v: lit(1), kind: lit('key-possession'), net: NET, card: hex32, version: int(0), role: oneOfLit('sig', 'update'), key_hash: hex32 });

export const headerChallengeSchema: S = obj({
  v: lit(1), kind: lit('header-challenge'), net: NET, card: hex32, requester: hex32, press: str(128), nonce: b64u(), time: date,
  signer: oneOfLit('current', 'recovery'), recovery_public_key: opt(b64u()),
});
export const recoveryHoldSchema: S = obj({
  v: lit(1), kind: lit('recovery-hold'), net: NET, card: hex32, version: int(0), order_id: hex32, signed_at: date, expires_at: date, recovery_public_key: b64u(), signature: b64u(),
});
export const issuedAckSchema: S = obj({
  v: lit(1), kind: lit('issued-ack'), net: NET, issuer: hex32, up_to_seq: int(0), signed_at: date, signer: lit('recovery'), recovery_public_key: b64u(), signature: b64u(),
});
export const issuedCardItemSchema: S = obj({ v: lit(1), kind: lit('issued-card'), net: NET, seq: int(0), sealed: b64u() });

export const policyPartiesSchema: S = obj({
  key_recipients: arr(partyRef, 64),
  parties: obj({
    issuers: arr(partyRef, 64), revokers: oneOf(lit('all_under_policy'), arr(partyRef, 64)),
    updaters: nullable(arr(partyRef, 64)), link_signers: arr(partyRef, 64), new_cards_per_day: int(1, 100000),
  }),
});

export interface IssuedAck { v: 1; kind: 'issued-ack'; net: string; issuer: string; up_to_seq: number; signed_at: string; signer: 'recovery'; recovery_public_key: string; signature: string }
