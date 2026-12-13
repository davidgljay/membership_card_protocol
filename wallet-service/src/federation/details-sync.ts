/**
 * Details blob replication messages (specs/object_specs/wallet.md §7.11).
 * Same shapes, signature and idempotency as keyring-sync.ts, with
 * details_blob_id in place of keyring_id.
 */

import { ml_dsa44 } from '@noble/post-quantum/ml-dsa.js';
import { canonicalize } from '../canonicalize.js';
import { verifyPeerWalletSignature } from '../auth/peer-wallet-signature.js';

export interface DetailsSyncPayload {
  details_blob_id: string;
  card_hash: string;
  encrypted_blob: string;
}

export interface DetailsDeletePayload {
  details_blob_id: string;
}

export interface SignedDetailsMessage {
  payload: DetailsSyncPayload;
  wallet_service_id: string;
  public_key: string;
  signature: string;
}

export interface SignedDetailsDeleteMessage {
  payload: DetailsDeletePayload;
  wallet_service_id: string;
  public_key: string;
  signature: string;
}

function build<P extends object>(payload: P, walletServiceId: string, sk: Uint8Array) {
  return {
    payload,
    wallet_service_id: walletServiceId,
    public_key: Buffer.from(ml_dsa44.getPublicKey(sk)).toString('base64url'),
    signature: Buffer.from(ml_dsa44.sign(canonicalize(payload), sk)).toString('base64url'),
  };
}

export function buildSignedDetailsMessage(
  payload: DetailsSyncPayload,
  walletServiceId: string,
  walletServicePrivateKey: Uint8Array
): SignedDetailsMessage {
  return build(payload, walletServiceId, walletServicePrivateKey);
}

export function buildSignedDetailsDeleteMessage(
  payload: DetailsDeletePayload,
  walletServiceId: string,
  walletServicePrivateKey: Uint8Array
): SignedDetailsDeleteMessage {
  return build(payload, walletServiceId, walletServicePrivateKey);
}

export function verifySignedDetailsMessage(message: SignedDetailsMessage | SignedDetailsDeleteMessage): boolean {
  return verifyPeerWalletSignature(
    canonicalize(message.payload),
    message.signature,
    message.public_key,
    message.wallet_service_id
  );
}

/**
 * Unlike keyring blobs (content-addressed, so a stray replica is harmless),
 * the "current" details blob for an account is whichever arrived last, so a
 * validly-signed message from a key that is not a configured peer must not be
 * able to displace it. Federation routes therefore also require the sender to
 * be in PEER_LIST.
 */
export function isConfiguredPeer(
  message: { wallet_service_id: string },
  peers: ReadonlyArray<{ wallet_service_id: string }>
): boolean {
  return peers.some((p) => p.wallet_service_id.toLowerCase() === message.wallet_service_id.toLowerCase());
}
