// D25 test helpers: a primary card whose encrypted head names a policy, so
// handleSubCardRegister's step 6a (assertSubCardScope) can read the policy's
// subcard_capabilities the way it would on a live press.
import { vi } from 'vitest';
import { canonicalize } from '../../src/serialization.js';
import { aes256gcmEncrypt, deriveContentKey, toBase64url } from '../../src/functions/crypto.js';

export const PRIMARY_HEAD_CID = 'bafybeiprimaryhead';

/**
 * Returns a registry.getCardEntry and an ipfs.fetchFromIPFS that serve the
 * primary card (head under `holderPk`, naming `policyCid`) and the policy
 * snapshot. Any other CID falls through to `fallback`.
 */
export async function primaryCardWorld(
  holderPk: Uint8Array,
  policyCid: string,
  policy: Record<string, unknown>,
  fallback: (cid: string) => Promise<Uint8Array> = async () => new Uint8Array(0)
) {
  const head = await aes256gcmEncrypt(
    deriveContentKey(holderPk),
    canonicalize({ policy_id: policyCid, recipient_pubkey: toBase64url(holderPk), ancestry_pubkeys: [] })
  );
  return {
    getCardEntry: vi.fn().mockResolvedValue({
      exists: true,
      log_head_cid: new TextEncoder().encode(PRIMARY_HEAD_CID),
      policy_address: '0x' + '00'.repeat(32),
      last_press_address: '0x',
      forward_to: '0x',
    }),
    fetchFromIPFS: vi.fn().mockImplementation(async (cid: string) => {
      if (cid === PRIMARY_HEAD_CID) return head;
      if (cid === policyCid) return new TextEncoder().encode(JSON.stringify(policy));
      return fallback(cid);
    }),
  };
}
