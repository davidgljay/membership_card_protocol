import { decryptCardHead } from "../head.js";
import { keccak256, hkdfSha3256, aes256gcmDecrypt, bytesToBase64Url, base64UrlToBytes } from "../crypto.js";
import { CardProtocolError } from "../errors.js";
import type {
  RpcProvider,
  IpfsProvider,
  CardDocument,
  VerificationError,
  VerifierConfig,
  ChainLink,
} from "../types.js";

export type { ChainLink };

export interface Stage3Result {
  chain_reaches_trusted_root: boolean | "skipped";
  chain_card_addresses: string[];
  chain: ChainLink[];
  errors: VerificationError[];
}

export async function verifyStage3(
  startCardDoc: CardDocument,
  startCardAddress: string,
  rpc: RpcProvider,
  ipfs: IpfsProvider,
  config: Pick<VerifierConfig, "trustedRoots" | "maxChainDepth">,
  startCardPubkey?: Uint8Array
): Promise<Stage3Result> {
  const trustedRoots = config.trustedRoots ?? [];
  const maxDepth = config.maxChainDepth ?? 64;
  const errors: VerificationError[] = [];
  const chainAddresses: string[] = [startCardAddress];
  const chain: ChainLink[] = [
    {
      card_address: startCardAddress,
      public_key: startCardPubkey ? bytesToBase64Url(startCardPubkey) : "",
      card_content: startCardDoc,
    },
  ];

  let currentDoc = startCardDoc;
  let currentAddress = startCardAddress;

  // A card that is itself a trusted root reaches a trusted root, whatever its
  // own ancestry says (a root minted by an issuer still has ancestry_pubkeys).
  // Matches verifyCard's no-pubkey path, which only ever checked this.
  if (trustedRoots.includes(startCardAddress) || (await rpc.isPolicyAuthorizer(startCardAddress))) {
    return { chain_reaches_trusted_root: true, chain_card_addresses: chainAddresses, chain, errors };
  }

  for (let depth = 0; depth < maxDepth; depth++) {
    const ancestryPubkeys = currentDoc.ancestry_pubkeys;

    if (ancestryPubkeys.length === 0) {
      // Root base case: current card is (or should be) a trusted root
      const isRoot =
        trustedRoots.includes(currentAddress) ||
        (await rpc.isPolicyAuthorizer(currentAddress));
      return {
        chain_reaches_trusted_root: isRoot,
        chain_card_addresses: chainAddresses,
        chain,
        errors,
      };
    }

    // Check if the next address is already a trusted root before walking
    const nextPubkeyB64 = ancestryPubkeys[0];
    if (!nextPubkeyB64) break;
    const nextPubkeyBytes = new Uint8Array(base64UrlToBytes(nextPubkeyB64));
    const nextAddress = keccak256(nextPubkeyBytes);

    const isNextRoot =
      trustedRoots.includes(nextAddress) ||
      (await rpc.isPolicyAuthorizer(nextAddress));

    if (isNextRoot) {
      chainAddresses.push(nextAddress);
      // G1 (protocol-fixes.md): the root's revocation must reach Stage 4, so the
      // root joins `chain` too. A configured root that has no CardEntry (a bare
      // address in `trustedRoots`) has nothing to revoke and is left out.
      const rootEntry = await rpc.getCardEntry(nextAddress);
      if (rootEntry && rootEntry.exists) {
        const rootKey = hkdfSha3256(nextPubkeyBytes, "card-content-v1");
        let rootDoc: CardDocument;
        try {
          rootDoc = await decryptCardHead(rootEntry.log_head_cid, rootKey, ipfs);
        } catch (e) {
          const code = e instanceof CardProtocolError ? e.code : "DECRYPTION_FAILED";
          errors.push({ stage: 3, code, message: `Trusted root ${nextAddress}: ${String(e)}` });
          return { chain_reaches_trusted_root: false, chain_card_addresses: chainAddresses, chain, errors };
        }
        chain.push({ card_address: nextAddress, public_key: nextPubkeyB64, card_content: rootDoc });
      }
      return {
        chain_reaches_trusted_root: true,
        chain_card_addresses: chainAddresses,
        chain,
        errors,
      };
    }

    // Walk one hop: verify the first ancestry_pubkeys entry matches the expected on-chain address
    const cardEntry = await rpc.getCardEntry(nextAddress);
    if (!cardEntry || !cardEntry.exists) {
      errors.push({ stage: 3, code: "CARD_NOT_FOUND", message: `Ancestor card not found: ${nextAddress}` });
      return { chain_reaches_trusted_root: false, chain_card_addresses: chainAddresses, chain, errors };
    }

    const contentKey = hkdfSha3256(nextPubkeyBytes, "card-content-v1");
    let ancestorDoc: CardDocument;
    try {
      ancestorDoc = await decryptCardHead(cardEntry.log_head_cid, contentKey, ipfs);
    } catch (e) {
      const code = e instanceof CardProtocolError ? e.code : "DECRYPTION_FAILED";
      errors.push({ stage: 3, code, message: String(e) });
      return { chain_reaches_trusted_root: false, chain_card_addresses: chainAddresses, chain, errors };
    }

    // G1 (protocol-fixes.md): the start card's `ancestry_pubkeys` lists the whole
    // chain, so every entry past this hop must agree with this ancestor's own
    // array. A shorter start array (the press's open-offer path writes only the
    // issuer) is not a mismatch: the walk continues on the ancestor's own array.
    const startAncestry = startCardDoc.ancestry_pubkeys;
    const ancestorAncestry = ancestorDoc.ancestry_pubkeys ?? [];
    const hop = chain.length; // this ancestor is start.ancestry_pubkeys[hop - 1]
    if (startAncestry[hop - 1] === nextPubkeyB64) {
      const claimedRest = startAncestry.slice(hop);
      const overlap = Math.min(claimedRest.length, ancestorAncestry.length);
      const agrees =
        claimedRest.length <= ancestorAncestry.length &&
        claimedRest.slice(0, overlap).every((k, i) => k === ancestorAncestry[i]);
      if (!agrees) {
        errors.push({
          stage: 3,
          code: "ANCESTRY_MISMATCH",
          message: `ancestry_pubkeys of ${startCardAddress} disagree with ancestor ${nextAddress}'s own ancestry`,
        });
        return { chain_reaches_trusted_root: false, chain_card_addresses: chainAddresses, chain, errors };
      }
    }

    chainAddresses.push(nextAddress);
    chain.push({
      card_address: nextAddress,
      public_key: nextPubkeyB64,
      card_content: ancestorDoc,
    });
    currentDoc = ancestorDoc;
    currentAddress = nextAddress;
  }

  errors.push({
    stage: 3,
    code: "CHAIN_DEPTH_EXCEEDED",
    message: `Chain walk exceeded maxChainDepth (${maxDepth})`,
  });
  return {
    chain_reaches_trusted_root: false,
    chain_card_addresses: chainAddresses,
    chain,
    errors,
  };
}
