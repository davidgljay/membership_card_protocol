import { readCardHead, mergeCardHead } from "../head.js";
import { checkCardSignatures } from "../cardSignatures.js";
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

/** A notary-issued derived card, by its own fields (`issuer_card == press_card` and a `dup_tag`). */
function looksDerived(doc: CardDocument): boolean {
  const d = doc as unknown as Record<string, unknown>;
  return typeof d["press_card"] === "string" && d["issuer_card"] === d["press_card"] && typeof d["dup_tag"] === "string";
}

export async function verifyStage3(
  startCardDoc: CardDocument,
  startCardAddress: string,
  rpc: RpcProvider,
  ipfs: IpfsProvider,
  config: Pick<VerifierConfig, "trustedRoots" | "maxChainDepth"> & {
    /**
     * Internal, default true. Only the notary-side adapters (src/notary/) pass
     * false: the notary card world (CardWorld) carries no PressAuthorizations
     * yet, and the enclave's own chain read (notary-cards) does not check card
     * signatures. See plans/protocol-fixes.md, "Notary chain read and D24".
     */
    checkCardSignatures?: boolean;
  },
  startCardPubkey?: Uint8Array
): Promise<Stage3Result> {
  const checkSigs: typeof checkCardSignatures = (...a) =>
    config.checkCardSignatures === false ? Promise.resolve(null) : checkCardSignatures(...a);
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

  const fail = (): Stage3Result => ({ chain_reaches_trusted_root: false, chain_card_addresses: chainAddresses, chain, errors });

  // D24 (§7.3 step 3d): the start card's own signatures. Without its public
  // key (verifyCard's address-only path) nothing about it can be decrypted,
  // so there is nothing to check.
  if (startCardPubkey && config.checkCardSignatures !== false) {
    const startEntry = await rpc.getCardEntry(startCardAddress);
    if (!startEntry || !startEntry.exists) {
      errors.push({ stage: 3, code: "CARD_NOT_FOUND", message: `Card not found: ${startCardAddress}` });
      return fail();
    }
    try {
      const parts = await readCardHead(startEntry.log_head_cid, hkdfSha3256(startCardPubkey, "card-content-v1"), ipfs);
      const sigError = await checkSigs(startCardAddress, parts, startEntry, rpc);
      if (sigError) {
        errors.push(sigError);
        return fail();
      }
    } catch (e) {
      const code = e instanceof CardProtocolError ? e.code : "DECRYPTION_FAILED";
      errors.push({ stage: 3, code, message: String(e) });
      return fail();
    }
  }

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
          const rootParts = await readCardHead(rootEntry.log_head_cid, rootKey, ipfs);
          const sigError = await checkSigs(nextAddress, rootParts, rootEntry, rpc);
          if (sigError) {
            errors.push(sigError);
            return fail();
          }
          rootDoc = mergeCardHead(rootParts);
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
      const parts = await readCardHead(cardEntry.log_head_cid, contentKey, ipfs);
      const sigError = await checkSigs(nextAddress, parts, cardEntry, rpc);
      if (sigError) {
        errors.push(sigError);
        return fail();
      }
      ancestorDoc = mergeCardHead(parts);
    } catch (e) {
      const code = e instanceof CardProtocolError ? e.code : "DECRYPTION_FAILED";
      errors.push({ stage: 3, code, message: String(e) });
      return { chain_reaches_trusted_root: false, chain_card_addresses: chainAddresses, chain, errors };
    }

    // G1 (protocol-fixes.md): the start card's `ancestry_pubkeys` lists the whole
    // chain, so every entry past this hop must agree with this ancestor's own
    // array. A shorter start array (the press's open-offer path writes only the
    // issuer) is not a mismatch: the walk continues on the ancestor's own array.
    // A derived card (protocol-objects.md §2.2) is exempt: its array is
    // [notary card key, template key], not a lineage, and Stage 5 step 3a
    // checks that shape instead.
    const startAncestry = startCardDoc.ancestry_pubkeys;
    const ancestorAncestry = ancestorDoc.ancestry_pubkeys ?? [];
    const hop = chain.length; // this ancestor is start.ancestry_pubkeys[hop - 1]
    if (!looksDerived(startCardDoc) && startAncestry[hop - 1] === nextPubkeyB64) {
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
