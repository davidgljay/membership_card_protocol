import base64
from dataclasses import dataclass
from typing import Any

from membership_card_verifier.card_signatures import check_card_signatures
from membership_card_verifier.crypto import hkdf_sha3_256, keccak256
from membership_card_verifier.errors import CardProtocolError
from membership_card_verifier.head import merge_card_head, read_card_head
from membership_card_verifier.types import ChainLink, IpfsProvider, RpcProvider, VerificationError


def _b64url_decode(s: str) -> bytes:
    padding = "=" * (-len(s) % 4)
    return base64.urlsafe_b64decode(s + padding)


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("utf-8").rstrip("=")


def _looks_derived(doc: dict) -> bool:
    """A notary-issued derived card, by its own fields (issuer_card == press_card and a dup_tag)."""
    return isinstance(doc.get("press_card"), str) and doc.get("issuer_card") == doc.get("press_card") and isinstance(doc.get("dup_tag"), str)


@dataclass
class Stage3Result:
    chain_reaches_trusted_root: bool
    chain_card_addresses: list[str]
    chain: list[ChainLink]
    errors: list[VerificationError]


async def verify_stage3(
    start_card_doc: dict,
    start_card_address: str,
    rpc: RpcProvider,
    ipfs: IpfsProvider,
    config: Any,
    start_card_pubkey: bytes | None = None,
) -> Stage3Result:
    trusted_roots = config.trusted_roots if config.trusted_roots is not None else []
    max_depth = config.max_chain_depth if config.max_chain_depth is not None else 64
    errors: list[VerificationError] = []
    chain_addresses: list[str] = [start_card_address]
    chain: list[ChainLink] = [
        ChainLink(
            card_address=start_card_address,
            public_key=_b64url_encode(start_card_pubkey) if start_card_pubkey else "",
            card_content=start_card_doc,
        )
    ]

    def fail() -> Stage3Result:
        return Stage3Result(
            chain_reaches_trusted_root=False,
            chain_card_addresses=chain_addresses,
            chain=chain,
            errors=errors,
        )

    # D24 (§7.3 step 3d): the start card's own signatures. Without its public key
    # (verify_card's address-only path) nothing about it can be decrypted, so
    # there is nothing to check.
    if start_card_pubkey:
        start_entry = await rpc.get_card_entry(start_card_address)
        if not start_entry or not start_entry.exists:
            errors.append(VerificationError(stage=3, code="CARD_NOT_FOUND", message=f"Card not found: {start_card_address}"))
            return fail()
        try:
            start_parts = await read_card_head(
                start_entry.log_head_cid, hkdf_sha3_256(start_card_pubkey, "card-content-v1"), ipfs
            )
        except Exception as e:
            code = e.code if isinstance(e, CardProtocolError) else "DECRYPTION_FAILED"
            errors.append(VerificationError(stage=3, code=code, message=str(e)))
            return fail()
        sig_error = await check_card_signatures(start_card_address, start_parts, start_entry, rpc)
        if sig_error:
            errors.append(sig_error)
            return fail()

    current_doc = start_card_doc
    current_address = start_card_address

    # A card that is itself a trusted root reaches a trusted root, whatever its
    # own ancestry says (a root minted by an issuer still has ancestry_pubkeys).
    if start_card_address in trusted_roots or await rpc.is_policy_authorizer(start_card_address):
        return Stage3Result(
            chain_reaches_trusted_root=True,
            chain_card_addresses=chain_addresses,
            chain=chain,
            errors=errors,
        )

    for depth in range(max_depth):
        ancestry_pubkeys = current_doc.get("ancestry_pubkeys", [])

        if len(ancestry_pubkeys) == 0:
            is_root = (
                current_address in trusted_roots
                or await rpc.is_policy_authorizer(current_address)
            )
            return Stage3Result(
                chain_reaches_trusted_root=is_root,
                chain_card_addresses=chain_addresses,
                chain=chain,
                errors=errors,
            )

        next_pubkey_b64 = ancestry_pubkeys[0]
        if not next_pubkey_b64:
            break

        next_pubkey_bytes = _b64url_decode(next_pubkey_b64)
        next_address = keccak256(next_pubkey_bytes)

        is_next_root = (
            next_address in trusted_roots
            or await rpc.is_policy_authorizer(next_address)
        )

        if is_next_root:
            chain_addresses.append(next_address)
            # G1 (protocol-fixes.md): the root's revocation must reach Stage 4, so
            # the root joins `chain` too. A configured root that has no CardEntry
            # (a bare address in `trusted_roots`) has nothing to revoke.
            root_entry = await rpc.get_card_entry(next_address)
            if root_entry and root_entry.exists:
                root_key = hkdf_sha3_256(next_pubkey_bytes, "card-content-v1")
                try:
                    root_parts = await read_card_head(root_entry.log_head_cid, root_key, ipfs)
                except Exception as e:
                    code = e.code if isinstance(e, CardProtocolError) else "DECRYPTION_FAILED"
                    errors.append(
                        VerificationError(stage=3, code=code, message=f"Trusted root {next_address}: {e}")
                    )
                    return Stage3Result(
                        chain_reaches_trusted_root=False,
                        chain_card_addresses=chain_addresses,
                        chain=chain,
                        errors=errors,
                    )
                sig_error = await check_card_signatures(next_address, root_parts, root_entry, rpc)
                if sig_error:
                    errors.append(sig_error)
                    return fail()
                root_doc = merge_card_head(root_parts)
                chain.append(
                    ChainLink(card_address=next_address, public_key=next_pubkey_b64, card_content=root_doc)
                )
            return Stage3Result(
                chain_reaches_trusted_root=True,
                chain_card_addresses=chain_addresses,
                chain=chain,
                errors=errors,
            )

        card_entry = await rpc.get_card_entry(next_address)
        if not card_entry or not card_entry.exists:
            errors.append(
                VerificationError(
                    stage=3,
                    code="CARD_NOT_FOUND",
                    message=f"Ancestor card not found: {next_address}",
                )
            )
            return Stage3Result(
                chain_reaches_trusted_root=False,
                chain_card_addresses=chain_addresses,
                chain=chain,
                errors=errors,
            )

        content_key = hkdf_sha3_256(next_pubkey_bytes, "card-content-v1")
        try:
            ancestor_parts = await read_card_head(card_entry.log_head_cid, content_key, ipfs)
        except CardProtocolError as e:
            errors.append(
                VerificationError(
                    stage=3,
                    code=e.code,
                    message=str(e),
                )
            )
            return Stage3Result(
                chain_reaches_trusted_root=False,
                chain_card_addresses=chain_addresses,
                chain=chain,
                errors=errors,
            )
        except Exception as e:
            errors.append(
                VerificationError(
                    stage=3,
                    code="DECRYPTION_FAILED",
                    message=str(e),
                )
            )
            return Stage3Result(
                chain_reaches_trusted_root=False,
                chain_card_addresses=chain_addresses,
                chain=chain,
                errors=errors,
            )

        sig_error = await check_card_signatures(next_address, ancestor_parts, card_entry, rpc)
        if sig_error:
            errors.append(sig_error)
            return fail()
        ancestor_doc = merge_card_head(ancestor_parts)

        # G1 (protocol-fixes.md): the start card's `ancestry_pubkeys` lists the
        # whole chain, so every entry past this hop must agree with this
        # ancestor's own array. A shorter start array (the press's open-offer
        # path writes only the issuer) is not a mismatch. A derived card
        # (protocol-objects.md §2.2) is exempt: its array is [notary card key,
        # template key], not a lineage, and Stage 5 step 3a checks that shape.
        start_ancestry = start_card_doc.get("ancestry_pubkeys", [])
        ancestor_ancestry = ancestor_doc.get("ancestry_pubkeys", []) or []
        hop = len(chain)  # this ancestor is start_ancestry[hop - 1]
        if not _looks_derived(start_card_doc) and len(start_ancestry) >= hop and start_ancestry[hop - 1] == next_pubkey_b64:
            claimed_rest = start_ancestry[hop:]
            agrees = len(claimed_rest) <= len(ancestor_ancestry) and all(
                k == ancestor_ancestry[i] for i, k in enumerate(claimed_rest)
            )
            if not agrees:
                errors.append(
                    VerificationError(
                        stage=3,
                        code="ANCESTRY_MISMATCH",
                        message=f"ancestry_pubkeys of {start_card_address} disagree with ancestor {next_address}'s own ancestry",
                    )
                )
                return Stage3Result(
                    chain_reaches_trusted_root=False,
                    chain_card_addresses=chain_addresses,
                    chain=chain,
                    errors=errors,
                )

        chain_addresses.append(next_address)
        chain.append(
            ChainLink(
                card_address=next_address,
                public_key=next_pubkey_b64,
                card_content=ancestor_doc,
            )
        )
        current_doc = ancestor_doc
        current_address = next_address

    errors.append(
        VerificationError(
            stage=3,
            code="CHAIN_DEPTH_EXCEEDED",
            message=f"Chain walk exceeded maxChainDepth ({max_depth})",
        )
    )
    return Stage3Result(
        chain_reaches_trusted_root=False,
        chain_card_addresses=chain_addresses,
        chain=chain,
        errors=errors,
    )
