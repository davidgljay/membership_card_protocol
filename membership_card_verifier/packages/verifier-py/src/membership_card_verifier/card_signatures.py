"""Card document signature checks (card_verifier.md §7.3 step 3d;
protocol-objects.md §1.0a targeted cards, §1.0b open-offer cards; D24).
Mirrors cardSignatures.ts.

Every card a verifier relies on is checked: the issuer's (or the open offer's)
signature, the holder's (or the claim's) signature, and the press signature,
whose key must hash to the `mldsa44_key_hash` registered for the press that
wrote the object. For an updated card the genesis document is checked, plus the
head LogEntry's own press signature.
"""

import base64
from typing import Any

from .canonicalize import canonicalize
from .crypto import keccak256, ml_dsa44_verify
from .head import CardHeadParts
from .types import CardChainEvent, CardEntry, RpcProvider, VerificationError

INVALID_CARD_SIGNATURE = "INVALID_CARD_SIGNATURE"

# Fields the press adds after the issuer and holder have signed (§1).
_PRESS_ADDED = ("protocol_version", "press_pubkey", "press_signature")


def _b64url_decode(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def _without(doc: dict[str, Any], exclude: tuple[str, ...]) -> dict[str, Any]:
    return {k: v for k, v in doc.items() if k not in exclude}


def _norm(h: str) -> str:
    return h[2:].lower() if h[:2].lower() == "0x" else h.lower()


def _verify_b64(pubkey_b64: Any, payload: Any, sig_b64: Any) -> bool:
    if not isinstance(pubkey_b64, str) or not isinstance(sig_b64, str):
        return False
    try:
        return ml_dsa44_verify(_b64url_decode(pubkey_b64), canonicalize(payload), _b64url_decode(sig_b64))
    except Exception:
        return False


def _key_hashes_to(pubkey_b64: Any, hex_hash: Any) -> bool:
    if not isinstance(pubkey_b64, str) or not isinstance(hex_hash, str):
        return False
    try:
        return keccak256(_b64url_decode(pubkey_b64)) == _norm(hex_hash)
    except Exception:
        return False


def _same_json(a: Any, b: Any) -> bool:
    try:
        return canonicalize(a) == canonicalize(b)
    except Exception:
        return False


def check_author_signatures(doc: dict[str, Any]) -> str | None:
    """Checks the issuer and holder signatures of a genesis CardDocument.
    Returns the name of the first signature that fails, or None."""
    recipient = doc.get("recipient_pubkey")
    ancestry = doc.get("ancestry_pubkeys")
    ancestry = ancestry if isinstance(ancestry, list) else []

    if "open_offer" in doc:
        # §1.0b open-offer card.
        o = doc["open_offer"]
        if not isinstance(o, dict):
            return "open_offer"
        issuer_pubkey = o.get("issuer_pubkey")
        if not isinstance(issuer_pubkey, str) or not isinstance(o.get("issuer_card"), str):
            return "open_offer"
        if not _key_hashes_to(issuer_pubkey, o["issuer_card"]):
            return "open_offer.issuer_pubkey"
        if not _verify_b64(issuer_pubkey, _without(o, ("issuer_signature",)), o.get("issuer_signature")):
            return "open_offer.issuer_signature"
        if not _verify_b64(recipient, {"offer": o, "recipient_pubkey": recipient}, doc.get("claim_signature")):
            return "claim_signature"
        if doc.get("policy_id") != o.get("policy_id") or doc.get("issuer_card") != o.get("issuer_card"):
            return "open_offer (card fields differ)"
        if not ancestry or ancestry[0] != issuer_pubkey:
            return "open_offer (ancestry_pubkeys[0])"
        proposed = o.get("proposed_fields")
        if proposed is not None:
            if not isinstance(proposed, dict):
                return "open_offer.proposed_fields"
            for k, v in proposed.items():
                if not _same_json(doc.get(k), v):
                    return f"open_offer (field {k})"
        return None

    # §1.0a targeted card.
    if ancestry:
        issuer_pubkey = ancestry[0]
        if not isinstance(issuer_pubkey, str) or not isinstance(doc.get("issuer_card"), str):
            return "issuer_signature"
        if not _key_hashes_to(issuer_pubkey, doc["issuer_card"]):
            return "issuer_card"
        issuer_payload = _without(doc, ("recipient_pubkey", "holder_signature", *_PRESS_ADDED, "issuer_signature"))
        if not _verify_b64(issuer_pubkey, issuer_payload, doc.get("issuer_signature")):
            return "issuer_signature"
    holder_payload = _without(doc, ("holder_signature", *_PRESS_ADDED))
    if not _verify_b64(recipient, holder_payload, doc.get("holder_signature")):
        return "holder_signature"
    return None


async def _press_key_authorized(
    rpc: RpcProvider, policy_address: str, press_address: str | None, press_pubkey_b64: Any
) -> bool:
    if not press_address or not isinstance(press_pubkey_b64, str):
        return False
    auth = await rpc.get_press_authorization(policy_address, press_address)
    if not auth or not auth.mldsa44_key_hash:
        return False
    return _key_hashes_to(press_pubkey_b64, auth.mldsa44_key_hash)


async def check_card_signatures(
    card_address: str,
    parts: CardHeadParts,
    entry: CardEntry,
    rpc: RpcProvider,
    events: list[CardChainEvent] | None = None,
) -> VerificationError | None:
    """Runs every signature check on one card. Returns a VerificationError
    naming the card and the failing signature, or None."""

    def fail(which: str) -> VerificationError:
        return VerificationError(stage=3, code=INVALID_CARD_SIGNATURE, message=f"Card {card_address}: {which} does not verify")

    genesis = parts.genesis
    author = check_author_signatures(genesis)
    if author:
        return fail(author)

    # The press that wrote the head is the entry's last_press_address. For an
    # updated card the genesis document was written by the card's first event
    # (CardRegistered), read from the event log.
    genesis_press: str | None = entry.last_press_address or None
    if parts.entry is not None:
        log = events if events is not None else await rpc.get_card_event_log(card_address)
        genesis_press = log[0].press_address if log else None
    if not await _press_key_authorized(rpc, entry.policy_address, genesis_press, genesis.get("press_pubkey")):
        return fail("press_pubkey (not the key registered for the press that wrote it)")
    if not _verify_b64(genesis.get("press_pubkey"), _without(genesis, ("press_signature",)), genesis.get("press_signature")):
        return fail("press_signature")

    if parts.entry is not None:
        e = parts.entry
        ps = e.get("press_signature")
        if not isinstance(ps, dict) or not await _press_key_authorized(
            rpc, entry.policy_address, entry.last_press_address or None, ps.get("public_key")
        ):
            return fail("log entry press key (not the key registered for the press that wrote it)")
        if not _verify_b64(ps.get("public_key"), _without(e, ("press_signature",)), ps.get("signature")):
            return fail("log entry press_signature")
    return None
