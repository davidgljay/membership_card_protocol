"""D24 card document signature checks (protocol-objects.md §1.0a, §1.0b;
card_verifier.md §7.3 step 3d). Mirrors cardSignatures.test.ts."""

import base64
import re
from typing import Any
from unittest.mock import AsyncMock

from membership_card_verifier.card_signatures import check_author_signatures, check_card_signatures
from membership_card_verifier.head import CardHeadParts
from membership_card_verifier.types import CardChainEvent, CardEntry
from tests.fixtures import (
    TEST_PRESS,
    TEST_PRESS_AUTH,
    Keypair,
    generate_keypair,
    make_card_doc,
    make_open_offer_card_doc,
    sign,
)


def b64(k: bytes) -> str:
    return base64.urlsafe_b64encode(k).decode("ascii").rstrip("=")


def entry(**over: Any) -> CardEntry:
    fields: dict[str, Any] = dict(
        log_head_cid="QmHead", policy_address="0xpolicy", last_press_address="0xpress", forward_to=None, exists=True
    )
    fields.update(over)
    return CardEntry(**fields)


def rpc(**over: Any) -> AsyncMock:
    r = AsyncMock()
    r.get_press_authorization = AsyncMock(return_value=TEST_PRESS_AUTH)
    r.get_card_event_log = AsyncMock(return_value=[])
    for k, v in over.items():
        setattr(r, k, v)
    return r


def targeted() -> tuple[Keypair, Keypair, dict[str, Any]]:
    parent, holder = generate_keypair(), generate_keypair()
    doc = make_card_doc(holder.public_key, parent.secret_key, holder.secret_key, None, [b64(parent.public_key)], {"role": "member"})
    return parent, holder, doc


def repress(doc: dict[str, Any]) -> dict[str, Any]:
    """Re-signs as TEST_PRESS after a change, so only the targeted signature breaks."""
    rest = {k: v for k, v in doc.items() if k != "press_signature"}
    return {**rest, "press_signature": sign(TEST_PRESS.secret_key, rest)}


def parts(genesis: dict[str, Any], e: dict[str, Any] | None = None) -> CardHeadParts:
    return CardHeadParts(genesis=genesis, entry=e)


# §1.0a targeted cards


async def test_targeted_correctly_signed_passes():
    _, holder, doc = targeted()
    assert check_author_signatures(doc) is None
    assert await check_card_signatures(holder.address, parts(doc), entry(), rpc()) is None


def test_issuer_signature_by_other_key_rejected():
    _, _, doc = targeted()
    assert check_author_signatures({**doc, "issuer_signature": sign(generate_keypair().secret_key, {"x": 1})}) == "issuer_signature"


def test_issuer_card_not_hash_of_ancestry_rejected():
    _, _, doc = targeted()
    assert check_author_signatures({**doc, "issuer_card": generate_keypair().address}) == "issuer_card"


def test_field_changed_after_signing_breaks_issuer_signature():
    _, _, doc = targeted()
    assert check_author_signatures({**doc, "role": "admin"}) == "issuer_signature"


def test_substituted_recipient_breaks_holder_signature():
    _, _, doc = targeted()
    assert check_author_signatures({**doc, "recipient_pubkey": b64(generate_keypair().public_key)}) == "holder_signature"


def test_root_card_needs_holder_signature_only():
    holder = generate_keypair()
    doc = make_card_doc(holder.public_key, holder.secret_key, holder.secret_key, None, [])
    assert check_author_signatures(doc) is None
    assert check_author_signatures({**doc, "holder_signature": "AAAA"}) == "holder_signature"


async def test_unregistered_press_key_rejected_even_if_it_signed():
    _, holder, doc = targeted()
    rogue = generate_keypair()
    rest = {k: v for k, v in doc.items() if k != "press_signature"}
    with_rogue = {**rest, "press_pubkey": b64(rogue.public_key)}
    signed = {**with_rogue, "press_signature": sign(rogue.secret_key, with_rogue)}
    err = await check_card_signatures(holder.address, parts(signed), entry(), rpc())
    assert err is not None and err.code == "INVALID_CARD_SIGNATURE"
    assert "press_pubkey" in err.message


async def test_no_press_authorization_rejected():
    _, holder, doc = targeted()
    err = await check_card_signatures(holder.address, parts(doc), entry(), rpc(get_press_authorization=AsyncMock(return_value=None)))
    assert err is not None and err.code == "INVALID_CARD_SIGNATURE"


async def test_press_authorization_looked_up_for_policy_and_writing_press():
    _, holder, doc = targeted()
    r = rpc()
    await check_card_signatures(holder.address, parts(doc), entry(policy_address="0xP", last_press_address="0xW"), r)
    r.get_press_authorization.assert_awaited_with("0xP", "0xW")


async def test_forged_press_signature_rejected():
    _, holder, doc = targeted()
    forged = {**doc, "press_signature": sign(generate_keypair().secret_key, {})}
    err = await check_card_signatures(holder.address, parts(forged), entry(), rpc())
    assert err is not None and "press_signature" in err.message


async def test_pre_d24_card_without_press_pubkey_rejected():
    _, holder, doc = targeted()
    old = {k: v for k, v in doc.items() if k != "press_pubkey"}
    err = await check_card_signatures(holder.address, parts(old), entry(), rpc())
    assert err is not None and err.code == "INVALID_CARD_SIGNATURE"


# §1.0b open-offer cards


def open_card(fields: dict[str, Any] | None = None) -> tuple[Keypair, dict[str, Any]]:
    issuer, holder = generate_keypair(), generate_keypair()
    return holder, make_open_offer_card_doc(issuer, holder, fields or {"tier": "First 100"})


async def test_open_offer_correctly_claimed_passes():
    holder, doc = open_card()
    assert check_author_signatures(doc) is None
    assert await check_card_signatures(holder.address, parts(doc), entry(), rpc()) is None


def test_open_offer_field_differing_from_proposed_rejected():
    _, doc = open_card()
    assert re.search("field tier", check_author_signatures(repress({**doc, "tier": "First 10"})) or "")


def test_open_offer_altered_after_issuer_signed_rejected():
    _, doc = open_card()
    offer = {**doc["open_offer"], "max_acceptances": 1_000_000}
    assert check_author_signatures({**doc, "open_offer": offer}) == "open_offer.issuer_signature"


def test_open_offer_issuer_pubkey_not_hashing_to_issuer_card_rejected():
    _, doc = open_card()
    offer = {**doc["open_offer"], "issuer_card": generate_keypair().address}
    assert check_author_signatures({**doc, "open_offer": offer}) == "open_offer.issuer_pubkey"


def test_open_offer_claim_by_other_key_rejected():
    _, doc = open_card()
    assert check_author_signatures({**doc, "claim_signature": sign(generate_keypair().secret_key, {"x": 1})}) == "claim_signature"


def test_open_offer_moved_to_other_policy_rejected():
    _, doc = open_card()
    assert "card fields differ" in (check_author_signatures({**doc, "policy_id": "QmOther"}) or "")


def test_open_offer_ancestry_must_be_offer_issuer():
    _, doc = open_card()
    assert "ancestry" in (check_author_signatures({**doc, "ancestry_pubkeys": [b64(generate_keypair().public_key)]}) or "")


def test_open_offer_ignores_targeted_signatures():
    _, doc = open_card()
    assert check_author_signatures({**doc, "issuer_signature": "junk", "holder_signature": "junk"}) is None


# Updated cards (LogEntry head)


def log_entry(signer: Keypair = TEST_PRESS, **over: Any) -> dict[str, Any]:
    body = {"entry_type": "field_update", "code": 100, "history": ["QmGenesis"], "card_state": {"role": "admin"}, "version": 1, **over}
    return {**body, "press_signature": {"public_key": b64(signer.public_key), "signature": sign(signer.secret_key, body)}}


def genesis_log() -> AsyncMock:
    return AsyncMock(return_value=[CardChainEvent(cid="QmGenesis", timestamp="t", press_address="0xgen")])


async def test_updated_card_checks_genesis_and_entry_press():
    _, holder, doc = targeted()
    r = rpc(get_card_event_log=genesis_log())
    assert await check_card_signatures(holder.address, parts(doc, log_entry()), entry(), r) is None
    called = [c.args for c in r.get_press_authorization.await_args_list]
    assert ("0xpolicy", "0xgen") in called  # genesis: its CardRegistered press
    assert ("0xpolicy", "0xpress") in called  # head: last_press_address


async def test_entry_signed_by_unregistered_press_rejected():
    _, holder, doc = targeted()
    err = await check_card_signatures(holder.address, parts(doc, log_entry(generate_keypair())), entry(), rpc(get_card_event_log=genesis_log()))
    assert err is not None and "log entry press key" in err.message


async def test_entry_altered_after_press_signed_rejected():
    _, holder, doc = targeted()
    tampered = {**log_entry(), "card_state": {"role": "owner"}}
    err = await check_card_signatures(holder.address, parts(doc, tampered), entry(), rpc(get_card_event_log=genesis_log()))
    assert err is not None and "log entry press_signature" in err.message


async def test_updated_card_without_genesis_press_rejected():
    _, holder, doc = targeted()
    err = await check_card_signatures(holder.address, parts(doc, log_entry()), entry(), rpc())
    assert err is not None and err.code == "INVALID_CARD_SIGNATURE"
