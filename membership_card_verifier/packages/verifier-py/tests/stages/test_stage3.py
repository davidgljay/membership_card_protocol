import base64
import json
from types import SimpleNamespace
from unittest.mock import AsyncMock

from membership_card_verifier.stages.stage3 import verify_stage3
from membership_card_verifier.types import CardEntry
from tests.fixtures import TEST_PRESS_AUTH, encrypt_for_card, generate_keypair, make_card_doc


def mock_rpc(**overrides) -> AsyncMock:
    rpc = AsyncMock()
    rpc.get_card_entry.return_value = None
    rpc.is_policy_authorizer.return_value = False
    rpc.get_press_authorization.return_value = TEST_PRESS_AUTH
    rpc.get_sub_card_entry.return_value = None
    rpc.get_card_event_log.return_value = []
    rpc.get_eas_annotations.return_value = []
    for name, value in overrides.items():
        setattr(rpc, name, value)
    return rpc


def mock_ipfs(responses: dict[str, bytes] | None = None) -> AsyncMock:
    responses = responses or {}
    ipfs = AsyncMock()

    async def _fetch(cid: str) -> bytes:
        if cid in responses:
            return responses[cid]
        raise Exception(f"CID not found: {cid}")

    ipfs.fetch.side_effect = _fetch
    return ipfs


def _b64(k: bytes) -> str:
    return base64.urlsafe_b64encode(k).decode("ascii").rstrip("=")


def _enc(doc: dict) -> bytes:
    return json.dumps(doc).encode("utf-8")


def _entry(cid: str) -> CardEntry:
    return CardEntry(exists=True, log_head_cid=cid, policy_address="0x", last_press_address="0x", forward_to=None)


def _cfg(roots):
    return SimpleNamespace(trusted_roots=roots, max_chain_depth=64)


async def test_chain_terminates_at_trusted_root_in_config():
    child = generate_keypair()
    grandchild = generate_keypair()
    press = generate_keypair()

    grandchild_doc = make_card_doc(
        grandchild.public_key,
        child.secret_key,
        grandchild.secret_key,
        press.secret_key,
        [base64.urlsafe_b64encode(child.public_key).decode("ascii").rstrip("=")],
    )

    async def _get_card_entry(addr: str):
        if addr == child.address:
            return CardEntry(
                exists=True,
                log_head_cid="QmChild",
                policy_address="0x",
                last_press_address="0x",
                forward_to=None,
            )
        return None

    rpc = mock_rpc()
    rpc.is_policy_authorizer.return_value = False
    rpc.get_card_entry.side_effect = _get_card_entry
    root = generate_keypair()
    child_doc = make_card_doc(child.public_key, root.secret_key, child.secret_key, press.secret_key, [])
    ipfs = mock_ipfs({"QmChild": encrypt_for_card(child.public_key, _enc(child_doc))})

    result = await verify_stage3(
        grandchild_doc,
        grandchild.address,
        rpc,
        ipfs,
        SimpleNamespace(trusted_roots=[child.address], max_chain_depth=64),
    )

    assert result.chain_reaches_trusted_root is True
    assert child.address in result.chain_card_addresses
    # G1: the root joins `chain`, so Stage 4 checks its revocation too.
    assert [link.card_address for link in result.chain] == [grandchild.address, child.address]
    assert result.chain[1].card_content == child_doc


async def test_trusted_root_without_card_entry_terminates_and_stays_out_of_chain():
    root, holder, press = generate_keypair(), generate_keypair(), generate_keypair()
    doc = make_card_doc(holder.public_key, root.secret_key, holder.secret_key, press.secret_key, [_b64(root.public_key)])
    result = await verify_stage3(doc, holder.address, mock_rpc(), mock_ipfs(), _cfg([root.address]))
    assert result.chain_reaches_trusted_root is True
    assert len(result.chain) == 1


async def test_trusted_root_that_cannot_be_decrypted_is_a_hard_reject():
    root, holder, other, press = (generate_keypair() for _ in range(4))
    doc = make_card_doc(holder.public_key, root.secret_key, holder.secret_key, press.secret_key, [_b64(root.public_key)])
    root_doc = make_card_doc(root.public_key, root.secret_key, root.secret_key, press.secret_key, [])
    rpc = mock_rpc()
    rpc.get_card_entry.side_effect = lambda a: _entry("QmRoot") if a == root.address else None
    ipfs = mock_ipfs({"QmRoot": encrypt_for_card(other.public_key, _enc(root_doc))})
    result = await verify_stage3(doc, holder.address, rpc, ipfs, _cfg([root.address]))
    assert result.chain_reaches_trusted_root is False
    assert result.errors


def _ancestry_world(start_ancestry, extra=None):
    """holder <- parent <- grandparent <- root (trusted)."""
    root, grandparent, parent, holder, press = (generate_keypair() for _ in range(5))
    gp_doc = make_card_doc(grandparent.public_key, root.secret_key, grandparent.secret_key, press.secret_key, [_b64(root.public_key)])
    p_doc = make_card_doc(parent.public_key, grandparent.secret_key, parent.secret_key, press.secret_key,
                          [_b64(grandparent.public_key), _b64(root.public_key)])
    holder_doc = make_card_doc(holder.public_key, parent.secret_key, holder.secret_key, press.secret_key,
                               start_ancestry([parent, grandparent, root]), extra)
    heads = {parent.address: "QmP", grandparent.address: "QmGP"}
    rpc = mock_rpc()
    rpc.get_card_entry.side_effect = lambda a: _entry(heads[a]) if a in heads else None
    ipfs = mock_ipfs({
        "QmP": encrypt_for_card(parent.public_key, _enc(p_doc)),
        "QmGP": encrypt_for_card(grandparent.public_key, _enc(gp_doc)),
    })
    return verify_stage3(holder_doc, holder.address, rpc, ipfs, _cfg([root.address]))


async def test_ancestry_full_array_matching_every_hop_is_accepted():
    result = await _ancestry_world(lambda ks: [_b64(k.public_key) for k in ks])
    assert result.chain_reaches_trusted_root is True
    assert result.errors == []


async def test_ancestry_issuer_only_array_is_accepted():
    result = await _ancestry_world(lambda ks: [_b64(ks[0].public_key)])
    assert result.chain_reaches_trusted_root is True


async def test_ancestry_later_entry_differing_from_ancestor_is_rejected():
    forged = generate_keypair()
    result = await _ancestry_world(lambda ks: [_b64(ks[0].public_key), _b64(forged.public_key), _b64(ks[2].public_key)])
    assert result.chain_reaches_trusted_root is False
    assert any(e.code == "ANCESTRY_MISMATCH" for e in result.errors)


async def test_derived_card_ancestry_is_not_compared():
    # A derived card's [notary card, template] array is not a lineage; Stage 5 step 3a checks it.
    template = generate_keypair()
    result = await _ancestry_world(
        lambda ks: [_b64(ks[0].public_key), _b64(template.public_key)],
        {"press_card": "issuer-is-press", "issuer_card": "issuer-is-press", "dup_tag": "AAAA"},
    )
    assert not any(e.code == "ANCESTRY_MISMATCH" for e in result.errors)
    assert result.chain_reaches_trusted_root is True


async def test_ancestry_longer_than_real_chain_is_rejected():
    extra = generate_keypair()
    result = await _ancestry_world(lambda ks: [_b64(k.public_key) for k in ks] + [_b64(extra.public_key)])
    assert result.chain_reaches_trusted_root is False
    assert any(e.code == "ANCESTRY_MISMATCH" for e in result.errors)


async def test_chain_exhausted_without_trusted_root_returns_false():
    issuer = generate_keypair()
    holder = generate_keypair()
    press = generate_keypair()

    card_doc = make_card_doc(
        holder.public_key,
        issuer.secret_key,
        holder.secret_key,
        press.secret_key,
        [],
    )
    rpc = mock_rpc()
    rpc.is_policy_authorizer.return_value = False

    result = await verify_stage3(
        card_doc,
        holder.address,
        rpc,
        mock_ipfs(),
        SimpleNamespace(trusted_roots=[], max_chain_depth=64),
    )

    assert result.chain_reaches_trusted_root is False


async def test_card_with_empty_ancestry_and_is_policy_authorizer_true_reaches_trusted_root():
    issuer = generate_keypair()
    holder = generate_keypair()
    press = generate_keypair()

    card_doc = make_card_doc(
        holder.public_key,
        issuer.secret_key,
        holder.secret_key,
        press.secret_key,
        [],
    )
    rpc = mock_rpc()
    rpc.is_policy_authorizer.return_value = True

    result = await verify_stage3(
        card_doc,
        holder.address,
        rpc,
        mock_ipfs(),
        SimpleNamespace(trusted_roots=[], max_chain_depth=64),
    )

    assert result.chain_reaches_trusted_root is True


async def test_depth_exceeded_returns_chain_reaches_trusted_root_false_with_chain_depth_exceeded():
    issuer = generate_keypair()
    holder = generate_keypair()
    press = generate_keypair()
    fake_ancestor = generate_keypair()

    card_doc = make_card_doc(
        holder.public_key,
        issuer.secret_key,
        holder.secret_key,
        press.secret_key,
        [base64.urlsafe_b64encode(fake_ancestor.public_key).decode("ascii").rstrip("=")],
    )

    fake_enc_doc = encrypt_for_card(
        fake_ancestor.public_key,
        json.dumps(
            make_card_doc(
                fake_ancestor.public_key,
                fake_ancestor.secret_key,  # its own issuer: the loop must be signed to reach the depth check
                fake_ancestor.secret_key,
                press.secret_key,
                [base64.urlsafe_b64encode(fake_ancestor.public_key).decode("ascii").rstrip("=")],
            )
        ).encode("utf-8"),
    )

    rpc = mock_rpc()
    rpc.is_policy_authorizer.return_value = False
    rpc.get_card_entry.return_value = CardEntry(
        exists=True,
        log_head_cid="QmAncestor",
        policy_address="0x",
        last_press_address="0x",
        forward_to=None,
    )

    ipfs = mock_ipfs({"QmAncestor": fake_enc_doc})

    result = await verify_stage3(
        card_doc,
        holder.address,
        rpc,
        ipfs,
        SimpleNamespace(trusted_roots=[], max_chain_depth=2),
    )

    assert result.chain_reaches_trusted_root is False
    assert any(e.code == "CHAIN_DEPTH_EXCEEDED" for e in result.errors)
