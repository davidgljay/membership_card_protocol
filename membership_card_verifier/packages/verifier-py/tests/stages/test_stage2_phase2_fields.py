"""G3 (protocol-fixes.md): card_verifier.md §7.2 steps 7, 8 and 14 in the general pipeline.
Port of the JS verifier's test/stages/stage2-phase2-fields.test.ts (Stage 2 part)."""

import json
from types import SimpleNamespace
from typing import Any, Optional

from membership_card_verifier.stages.stage2 import verify_stage2
from tests.fixtures import FIXTURE_POLICY_CID
from tests.stages.test_stage2_login_service import scenario

OTHER_LOGIN_ROOT = "5e" * 32
NOW_MS = 1780272000000  # 2026-06-01T00:00:00Z


def cfg(s: Any, **extra: Any) -> SimpleNamespace:
    return SimpleNamespace(app_certification_root=s.root.address, login_service_certification_root=OTHER_LOGIN_ROOT, max_chain_depth=None, **extra)


async def run(sub_overrides: Optional[dict] = None, attestation: str = "T2", **extra: Any):
    s = scenario(self_scoped=False, attestation=attestation, sub_overrides=sub_overrides)
    return await verify_stage2(s.sub.public_key, s.rpc, s.ipfs, cfg(s, **extra))


async def test_ungranted_message_type_is_rejected():
    r = await run({"capabilities": ["note"]}, message_type="card_offer_accept")
    assert (r.scope_clean, [e.code for e in r.errors]) == (False, ["CAPABILITY_NOT_GRANTED"])


async def test_granted_message_type_passes_and_none_skips():
    assert (await run({"capabilities": ["note", "card_offer_accept"]}, message_type="card_offer_accept")).scope_clean is True
    assert (await run({"capabilities": []})).scope_clean is True


async def test_expired_sub_card_is_rejected():
    r = await run({"valid_until": "2026-01-01T00:00:00Z"}, now_ms=NOW_MS)
    assert [e.code for e in r.errors] == ["SUBCARD_EXPIRED"]


async def test_unexpired_or_no_valid_until_passes():
    assert (await run({"valid_until": "2027-01-01T00:00:00Z"}, now_ms=NOW_MS)).scope_clean is True
    assert (await run(None, now_ms=NOW_MS)).scope_clean is True


async def test_t1_under_default_is_rejected_and_accepted_when_listed():
    r = await run(attestation="T1")
    assert [e.code for e in r.errors] == ["ATTESTATION_LEVEL_INSUFFICIENT"]
    assert (await run(attestation="T1", accepted_attestation_levels=["T1", "T2"])).scope_clean is True


# --- D25: Stage 2 step 13a, scope attenuation against the primary card's policy ---

_UNSET = object()


async def run_with_policy(sub_overrides: Optional[dict], limit: Any = _UNSET, unreadable: bool = False):
    s = scenario(self_scoped=False, attestation="T2", sub_overrides=sub_overrides)
    inner = s.ipfs
    policy: dict = {"field_definitions": {}}
    if limit is not _UNSET:
        policy["subcard_capabilities"] = limit

    class PolicyIpfs:
        async def fetch(self, cid: str) -> bytes:
            if cid == FIXTURE_POLICY_CID:
                if unreadable:
                    raise Exception(f"CID not found: {cid}")
                return json.dumps(policy).encode("utf-8")
            return await inner.fetch(cid)

    return await verify_stage2(s.sub.public_key, s.rpc, PolicyIpfs(), cfg(s))


async def test_d25_capabilities_beyond_policy_limit_are_rejected():
    r = await run_with_policy({"capabilities": ["note", "card_offer_accept"]}, ["note"])
    assert (r.scope_clean, [e.code for e in r.errors]) == (False, ["SUBCARD_SCOPE_EXCEEDED"])


async def test_d25_within_limit_or_no_limit_passes():
    caps = {"capabilities": ["note", "card_offer_accept"]}
    assert (await run_with_policy(caps, ["note", "card_offer_accept"])).scope_clean is True
    assert (await run_with_policy(caps)).scope_clean is True


async def test_d25_empty_limit_allows_nothing():
    r = await run_with_policy({"capabilities": ["note"]}, [])
    assert [e.code for e in r.errors] == ["SUBCARD_SCOPE_EXCEEDED"]


async def test_d25_unreadable_policy_fails_closed():
    r = await run_with_policy(None, unreadable=True)
    assert (r.scope_clean, [e.code for e in r.errors]) == (False, ["POLICY_FETCH_FAILED"])
