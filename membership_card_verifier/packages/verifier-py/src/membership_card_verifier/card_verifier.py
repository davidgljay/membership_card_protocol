import base64
import dataclasses
import hashlib
from datetime import datetime, timezone
from types import SimpleNamespace
from typing import Any, Literal, Optional

from .canonicalize import canonicalize
from .constants import PROTOCOL_VERSION_0_1
from .crypto import hkdf_sha3_256, keccak256
from .errors import CardProtocolError
from .head import decrypt_card_head
from .holder_details import (
    check_holder_details,
    holder_details_for_rejected_envelope,
    holder_details_for_signature,
    without_holder_details,
)
from .policy_match import evaluate_policy_match
from .stages.stage1 import verify_stage1
from .stages.stage2 import verify_stage2
from .stages.stage3 import verify_stage3
from .stages.stage4 import verify_stage4
from .stages.stage5 import verify_stage5
from .stages.stage6 import verify_stage6
from .types import (
    CardVerificationResult,
    ChainLink,
    EnvelopeVerificationResult,
    PolicyMatchResult,
    RevocationStatus,
    SignatureEntry,
    SignatureVerificationResult,
    VerificationError,
    VerifierConfig,
    VerifyCardOptions,
)
from .version import extract_protocol_version
from .login import verify as _login
from .login.verify import LoginVerificationResult, ServerCardVerificationResult

_DEFAULTS = SimpleNamespace(
    trusted_roots=[],
    revocation_freshness_window_seconds=300,
    reject_stale_revocation=True,
    max_chain_depth=64,
    fetch_annotations=False,
    additional_annotators=[],
    return_chain=False,
)


def _now_iso() -> str:
    now = datetime.now(timezone.utc)
    return now.strftime("%Y-%m-%dT%H:%M:%S.") + f"{now.microsecond // 1000:03d}Z"


def _unknown_revocation() -> RevocationStatus:
    return RevocationStatus(
        status="unknown", code=None, effective_date=None, data_freshness_seconds=0
    )


def _b64url_decode(s: str) -> bytes:
    padding = "=" * (-len(s) % 4)
    return base64.urlsafe_b64decode(s + padding)


class CardVerifier:
    def __init__(self, config: VerifierConfig) -> None:
        if not config.rpc:
            raise CardProtocolError("MISSING_RPC_PROVIDER", "VerifierConfig.rpc is required")
        if not config.ipfs:
            raise CardProtocolError("MISSING_IPFS_PROVIDER", "VerifierConfig.ipfs is required")
        # app_certification_root is intentionally NOT required here — it is only
        # needed whenever this verifier instance actually encounters a sub-card
        # signature. Stage 2 hard-rejects with APP_CERTIFICATION_ROOT_NOT_CONFIGURED
        # at the point it would otherwise attempt the app-cert chain walk, if unset.
        # The config as supplied, for the chain-returning variant card login uses.
        self._raw_config = config
        self.config = SimpleNamespace(
            rpc=config.rpc,
            ipfs=config.ipfs,
            app_certification_root=config.app_certification_root,
            login_service_certification_root=config.login_service_certification_root,
            trusted_roots=(
                config.trusted_roots
                if config.trusted_roots is not None
                else list(_DEFAULTS.trusted_roots)
            ),
            revocation_freshness_window_seconds=(
                config.revocation_freshness_window_seconds
                if config.revocation_freshness_window_seconds is not None
                else _DEFAULTS.revocation_freshness_window_seconds
            ),
            reject_stale_revocation=(
                config.reject_stale_revocation
                if config.reject_stale_revocation is not None
                else _DEFAULTS.reject_stale_revocation
            ),
            max_chain_depth=(
                config.max_chain_depth
                if config.max_chain_depth is not None
                else _DEFAULTS.max_chain_depth
            ),
            registry_endpoint=config.registry_endpoint,
            accepted_attestation_levels=config.accepted_attestation_levels,
            verifier_card_address=config.verifier_card_address,
            fetch_annotations=(
                config.fetch_annotations
                if config.fetch_annotations is not None
                else _DEFAULTS.fetch_annotations
            ),
            additional_annotators=(
                config.additional_annotators
                if config.additional_annotators is not None
                else list(_DEFAULTS.additional_annotators)
            ),
            return_chain=(
                config.return_chain
                if config.return_chain is not None
                else _DEFAULTS.return_chain
            ),
            conditions=config.conditions,
        )

    async def verify_envelope(
        self, envelope: dict[str, Any], verifier_card_address: Optional[str] = None
    ) -> EnvelopeVerificationResult:
        verified_at = _now_iso()
        payload = envelope["payload"]

        try:
            protocol_version = extract_protocol_version(payload)
        except CardProtocolError as e:
            raw = payload.get("protocol_version")
            ver = raw if isinstance(raw, str) else "unknown"
            early_policy_match = evaluate_policy_match([], self.config.conditions)
            early_signature = SignatureVerificationResult(
                signer_card="",
                signature_valid=False,
                scope_clean="skipped",
                chain_reaches_trusted_root="skipped",
                chain_card_addresses=[],
                app_card_chain_valid="skipped",
                revocation=_unknown_revocation(),
                was_valid_at_signing_time="skipped",
                is_currently_valid="skipped",
                log_updates=[],
                policy_compliant="skipped",
                policy_match=early_policy_match,
                press_subsequently_revoked=False,
                non_compliance_reported=False,
                addressed_to_verifier=False,
                errors=[VerificationError(stage=1, code=e.code, message=str(e))],
                annotations=[],
                chain=[] if self.config.return_chain else None,
                holder_details=holder_details_for_rejected_envelope(envelope),
            )
            return EnvelopeVerificationResult(
                envelope_id="",
                verified_at=verified_at,
                protocol_version=ver,
                signatures=[early_signature],
                policy_match=self._aggregate_envelope_policy_match([early_signature]),
            )

        # The holder details attachment is detachable: the envelope's identity covers only
        # what it would be without it.
        canonical_envelope = canonicalize(without_holder_details(envelope))
        envelope_id = hashlib.sha256(canonical_envelope).hexdigest()

        # Sequential, not asyncio.gather: this package is embedded inside
        # Synapse's matrix_policy_module, driven by Twisted's reactor via
        # Deferred.fromCoroutine — asyncio.gather() wraps each awaitable in
        # a real asyncio.Task/Future via ensure_future(), and Twisted's
        # coroutine-driving machinery does not reliably recognize the
        # resulting gather() awaitable, raising
        # `RuntimeError: await wasn't used with future` (confirmed live,
        # 2026-07-21 — see integration_tests/reports/2026-07-21-wave-2.md
        # item 3). A plain, sequential `await` per iteration is exactly the
        # supported case Twisted's generator-driving code handles — no
        # asyncio.Task wrapping involved. Order (which the caller relies on
        # via `list(signatures)`) is preserved either way; only concurrency
        # across independent signature checks is lost, which is not a
        # correctness concern for a security-verification path.
        signatures = []
        for entry in envelope["signatures"]:
            signatures.append(await self._verify_signature_entry(entry, payload, payload["timestamp"]))

        # Stage 7 (§7.7): is this verifier's card in the payload's recipient set?
        me = verifier_card_address or self.config.verifier_card_address
        recipients = payload.get("recipients")

        def norm(a: str) -> str:
            return a.lower().removeprefix("0x")

        addressed = bool(me) and isinstance(recipients, list) and any(
            isinstance(r, str) and norm(r) == norm(me or "") for r in recipients
        )
        for sig in signatures:
            sig.addressed_to_verifier = addressed

        # card_protocol_spec.md §7 step 9: only after the signature(s); a bad attachment is
        # reported and discarded, never an error on the message.
        attachment = check_holder_details(envelope)
        for sig, entry in zip(signatures, envelope["signatures"]):
            sig.holder_details = holder_details_for_signature(attachment, entry.get("public_key", ""), sig.signature_valid)

        return EnvelopeVerificationResult(
            envelope_id=envelope_id,
            verified_at=verified_at,
            protocol_version=protocol_version,
            signatures=list(signatures),
            policy_match=self._aggregate_envelope_policy_match(list(signatures)),
        )

    # ─── Card login (card_verifier.md §6.3, §6.4) ────────────────────────────

    async def verify_server_card(
        self,
        server_card_pubkey: str,
        origin: str,
        required_capability: str = "auth_request",
        now: Optional[str] = None,
    ) -> "ServerCardVerificationResult":
        """§6.4 — who is asking, for a login request or service metadata."""
        return await _login.verify_server_card(
            self._login_deps(), server_card_pubkey, origin, required_capability=required_capability, now=now
        )

    async def verify_login_response(
        self,
        response: dict[str, Any],
        request: dict[str, Any],
        expected_origin: str,
        now: Optional[str] = None,
        max_response_age_seconds: int = 300,
        clock_skew_seconds: int = 60,
    ) -> "LoginVerificationResult":
        """§6.3 — the site's check of a login response."""
        return await _login.verify_login_response(
            self._login_deps(),
            response,
            request,
            expected_origin,
            now=now,
            max_response_age_seconds=max_response_age_seconds,
            clock_skew_seconds=clock_skew_seconds,
        )

    def _login_deps(self) -> "_login.LoginDeps":
        with_chain = (
            self if self.config.return_chain else CardVerifier(dataclasses.replace(self._raw_config, return_chain=True))
        )
        return _login.LoginDeps(
            rpc=self.config.rpc,
            ipfs=self.config.ipfs,
            config=_login.login_config(self.config),
            verify_card=self.verify_card,
            verify_envelope=with_chain.verify_envelope,
        )

    async def verify_card(
        self, card_address: str, options: Optional[VerifyCardOptions] = None
    ) -> CardVerificationResult:
        signing_timestamp = (
            options.as_of if options is not None and options.as_of is not None else _now_iso()
        )
        errors: list[VerificationError] = []

        # Stage 1 is skipped for verify_card
        # Stage 2: fetch card entry and primary card doc starting from the given address
        card_entry = await self.config.rpc.get_card_entry(card_address)
        if not card_entry or not card_entry.exists:
            return self._skipped_result(
                card_address,
                [
                    VerificationError(
                        stage=2, code="CARD_NOT_FOUND", message=f"Card not found: {card_address}"
                    )
                ],
            )

        # For verify_card, we skip the sub-card doc path and go straight to the chain walk.
        # We need the card's CardDocument to start the chain walk.
        # The card IS the "primary" card — derive content key from recipient_pubkey (unknown here).
        # Per spec §6.2: Stage 2 is skipped (scope_clean: "skipped"), start from Stage 3 directly.
        # We still need a CardDocument to pass to Stage 3. We fetch log_head_cid from IPFS,
        # but we can't decrypt it without the pubkey. So we use a fallback: for verify_card,
        # scope_clean is "skipped" and we synthesize a minimal doc from on-chain data.
        # Stage 3 chain walk requires ancestry_pubkeys from the card doc, which means we
        # need the pubkey. For verify_card, we accept the chain walk starting from the card
        # directly — if the card itself is a trusted root, chain_reaches_trusted_root = true.

        is_trusted_root = card_address in self.config.trusted_roots or (
            await self.config.rpc.is_policy_authorizer(card_address)
        )

        # Stage 3 result: simplified chain for verify_card (can't walk without pubkey)
        chain_addresses = [card_address]

        # verify_card cannot decrypt any CardDocument (no pubkey available for the given
        # address alone), so no chain data is ever resolved here — chain is always empty
        # unless the caller provides a pubkey, which enables real chain population.
        chain: list[ChainLink] = []
        real_chain_reaches_trusted_root: bool | Literal["skipped"] = is_trusted_root
        real_chain_addresses: list[str] = chain_addresses

        if options is not None and options.pubkey:
            pubkey_bytes = _b64url_decode(options.pubkey)
            derived_address = keccak256(pubkey_bytes)

            if derived_address != card_address:
                errors.append(
                    VerificationError(
                        stage=3,
                        code="ADDRESS_BINDING_MISMATCH",
                        message=f"Supplied pubkey does not correspond to card_address: {card_address}",
                    )
                )
                # chain stays [], real_chain_reaches_trusted_root stays is_trusted_root
            else:
                content_key = hkdf_sha3_256(pubkey_bytes, "card-content-v1")
                try:
                    card_doc = await decrypt_card_head(card_entry.log_head_cid, content_key, self.config.ipfs)

                    stage3 = await verify_stage3(
                        card_doc, card_address, self.config.rpc, self.config.ipfs, self.config, pubkey_bytes
                    )
                    errors.extend(stage3.errors)
                    chain = stage3.chain
                    real_chain_reaches_trusted_root = stage3.chain_reaches_trusted_root
                    real_chain_addresses = stage3.chain_card_addresses
                except Exception as e:
                    code = e.code if isinstance(e, CardProtocolError) else "DECRYPTION_FAILED"
                    errors.append(VerificationError(stage=3, code=code, message=str(e)))
                    # chain stays [] — decryption/parse failure falls back to today's behavior

        # Stage 4: revocation check. Uses the real decrypted chain when options.pubkey
        # resolved one above; falls back to the content-less stub (revocation.status:
        # "unknown", card_verifier.md §7.4 "verify_card limitation") otherwise. Must run
        # after the pubkey branch, matching the JS verifier.
        stage4 = await verify_stage4(
            chain if chain else [ChainLink(card_address=card_address, public_key="", card_content={})],
            signing_timestamp,
            self.config.rpc,
            self.config,
        )

        # Stage 6: annotations
        stage6 = await verify_stage6(
            chain_addresses, self.config.rpc, self.config.ipfs, self.config
        )

        all_errors = errors + stage4.errors + stage6.errors

        return CardVerificationResult(
            signer_card=card_address,
            signature_valid=None,
            protocol_version=PROTOCOL_VERSION_0_1,
            scope_clean="skipped",
            chain_reaches_trusted_root=real_chain_reaches_trusted_root,
            chain_card_addresses=real_chain_addresses,
            app_card_chain_valid="skipped",
            revocation=stage4.revocation,
            was_valid_at_signing_time=stage4.was_valid_at_signing_time,
            is_currently_valid=stage4.is_currently_valid,
            log_updates=stage4.log_updates,
            policy_compliant="skipped",
            policy_match=evaluate_policy_match(chain, self.config.conditions),
            press_subsequently_revoked=False,
            non_compliance_reported=False,
            addressed_to_verifier=False,
            errors=all_errors,
            annotations=stage6.annotations,
            **({"chain": chain} if self.config.return_chain else {}),
        )

    async def _verify_signature_entry(
        self,
        entry: dict[str, Any],
        payload: dict[str, Any],
        signing_timestamp: str,
    ) -> SignatureVerificationResult:
        errors: list[VerificationError] = []

        # Stage 1 — CardProtocolError from invalid key/signature length propagates uncaught,
        # matching the JS implementation's no-op try/catch that only rethrows.
        signature_entry = SignatureEntry(
            public_key=entry["public_key"],
            signature=entry["signature"],
            key_scheme=entry.get("key_scheme"),
        )
        s1 = verify_stage1(signature_entry, payload)
        public_key_bytes = s1.public_key_bytes
        signature_valid = s1.signature_valid

        signer_card = keccak256(public_key_bytes)

        # Stage 2
        stage2 = await verify_stage2(
            public_key_bytes,
            self.config.rpc,
            self.config.ipfs,
            SimpleNamespace(
                app_certification_root=self.config.app_certification_root,
                login_service_certification_root=self.config.login_service_certification_root,
                max_chain_depth=self.config.max_chain_depth,
                accepted_attestation_levels=self.config.accepted_attestation_levels,
                # Stage 2 step 7's message type: a messaging-protocol payload's `type`, else the
                # generic signed document's `message`.
                message_type=payload["type"] if isinstance(payload.get("type"), str) else str(payload.get("message")),
            ),
        )
        errors.extend(stage2.errors)

        if stage2.scope_clean is False and not stage2.primary_card_doc:
            # Hard rejection: skip stages 3-5. No CardDocument was ever resolved, so
            # there is no chain data to compute policy_match from beyond "not found".
            return self._build_result(
                signer_card,
                signature_valid,
                stage2.scope_clean,
                "skipped",
                stage2.app_card_chain_valid,
                errors,
                revocation=_unknown_revocation(),
                was_valid_at_signing_time="skipped",
                is_currently_valid="skipped",
                log_updates=[],
                policy_compliant="skipped",
                chain=[],
                app_card_branch=stage2.app_card_branch,
            )

        # Stage 3
        # The walk starts from the primary card's own document, so it must also start from
        # the primary card's own address — not stage2.signer_card, which identifies the
        # sub-card that actually signed (used below for the result's signer_card field).
        # A sub-card has no ancestry of its own; only the primary does.
        assert stage2.primary_card_doc is not None
        start_doc = stage2.primary_card_doc
        start_pubkey = stage2.primary_card_pubkey
        assert start_pubkey is not None
        start_address = keccak256(start_pubkey)
        stage3 = await verify_stage3(
            start_doc, start_address, self.config.rpc, self.config.ipfs, self.config, start_pubkey
        )
        errors.extend(stage3.errors)

        if stage3.chain_reaches_trusted_root is False and any(
            e.code in ("DECRYPTION_FAILED", "ADDRESS_BINDING_MISMATCH") for e in stage3.errors
        ):
            # Hard rejection mid-chain: skip stages 4-5. stage3.chain is partial (as far as
            # the walk got before the failure) — still exposed/used per the plan's decision
            # to keep partial chains rather than discard them.
            return self._build_result(
                signer_card,
                signature_valid,
                stage2.scope_clean,
                stage3.chain_reaches_trusted_root,
                stage2.app_card_chain_valid,
                errors,
                revocation=_unknown_revocation(),
                was_valid_at_signing_time="skipped",
                is_currently_valid="skipped",
                log_updates=[],
                policy_compliant="skipped",
                chain=stage3.chain,
                app_card_branch=stage2.app_card_branch,
            )

        # Stage 4. Reuses Stage 3's already-fetched-and-decrypted `chain` (no second
        # IPFS fetch pass) — see stage4.py's doc comment for how content + the
        # on-chain event-log replay are combined.
        stage4 = await verify_stage4(
            stage3.chain, signing_timestamp, self.config.rpc, self.config
        )
        errors.extend(stage4.errors)

        # Stage 5
        card_entry = await self.config.rpc.get_card_entry(signer_card)
        policy_compliant: bool | None | Literal["skipped"] = "skipped"
        press_subsequently_revoked = False
        non_compliance_reported = False

        if card_entry and card_entry.exists:
            raw_bytes = await self.config.ipfs.fetch(card_entry.log_head_cid)
            stage5 = await verify_stage5(
                start_doc,
                card_entry,
                signer_card,
                card_entry.log_head_cid,
                raw_bytes,
                self.config.rpc,
                self.config.ipfs,
                SimpleNamespace(registry_endpoint=self.config.registry_endpoint),
            )
            errors.extend(stage5.errors)
            policy_compliant = stage5.policy_compliant
            press_subsequently_revoked = stage5.press_subsequently_revoked
            non_compliance_reported = stage5.non_compliance_reported

        # policy_match: computed from Stage 3's already-walked chain data (Task 1) —
        # no second chain walk or IPFS fetch pass, per the plan's "avoid reproducing
        # logic" decision. Computed regardless of `return_chain`, which only controls
        # whether the chain itself is exposed on the result.
        policy_match = evaluate_policy_match(stage3.chain, self.config.conditions)

        # Stage 6
        stage6 = await verify_stage6(
            stage3.chain_card_addresses, self.config.rpc, self.config.ipfs, self.config
        )
        errors.extend(stage6.errors)

        return SignatureVerificationResult(
            signer_card=signer_card,
            signature_valid=signature_valid,
            scope_clean=stage2.scope_clean,
            chain_reaches_trusted_root=stage3.chain_reaches_trusted_root,
            chain_card_addresses=stage3.chain_card_addresses,
            app_card_chain_valid=stage2.app_card_chain_valid,
            revocation=stage4.revocation,
            was_valid_at_signing_time=stage4.was_valid_at_signing_time,
            is_currently_valid=stage4.is_currently_valid,
            log_updates=stage4.log_updates,
            policy_compliant=policy_compliant,
            policy_match=policy_match,
            press_subsequently_revoked=press_subsequently_revoked,
            non_compliance_reported=non_compliance_reported,
            addressed_to_verifier=False,
            errors=errors,
            annotations=stage6.annotations,
            app_card_branch=stage2.app_card_branch,
            **({"chain": stage3.chain} if self.config.return_chain else {}),
        )

    def _build_result(
        self,
        signer_card: str,
        signature_valid: bool,
        scope_clean: bool | Literal["skipped"],
        chain_reaches_trusted_root: bool | Literal["skipped"],
        app_card_chain_valid: bool | Literal["skipped"],
        errors: list[VerificationError],
        *,
        revocation: RevocationStatus,
        was_valid_at_signing_time: bool | Literal["skipped"],
        is_currently_valid: bool | Literal["skipped"],
        log_updates: list[Any],
        policy_compliant: bool | None | Literal["skipped"],
        chain: list[ChainLink],
        app_card_branch: Optional[Literal["login_service", "other"]] = None,
    ) -> SignatureVerificationResult:
        return SignatureVerificationResult(
            signer_card=signer_card,
            signature_valid=signature_valid,
            scope_clean=scope_clean,
            chain_reaches_trusted_root=chain_reaches_trusted_root,
            chain_card_addresses=[link.card_address for link in chain],
            app_card_chain_valid=app_card_chain_valid,
            revocation=revocation,
            was_valid_at_signing_time=was_valid_at_signing_time,
            is_currently_valid=is_currently_valid,
            log_updates=log_updates,
            policy_compliant=policy_compliant,
            policy_match=evaluate_policy_match(chain, self.config.conditions),
            press_subsequently_revoked=False,
            non_compliance_reported=False,
            addressed_to_verifier=False,
            errors=errors,
            annotations=[],
            app_card_branch=app_card_branch,
            **({"chain": chain} if self.config.return_chain else {}),
        )

    def _skipped_result(
        self, card_address: str, errors: list[VerificationError]
    ) -> CardVerificationResult:
        return CardVerificationResult(
            signer_card=card_address,
            signature_valid=None,
            protocol_version=PROTOCOL_VERSION_0_1,
            scope_clean="skipped",
            chain_reaches_trusted_root="skipped",
            chain_card_addresses=[],
            app_card_chain_valid="skipped",
            revocation=_unknown_revocation(),
            was_valid_at_signing_time="skipped",
            is_currently_valid="skipped",
            log_updates=[],
            policy_compliant="skipped",
            policy_match=evaluate_policy_match([], self.config.conditions),
            press_subsequently_revoked=False,
            non_compliance_reported=False,
            addressed_to_verifier=False,
            errors=errors,
            annotations=[],
            **({"chain": []} if self.config.return_chain else {}),
        )

    def _aggregate_envelope_policy_match(
        self, signatures: list[SignatureVerificationResult]
    ) -> Optional[PolicyMatchResult]:
        """Aggregates policy_match across signatures as an OR on `matched`; when
        none matched, prefers surfacing `field_mismatch` over `no_policy_match`
        if any signature saw one, since it's the more specific/informative
        reason."""
        if not self.config.conditions:
            return None
        if any(s.policy_match is not None and s.policy_match.matched for s in signatures):
            return PolicyMatchResult(matched=True)
        any_field_mismatch = any(
            s.policy_match is not None and s.policy_match.reason == "field_mismatch"
            for s in signatures
        )
        return PolicyMatchResult(
            matched=False,
            reason="field_mismatch" if any_field_mismatch else "no_policy_match",
        )
