# Private card format, Phase 5 summary (steps 5.1 to 5.4)

Branch `claude/press-subcards-5-4`. Specs frozen at 0.9 (`private_card_format.md`, `press_registry.md`); no spec or code was edited for this review.

## 1. Verification run

| Check | Result |
|---|---|
| `press-core`: vitest | 17 files, 245 tests passed |
| `press-core`: `tsc --noEmit` | clean |
| `press-service`: vitest (node and workerd projects) | 3 files, 212 tests passed |
| `press-service`: `tsc --noEmit` | clean |

Note: there are two `SPEC-QUESTIONS.md` files (`press-core`, `press-service`), not three. The press-service file holds the 5.2, 5.3 and 5.4 sections, so the merge below covers all four steps.

## 2. Merged spec questions

Priority: A = blocking for Phase 6, B = security-relevant, C = editorial. [OWNER] = needs David. The conservative resolution is what the code already does unless noted.

### A. Blocking for Phase 6

1. **[OWNER] Q-policy-source / Q-policy-members.** No policy content schema (only `parties` in 4.8; nothing for `deletion_permissions`, `subcard_*`, `open_offer_limits`, `accept_t1`, `allow_open_offers`, auditors). The production provider fails closed (`POLICY_UNKNOWN`), so no real press can accept a card. Phase 6 needs a schema and an ancestor-key reader. Proposal: add one policy content schema to PCF 4.8 (unknown members refused) in a 0.10 spec round. Needs David because it adds spec surface.
2. **Q-none-prefix.** Spec shows `zQmaLb9...`; the pinned library only accepts `Qm...`. The code uses the library form on the wire. Verifiers in 6.1 must use the same form. Resolution: spec states the library form is on the wire and `z` is only display. Editorial in effect, blocking for interop, so decide before 6.1.
3. **Q-sealed-key and Q-prev-key.** Envelope form of `sealed_keys` and the `prev_sealed_key` field are not in the spec. Clients (wallet-sdk) must build exactly these. Resolution: keep the code reading; promote to spec 4.4 and 7.2.
4. **Q-offer-core.** The offer core schema lives in the design document, not 4.8. Verifier 6.1 and link holders need it. Resolution: copy the Q-offer-core reading into the spec.
5. **Q-offer-fields, Q-offer-contexts, Q-contexts.** The signature contexts and hash labels the code invented (`mcp/offer/v1/publish`, `mcp/offer/v1/delete`, `mcp/deletion/v1/receipt`, `mcp/deletion/v1/agreement`, `mcp/revocation/v1/order-hash`, `mcp/log/v1/node`, `mcp/log/v1/empty`) are not in the 4.0 tables. Verifiers must match them. Resolution: add them to 4.0.
6. **Q-deletion-entry.** The public deletion entry shape, `reason` code list and `expires_at` cap are open. Resolution: keep `{kind, net, obj, order_hash, prev}`; fix the reason list in 6.1.
7. **Q-attest-proof (T2) and Q-dns-admin.** No attestation proof format and no DNS-admin primary format. Code fails closed (T2 refused without an injected verifier; DNS-admin via a policy flag). Resolution: ship alpha with T1 only and `dns_admin` as policy flag; define T2 later.
8. **Q-app-list.** `AppEntry` shape and `branch` default. Resolution: adopt the code shape in 4.8; needed by wallet-service in 6.3.
9. **Q-notice-sealing, Q-notices.** Notices are stored plain in the security queue (a stub). Rows 127, 155 and 73 (mailbox, 6.x) must replace this. Resolution: wallet-service step seals them; until then no notice carries secrets.
10. **Q-key-ref and recovery-signed updates.** Update requests with `signer: recovery` are refused (`RECOVERY_UPDATE_NOT_SUPPORTED`) in 5.2; Q-recovery-key-ref covers the header reading for recovery rotation. Wallet recovery flow in 6.3 needs the final reading. Resolution: keep, confirm with 6.3 design.

### B. Security-relevant

11. **Q-storage-key-takeover.** The standby needs the same storage key; the backup key must stay separate. **[OWNER]** operator custody decision (who holds the storage key). Resolution: say so in PR 8.6; keep the keys apart.
12. **[OWNER] Q-clock-clamp.** Trust-reducing writes clamp the certificate time to the last certified time and raise `clock_skew_clamped`. The choice of 2 minutes of tolerance is ours. Resolution: keep 2 min; David to confirm.
13. **Q-authorised.** Everything before authorisation returns generic `REFUSED`, with `CLOCK_SKEW` the only exception. Conservative; keep.
14. **Q-cooldown and Q-freeze-renewal.** The 30-day cooldown starts at the end of any freeze, per signer for the issuer; one renewal by the same signer. Keep; flag to David because it controls how the issuer can freeze (policy matter). **[OWNER]** only if he wants a different renewal rule.
15. **Q-regex-engine.** Regex accepted only if 256 characters or fewer and free of nested quantifiers, back-references, look-around. Stricter than RE2 on purpose. Keep.
16. **Q-epoch-e4.** E4 (rotation required on a compromise bump) keyed on `rotation_kind` other than `routine`. Keep.
17. **Q-sealing-seq-hint, Q-sealing-expired.** `SEALING_KEY_STALE` hint and the rule that an expired key still opens until replaced, except that trust-reducing requests always pass. Sealing secrets are not backed up, so a restored press publishes a fresh set. Keep.
18. **Q-subcard-private.** The press keeps a private record per sub-card (key, holder card, app card) to check deregistration. This is more than "hash only". Resolution: keep; the alternative (the order carries the document and the press compares its hash) removes the stored key. **[OWNER]** decides if "press holds nothing" is a hard rule.
19. **Q-offer-key-stale (row 45) and Q-offer-restore.** The press cannot see an issuer content-key change, so row 45 is not claimed. After a restore all counted offers freeze until the issuer confirms. Keep; row 45 needs a spec decision (see section 3).
20. **Q-claim-notice.** The issuer learns of a claim only through the issued-card index. Keep.
21. **Q-recertify, Q-pending-update.** The standby does not re-run the PR 6.1 policy checks (needs 1). Updates on a pending entry are refused except a revocation. Keep.
22. **Q-envelope-deletion-issuer, Q-recovery-envelope, Q-issued-index, Q-date-correction, Q-hold-id, Q-allowances, Q-recovery-capacity, Q-trust-reducing, Q-closed, Q-status-public, Q-gap-lost-leaves, Q-journal, Q-backup-shape.** Conservative readings are in the file; none changes a wire format used in Phase 6 except Q-issued-index and Q-recovery-envelope (SDKs must produce the recovery envelopes). Keep.

### C. Editorial

23. Q-update-kind (header always shows 500), Q-service-endpoint (URI template `{card}`), Q-alsoknownas (optional member after a move), Q-pad (content padding encoding), Q-aad-header (AEAD covers only `aad`), Q-envelope-layout, Q-auditors (separate input, no schema member), Q-versiontime (equal times allowed), Q-recovery-entry, Q-card-id-input, Q-one-entry, Q-record-hash, Q-list-age, Q-effective-merge. Resolution: write the code's reading into the spec in the next editorial pass. Q-proof-length is resolved in 0.9.

## 3. Test matrix cross-check (rows with phase 5)

The matrix has 274 rows; 191 are phase 5 (188 from the original table plus 268 to 270). Status comes from the two READMEs and a check of test names.

- **Done (165):** 1, 2, 4, 5, 6, 8, 9, 12, 14, 15, 16, 17, 18, 19, 24, 27, 29, 30, 32 to 35, 39, 40, 41, 42, 44, 46 to 59, 64 to 66, 68 to 72, 74 to 76, 79, 81, 85 to 99, 101 to 104, 109, 110, 113, 115, 116, 118 to 121, 123, 124, 126, 131 to 135, 138, 140, 141, 143 to 145, 148 to 154, 157 to 161, 164, 165, 169, 171 to 175, 177 to 180, 185, 187, 190, 193 to 199, 201, 203, 208, 210 to 212, 217, 218, 219, 220, 222 to 226, 228, 231, 234, 236, 237, 239 to 243, 246, 247, 249, 253, 254, 256, 257, 268 to 270. Rows 118, 121, 123, 149, 179, 180, 224 and 247 are done in code; their human parts are in section 4. Rows 172, 173 and 185 are not listed in a README but have named tests in `press-core/test/did.test.ts`.
- **Partial (20):** 13 (checkpoint timing is service level, passes there), 112 and 117 (deadlines and mixed-order cases untested), 125 (production class has no test hooks: checked in DO), 162 and 232 (no head cache), 170, 176, 182, 183, 189, 221, 244 (chain evaluation with real certificates is 6.x), 200 (done in 5.4, sub-card half), 206 (library half; the `ver` CI half is 6.1), 227 (known-site allowance not wired), 229, 235, 238 (full state model missing), 248 (behaviour test not written).
- **Deferred (4):**
  - 31 and 84: the re-seed rule with a deregistration certificate is not wired. To 6.x with the wallet restore path.
  - 45: the press cannot see an issuer content-key change (Q-offer-key-stale). Needs a spec decision.
  - 60: timing correlation has no measurement harness (record-only row).
- **Human rehearsals in phase 5:** 181 (with 179, 180, 222, 224), 207. Other human parts: 118 and 149 (restore drill on a separate Cloudflare account), 224 (three committee keys), 123 (off-site key held elsewhere), 245, 168, 191 and 230 (phase 6 rows).
- **Rows deferred to Phase 6:** 83 rows (7, 10, 11, 20 to 23, 25, 26, 28, 36 to 38, 43, 61 to 63, 67, 73, 77, 78, 80, 82, 83, 127 to 129, 142, 155, 166, 168, 186, 191, 213 to 216, 230, 233, 245, 250, 255, 258 to 267, 271 to 274 and the rest of the `ver`, `wsdk`, `wsvc` and `e2e` rows). Rows 61 and 186 are placeholders.

## 4. Divergences from the frozen spec 0.9

- **Version labels stale:** `press-core/package.json` description and `press-core/README.md` say "0.8"; `press-core/SPEC-QUESTIONS.md` says "frozen at 0.8". Specs are 0.9 now. Labels only.
- **Q-none-prefix:** the code writes `Qm...`, not the spec's `zQm...` (spec text kept as a constant and checked in test 85).
- **Q-service-endpoint:** DID `service` URL is a template, not a concrete URL with the card id (PCF 4.8).
- **Q-alsoknownas:** an optional `alsoKnownAs` member exists although 4.8 says "exactly these members".
- **Q-aad-header:** the AEAD authenticates `aad` only (the header is bound by the blob hash and commitment), as the text reads, but unlike the spike.
- **Q-envelope-layout:** HKDF expansion of the 32-byte env seed to 64 bytes of randomness, which 4.0 does not define.
- **Q-update-kind:** the header always carries 500; the real code is only in the proof part.
- **Q-auditors:** auditors are a separate input, not a policy member (4.8 has none).
- **Q-contexts:** seven signing contexts and hash labels are not in the 4.0 tables (see item 5).
- **Q-deletion-entry:** the public deletion entry is not a 4.1 registry entry.
- **Q-key-ref:** recovery-signed update requests are refused in 5.2; PCF 7.2 describes them.
- **Not implemented from PCF:** the Ed25519 `did_methods` fallback, log capacity reserves in press-core (done in 5.3 in the service), the real policy source, the `requester_predicate` evaluation, T2 attestation, head cache and HTTP routing.
- **Plan text:** the matrix header still cites spec 0.8 and the 5.3 README branch names; the matrix totals line says 257 rows (274 including Phase 4 additions).
