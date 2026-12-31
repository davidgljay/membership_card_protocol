# How close is the private card format to existing identity standards?

**Status: written from general knowledge on 2026-12-30, not verified against current spec texts.** Phase 1.5 (below) verifies it. Treat spec status claims as likely, not certain.

## Short answer

The identifiers and keys are standards-based. The card itself, the sharing step and the registry are not, and some of those differences are deliberate (privacy). The most valuable gains are cheap: use X-Wing for the sealing combiner, make the card readable as a W3C Verifiable Credential envelope, and read KERI/ACDC before locking the format.

## Layer by layer

| Our piece | Closest standard | Fit | Notes |
|---|---|---|---|
| DID | W3C DID Core 1.0 (Recommendation) + `did:webvh` (DIF) | Conforms | The 1.1 ML-DSA part is a draft. |
| Card signatures | W3C Data Integrity; ML-DSA cryptosuite (`mldsa44-jcs-2024` is what the library uses; a draft) | Near | Using the VC Data Integrity proof format would let outside verifiers check signatures. |
| The card as a document | W3C Verifiable Credentials Data Model 2.0 (Recommendation, 2025) | Possible | A card could be a VC with our fields as `credentialSubject`, and the issuer and holder signatures as proofs. Costs some size; gains outside tooling. |
| Revocation | VC Bitstring Status List | Conflicts | The status list is public, so anyone sees revocation state. Our design hides it on purpose. Keep ours; do not claim conformance here. |
| Content-key sealing | HPKE (RFC 9180) with a hybrid KEM; X-Wing (CFRG draft, ML-KEM-768 + X25519) | Should adopt | Our combiner is home-made; X-Wing is exactly this pair and is in the noble library already. HPKE for JOSE/COSE is a draft. |
| Encrypted blob | JWE / COSE_Encrypt, or the W3C Confidential Storage (Encrypted Data Vaults) work | Different | Standard AEADs are not key-committing, which we need. We keep our own committing envelope; a JWE-style wrapper is optional. |
| Showing a card | OpenID4VP (presentation), SD-JWT VC, ISO 18013-5 mdoc | Different | Those present selected claims with the verifier knowing the issuer key. We send a DID + a sealed content key and the verifier opens the whole card. Not interoperable with wallets that speak OID4VP unless we add an adapter. |
| Issuing a card | OpenID4VCI | Different | Our issuer/holder exchange (three steps, holder generates the DID) is not OID4VCI. An adapter may be possible. |
| Registry of hashes | Transparency logs: Certificate Transparency style logs, C2SP tlog/witness formats (Tessera), IETF SCITT | Near | The press logs are append-only Merkle logs. Aligning checkpoint and witness formats with C2SP costs little and gains tooling. |
| Key history and pre-rotation | KERI (key event logs, pre-rotation, witnesses) | Same family | did:webvh borrows KERI's ideas. |
| Chain of trust between private cards | ACDC (Authentic Chained Data Containers) from KERI/ToIP | Closest relative | ACDC has chained credentials, graduated disclosure and revocation registries designed for privacy. Worth a careful read before we freeze the ancestor-list design; adopting it would be a large change. |
| Trust frameworks | ToIP, EU eIDAS 2 / EUDI wallet architecture | Not applicable now | Matters if a partner needs regulatory recognition. |

## Where we are deliberately different

- Private by default: the registry holds hashes only and revocation is not public.
- "Cannot open the latest version means do not rely on it."
- One content key per card, shared up a chain of ancestors.
- Presses host the encrypted blob; nothing is public except the DID log.

## Proposed Phase 1.5 (Sonnet research, no code)

Read the current texts of W3C VC 2.0, Data Integrity ML-DSA cryptosuites, X-Wing, HPKE and JOSE-HPKE, OpenID4VCI/VP, C2SP tlog, SCITT, and the KERI/ACDC specs. Produce `standards-matrix.md` with: verified status of each, concrete changes needed to conform, cost, and a recommendation per row. Then decide in Phase 4 which to adopt. I would adopt: X-Wing (now), VC 2.0 + Data Integrity envelope (decide), C2SP log formats (decide). I would not adopt: Bitstring Status List.
