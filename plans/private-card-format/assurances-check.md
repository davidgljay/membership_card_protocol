# Assurances check: membershipcard.io claims against spec 0.16, the alpha plan and the built code

Scope: read-only check of the public assurances A0 to A10 and the home page claims against `specs/private_card_format.md` (PCF) 0.16, `specs/press_registry.md` (PR), `plans/private-card-format/` (strategic-plan, security reviews, PCF section 14 accepted risks), `specs/ARCHITECTURE.md`, `specs/messaging_protocol.md`, `specs/process_specs/wallet_backup_and_recovery.md`, and the code in `press-core/`, `press-service/`, `card-verifier/`. The website was not read or edited; the wording below is taken from the summaries supplied.

Verdict key: broken, weakened in alpha, only after alpha, holds, unchanged.

## Summary table

| Claim | Verdict | One-line reason |
|---|---|---|
| A0 Prove and access (smart contract and IPFS) | Broken (wording) | No contract, no IPFS in alpha or beta. A verifier asks a press |
| A8 Can't watch you / "No single operator can see ..." | Weakened in alpha | One press reads every card; one person may run every role |
| Home: "No central membership database" | Weakened in alpha, wording at risk | One press holds every card's encrypted blob; one hash-only registry |
| Home: "The data belongs to your community, not to us" | Weakened in alpha | Operator and Cloudflare hold and can read the data; DID host is the operator's |
| A10 Long term (secp256r1 on-chain) | Broken (wording) | No chain, so no secp256r1 writes; ML-DSA-44 everywhere |
| Home: "Zero-knowledge backups of cards" | Needs rewording | Two different backups; neither is zero-knowledge in the strict sense |
| A4 Cards stay separate | Weakened (wording and design) | The DID host and the wallet service link cards; one DID per card holds |
| A6 Secure inbox | Only after alpha for the "outer envelope" wording; spec rewritten, relay not yet |
| A9 Many operators | Only after alpha | Alpha has n=1 press; notaries not in alpha |
| A3 Anonymous but verified (notaries) | Weakened in alpha | Notary-issued cards are not in alpha; the rest holds |
| A1, A2, A5, A7, "update or revoke whenever you like" | Holds, with caveats | See sections below |
| "Private and secure by default" | Weakened in alpha | True of the format, not of the alpha operator |
| "Relay system to keep activity obfuscated" | Only after alpha | Relay exists; Tor-for-all-outbound is not in the specs or code |
| "System for storing cards without a centralized database" | Weakened in alpha | Same as "no central membership database" |

## Broken or weakened first

### A0 Prove and access: BROKEN as worded

Claim: the verification library needs network access to a smart contract and IPFS.

Evidence:
- PCF section 1.1: "Presses host the encrypted cards, not IPFS". The registry is a hash-only log kept by presses (PR, introduction and 1.3).
- `specs/ARCHITECTURE.md` ADR-002 and the Arbitrum One registry contract are superseded; `plans/private-card-format/phase4-changelog.md` marks the chain, IPFS and on-chain press authorization as superseded, and `registry_contract.md` 0.8 as "not carried forward" (alpha: no chain; beta: press network).
- Code: `card-verifier` and `press-core` import no IPFS, ethers, viem or contract client (grep found nothing). The verifier takes `RegistryReader`, `BlobReader`, `ContentKeySource`, `PressClient`.
- The signed-attestation part still holds (ML-DSA-44 signatures, presentation bound to the verifier, PCF 2.2).

Design fix: none needed; the design is intentionally off-chain. The issue is only wording.

Suggested wording: "Prove and access. A card is a signed attestation. Anyone with the card can check it with the verification library, which needs network access to the card's press network and to the governance record it publishes. There is no blockchain and no IPFS involved."

Note: the verifier now also needs the content key (shown with the card) and a live head lookup with a fetch proof (PCF 8, risk 27), so "network access" is a real requirement, not an offline check.

### A8 Can't watch you: WEAKENED IN ALPHA

Claim: infrastructure roles are split so no single operator can see what cards you hold or how you use them; colluding relays could de-anonymize; many relays.

Evidence:
- PCF section 14 risks 1 and 2: "The operator, and the hosting provider (Cloudflare), can read every card and policy, and see each lookup" and "One operator may run the press, relay, wallet service, DID host, off-site store and committee, so the privacy separations ... do not apply".
- PCF section 8: "The hosting provider and its account holder: Everything the press can see"; "The press, for header fetches: which issuer ... fetches which card's header, and which verifier checks which card. In alpha it knows this anyway"; "The wallet service: Which cards share one wallet account".
- PR 1.3: "The press can read every card (it sees every content key during checks)".
- The press must also read every ancestor card (PCF section 8, "reader presses gain lasting access").
- Beta only partly fixes it: two presses read each update, and "after ten updates nearly every press has held the key at some point" (PCF section 8). Presses cannot prove they discarded keys (risk 6). So even in beta the claim "no single operator can see" is true only in the weaker sense that no single press sees everything, and a colluding pair does.

Design fix (possible): none for alpha; the single trusted press is the plan. For beta, reader-press assignment by rule helps but is not a hiding guarantee.

Wording fix (needed, split into two statements):
- Alpha page: "In the alpha test, one operator runs the press that checks cards, and can read every card and every lookup. Alpha communities choose to trust that operator."
- Target statement (beta): "The design splits infrastructure roles so that no single operator sees which cards you hold or how you use them. If operators collude, they can learn more. There are many relays, so a single relay cannot do this alone."
- Home page: replace "No single operator can see who holds a card or what they choose to do with it" with "By design, no single operator in the finished network sees who holds a card or what they do with it. During the alpha, one trusted operator can."

### Home: "No central membership database": WEAKENED IN ALPHA (and wording risk later)

Evidence:
- Alpha: one press stores every encrypted card blob, every DID log, every mailbox list, every offer and the hash-only registry in one Durable Object (`press-service/README.md`, PR 1.3). That is a central store of all cards, readable by the operator (risk 1).
- Even structurally: the registry is a single hash-only log with one writer in alpha (PR 3, 1.3). In beta it is a replicated log across n=6 presses, which is still a shared registry, though federated and encrypted.
- What does hold: cards are encrypted so the store is not a readable membership list for outsiders; the registry lists hashes only and entries cannot be mapped to DIDs by a scanner (PCF section 8, W67 DID read rule); there is no "list members of a policy" operation (PR and notary review X7: "the hashed-DID registry cannot be enumerated by policy").
- The press does keep, per issuer, an issued-card index sealed to the issuer's recovery receiving key (PCF test 130), and per primary a mailbox recipient list (PCF section 8, M7). These are lists of cards, though not readable by the press where sealed.

Design fix: not feasible in alpha.

Wording fix: "There is no central membership database that a platform owner can browse. Cards are stored encrypted, and the registry holds only hashes. During the alpha, one trusted press stores all encrypted cards and can read them." For the home page: "No central membership database" can stay only with the alpha caveat on the assurances page; otherwise use "No readable central membership database."

### Home: "The data belongs to your community, not to us": WEAKENED IN ALPHA

Evidence:
- PCF section 3 (DID host): "The host for now is `did.membershipcard.io`" and PR governance record lists `did_hosts: ["did.membershipcard.io"]`. The DID host name is tied to the legal entity that owns the domain. DIDs are portable, so the host can move, and an issuer-controlled SCID does not change (PCF 3.2); a move is a governance act (PCF test 141: new DID hosts take effect after the delay).
- The press (Cloudflare Durable Object) holds the encrypted data and the operator holds the press keys, the backup key and the off-site credentials (`press-service/src/backup.ts`: "the operator holds it with the off-site credentials").
- Keys are held by the holder and the issuer; the content key is the real ownership: "Holder and issuer both back up the content key" (PCF 1.1, section 5). The operator does not hold content keys at rest (PCF 1.1: presses never keep a content key), but can capture them transiently (risk 1, 6).
- Deletion works: a holder or policy-named party can order deletion of old versions, but "deleted content survives with anyone who saved it" (risk 12) and the latest version is never deletable (PCF 1.1).
- The committee, the independent holder and the governance record are controlled by the operator in alpha; one person may hold two of three committee keys (risk 23).

Design fix: before beta, move the DID host to a neutral holder (PCF section 3, Phase 0 Q5 says this is planned) and have the community own the policy root.

Wording fix: "Your community's data is encrypted with keys your community holds. We cannot read it at rest. During the alpha we run the infrastructure and, while checking cards, can see them." Home page option: "The data belongs to your community, not to us: it is encrypted with keys we do not keep." Avoid the unqualified original wording until the alpha caveat is shown.

### A10 Long term: BROKEN as worded (secp256r1 on-chain)

Claim: ML-DSA-44 and ML-KEM-768 for card signatures and messages; on-chain registry writes classical secp256r1 with a migration path.

Evidence:
- No chain exists in alpha or beta (strategic-plan.md; PR 1.3). ADR-012 (secp256r1, RIP-7212) is superseded with the contract (`registry_contract.md`).
- All press signatures, certificates, governance records and checkpoints are ML-DSA-44 (PR sections 3.2, 5.7, 8, 8.1).
- Content sealing: PCF 4.4 says "ML-KEM-768 with X25519 in a hybrid (X-Wing ...)". So messages and key envelopes are hybrid, not ML-KEM-768 alone, and not purely post-quantum. Soft point: the hybrid is stronger against a flaw in either scheme.
- did:webvh: PCF 3.4 uses ML-DSA-44 with an Ed25519 update-key fallback "switched on only by a governance record". If the fallback is used, outside tools see a classical key (PCF 3.4, "The fallback weakens the post-quantum position of outside tools only"). Risk 11: relies on a draft DID method.
- Hashes: SHA-256 for webvh SCIDs (multihash) and SHA3-256 for HKDF; both fine for post-quantum purposes.
- The wallet keyring and key exchange: the passkey that unlocks the keyring is classical (WebAuthn). That is outside A10's wording but is a classical dependency worth stating.

Design fix: none.

Wording fix: "Long term. Card signatures use ML-DSA-44 and card messages use a hybrid of ML-KEM-768 and X25519, so they are designed to survive quantum computers. The press network signs its certificates with ML-DSA-44 as well. There is no blockchain. Card identifiers (DIDs) use the draft did:webvh 1.1 method, with a classical-key fallback that can be enabled by governance if the draft stalls."

### "Zero-knowledge backups of cards": NEEDS REWORDING

There are two different backups; the phrase fits only one.

1. Holder keyring backup (A5): encrypted keyring blob with the keyring key derived from passkey plus a service secret (`ARCHITECTURE.md` ADR-009, ADR-009-AMEND). The wallet service stores the blob and cannot read it. This is "zero-knowledge" in the usual sense (the host holds ciphertext only). Evidence: `wallet_backup_and_recovery.md` header (keyring holds each card's content key, DID, recovery material; `wallet_id` random); PCF risk list shows the "wallet service cannot read the keyring or forge a manifest" (section 8).
2. Press off-site journal backup (PR 10.1, `press-service/src/backup.ts`): the journal is encrypted before it leaves the press under a key the operator keeps with the off-site credentials. The off-site store sees ciphertext (zero-knowledge to the store); the operator who holds the key can read it. The backup also holds plaintext-equivalent of everything the press holds (content parts are encrypted by the card's own content key, so the backup holds encrypted cards; but DID logs, mailboxes and offers are press data). It is a disaster-recovery copy, not a holder backup.
3. Issuer and holder content-key backups (PCF section 5) are separate again.

Nothing here is a zero-knowledge proof system; "zero-knowledge" is used in the "storage provider learns nothing" sense.

Design fix: none.

Wording fix: "Encrypted backups of your cards and keys. The backup service stores only data it cannot read; the key to open it is kept with you (passkey). The press operator also keeps an encrypted off-site copy of the network's records for disaster recovery." Prefer "Encrypted backups the host cannot read" to "zero-knowledge" unless the jargon is explained.

### A4 Cards stay separate: WEAKENED (wording) with design points

Claim: each card has its own keypair and address; no shared identifier or directory linking a holder's cards; behavioural correlation possible.

What holds:
- Each card is its own did:webvh DID with its own keys; the registry id is `H("mcp/card/v1/id", scid)` and the registry holds no list tying cards to a holder (PCF 4.0, 8; risk 13 on timing).
- Sub-cards have no DID, blob, content key or directory in the primary card; the primary holds only `subcard_epoch` (PCF section 9; design-subcards-open-offers.md B1).
- `wallet_id` is random, replaceable and "not a card id, never a holder, never registered" (design doc 1.2, M6; PCF test 128).
- PCF test 202 / W67: DID logs are served only with the DID or a proof, so a registry scan cannot map entries to DIDs.

What does not hold, or must be stated:
- Wallet service: "Which cards share one wallet account, device and card links" (PCF section 8). The wallet service is a shared holder-level identifier (the account, `wallet_id`) that links all of a holder's cards, even though it is not a card id. The assurance "no shared identifier ... linking a holder's cards" is false for the wallet service operator, and in alpha the same person may run it.
- Primary DID plus sub-cards: sub-cards of one primary are linked by the primary DID to any verifier that opens a sub-card statement ("a verifier of a sub-card statement needs the primary card opened ... the signer presents ... sealed primary content key", design doc 1.x). So all sub-cards under one primary are linkable to each other by the party shown them. The "one primary DID plus sub-cards" model is a shared identifier across those sub-cards by design.
- A device sub-card model means a verifier shown a sub-card statement learns the primary DID, and the DID is the same across every site: "They can link the person across sites by the DID" (PCF section 8, risk 7).
- Ancestors: every card shown carries the issuer and policy ancestor list and key access (risk 8).
- Key envelopes in a header go to the issuer and policy-named parties (PCF 4.3), so an issuer who issues two of your cards can link them if she issues both (not new, but should be stated).
- The press in alpha sees every card, every `sub_obj` verification query and every fetch (PCF section 8), so it can correlate.
- The did:webvh host (`did.membershipcard.io`) serves each DID's log, so the host operator sees every fetch of a DID log by IP, and DIDs are on one domain (a "directory", though keyed by SCID, with log reads gated by W67).

Design fix (optional): keep sub-cards for device use; for cross-community separation, use separate primary DIDs per community and do not tie them in the wallet service beyond the account.

Wording fix: "Cards stay separate. Each card has its own keys and its own identifier, and there is no public directory that connects one person's cards. Cards you show are linked by the party you show them to; sub-cards of one card are linked to their parent; and the wallet service that backs up your keys knows which cards share your account. Behaviour (timing, devices) can still be used to correlate cards."

### A6 Secure inbox: ONLY AFTER ALPHA (spec rewritten, code not)

Claim: end-to-end encrypted to a card; the outer envelope reveals only the recipient card hash.

Evidence:
- PCF 9 lists "messaging and login" among documents "still to change if adopted"; `messaging_protocol.md` 0.2 was only amended for address model and offers (header). The card hash is now `H("mcp/card/v1/id", scid)`; `route_id` appears on the wire (design doc: "only `route_id` appears").
- The new design adds a press-hosted notice mailbox sealed to the primary's receiving key and device sub-card KEM keys (design doc section 1.11, 1.12). The press then knows each card's device keys and sees mailbox fetches (PCF section 8: "A press, for mailbox lists").
- The relay (`relay/`) is a separate component and code exists (relay/ has no change in this branch).

Wording fix: keep A6, but change "recipient card hash" to "an opaque recipient identifier" so it is not tied to the old `keccak256(pubkey)` card address; say "In alpha, the press that hosts your notices can see which of your devices collect them."

### A9 Many operators: ONLY AFTER ALPHA

Evidence: alpha n=1, f=0 (PR 1.3); beta n=6, q=4. Notaries and their enclave are marked "not in alpha" and frozen (phase4-changelog, notary_host.md 0.2). Governance record lists presses; wallet services and relays exist as separate code but A9's "authorized by cards" wording for notaries and wallets is not built: press authorization is by governance record, not by cards (PR 8.1; the old `approved_presses` is removed, review-1 inventory row).

Wording fix: "Many operators. The design lets presses, relays and wallet services be run by different operators, authorized by a signed governance record. The alpha runs one press."

### A3 Anonymous but verified: WEAKENED IN ALPHA for the notary half

Holds: PCF 1.2 "Cards never contain personal details"; a card shows only the fields its policy defines; presentations show the DID, which is an unlinkable identifier per card (but linkable across sites, risk 7).
Not in alpha: notary-issued cards attesting to another card (notary specs frozen; derived cards "need the DID model when revived", `derived_card_revocation_propagation.md` 0.2). The notary also now needs the content key of each contributor card and every ancestor (review-1 inventory, ADR-013 row), which is a larger disclosure than before.
Wording fix: add "Notary-issued attestations are planned and not part of the alpha."

### "Private and secure by default" and "System for storing cards without a centralized database": WEAKENED IN ALPHA

Same evidence as A8 and "no central database". Wording: "Private by design; in the alpha test, one trusted operator runs the infrastructure."

### "Relay system to keep cardholder activity obfuscated from the people who run card infrastructure": ONLY AFTER ALPHA

Evidence: A relay exists (`specs/object_specs/relay.md` 0.9, `relay/`), and PCF section 8 says "Relays and logs between them: a DID at most. Sizes, timing and route ids". But PCF risk 2 says one person may run relay and press; the presentation goes to the verifier directly, not through a relay, and fetches to the press (header fetch, head lookup with fetch proof) reveal "which verifier checks which card" to the press (PCF section 8). Per your note that all outbound connections from the wallet to infrastructure should ideally go through Tor: this appears nowhere in the specs, `press-service`, `press-core`, or `card-verifier` (grep for tor, onion, socks found nothing). `process_specs/oblivious_transport.md` exists and is not yet reconciled with the press API. Today only the press operator's IP logging policy protects the wallet's address: PCF W73 says addresses are "kept only as a daily keyed hash", which limits retention but not what the press sees at the moment.

Design fix: add a requirement that wallet-to-press, wallet-to-DID-host and verifier-to-press requests may go through Tor or an oblivious proxy, and that the DID host and press publish onion addresses. This is also what makes the A8 claim real in alpha at the network layer.

Wording fix: "A relay system keeps delivery of messages separate from the people who run card infrastructure. Requests to the press can be routed through Tor (planned)."

## Claims that hold (with caveats)

### A1 Why and by whom: HOLDS
Each card carries an ancestor list with issuer, policy and chain to a root (PCF 10, 10.1; `card_verifier.md` 0.2, Stage 3). Caveats: a verifier must be shown the content key to read the ancestors (PCF 10.2, risk 8); a deleted policy version gives `issuance_policy_unavailable` (test 114); if a policy is private and the content key is lost the card shows `unreadable`.

### A2 Current standing: HOLDS, wording change for storage
Revocation and update exist (PCF section 7, 7.1 thirteen results). "Append-only, can't be hidden from a verifier who checks": revocation is a freeze at the press, then a revoked version inside an encrypted blob, not a public registry entry (PCF section 8: "no sign of which are revoked"), so the append-only property now rests on the press log plus the independent holder's checkpoints, not on a chain (PR 3.2, 10; risk 20: a hostile press working with the holder can leave out a note). In alpha, one press: "A rewrite of history is detected only through checkpoints that someone else holds" (PR 1.3). Also: "If the press is down, nothing can be revoked" (risk 3); anyone with only the DID cannot tell a card was revoked (risk 9); "not instantly propagated" is now "a live head lookup with a fetch proof" (risk 27, stapled certificates cut from alpha), so propagation is quick for a verifier that checks but the verifier must check.
Wording fix: "Revocations are recorded in a press log that independent holders checkpoint, so a verifier that checks cannot be shown a hidden revocation. In alpha, one press keeps the log and one independent holder keeps its checkpoints."

### A5 Lost phone: HOLDS
Keys are in an encrypted keyring; recovery needs the passkey (`ARCHITECTURE.md` ADR-009; `wallet_backup_and_recovery.md` 0.6 restated for random `wallet_id`). Caveats: a holder with no recovery key gets a new DID (risk 10); recovery key is paper/offline and not in the keyring (PCF 3.5); a synced passkey or hardware key is a dependency; ML-DSA hardware keys unconfirmed (PCF 11 item 4). A lost keyring plus no content-key backup means an issuer can re-seal from a holder or issuer copy (PCF section 5).

### A7 Accountability: HOLDS (not changed by this work)
Reports as signed proofs to the issuer: the mailbox and security queue exist (PCF 8, W106, issuer security queue). Whether the report reveals identity depends on the policy (PCF 1.2: no personal details). The report channel goes through the press mailbox, which in alpha can see the issuer's security queue activity.

### "You can update or revoke cards whenever you like": HOLDS, with limits
Update and revoke are supported (PCF 7); revocation works during degraded press states (PR 10.0). Limits to state: "whenever you like" applies to the parties the policy names, not the holder in all cases (a holder cannot update a revoked card; holder may not extend `valid_until`, W82); "If the press is down, nothing can be revoked" (risk 3); a holder revocation cannot be undone (PCF 7.1, "revoked never reactivates"); caps apply but the first revocation is accepted beyond every cap (R4-M6). Wording: "You can update or revoke a card whenever the community's policy allows."

## Alpha operational facts the public wording must disclose

1. The alpha runs one press, operated by David as a Cloudflare Durable Object (`press-service/wrangler.jsonc`, README). The operator and Cloudflare can read every card (risk 1).
2. `did.membershipcard.io` is the DID host and is tied to the legal entity that owns the domain (PCF section 3, Phase 0 Q5). A takedown or loss of the domain stops DID resolution until the DID is moved (portable DIDs make this possible, but moving needs a governance record).
3. No chain: A0 and A10 text about the contract, IPFS and secp256r1 must go.
4. Off-site backup: operator-held key (`backup.ts` line 41). Separate Cloudflare account required (PR 10.1) but no credential or bucket exists in the repo ("nothing is deployed").
5. Empty store: a new press starts `CLOSED` until the operator's `init` (PR W97).
6. Time is the press's clock, checked against three outside HTTPS `Date` headers (W99); a risk, not an assurance, and the A2 "current standing" wording should not promise a trusted timestamp.

## Changes I would make, in order

1. Rewrite A0 and A10 (no contract, no IPFS, no secp256r1; hybrid ML-KEM-768 plus X25519; draft did:webvh with a fallback).
2. Add one alpha banner to A8, "no central database", "data belongs to your community" and "private by default": one trusted operator, readable by the operator and Cloudflare; the finished network is designed to spread this.
3. Reword A4 to say the wallet service and parent DID link cards and that sub-cards of one primary are linked.
4. Reword "zero-knowledge backups" to "backups the host cannot read".
5. Soften A2 and "update or revoke whenever you like" to the policy and press-availability limits.
6. Design change worth considering: Tor or oblivious transport for every wallet and verifier call to the press, DID host and wallet service (your answer 4); spec it in PCF section 8 and add onion addresses to the governance record. Without it, the press operator sees client IPs and the A8 and relay claims depend only on trust.
7. Design change worth considering: have the DID host be a neutral name before beta (already planned) and do not describe the data as belonging to the community until it is.
