# Decision Record (draft): Chain and Contract-Runtime Risk

Status: **Proposed. Nothing here is decided.** · Drafted 2026-11-30 · Chain readings taken 2026-12-01 UTC · Code references are to branch `notary`

## Decision needed

How should the registry reduce its dependence on Arbitrum's ability to change what we can deploy?

## Recommendation

1. **Renew the six deployed contracts now** (keepalive). It is cheap and removes the 2027 expiry deadline for a year.
2. **Prototype an all-Solidity registry in December**, kept portable across EVM chains with the P-256 precompile.
3. **Decide by 2027-01-31.** Port unless a binding vote on reopening is scheduled and the approval terms are acceptable.
4. **Stay on Arbitrum for now.** The problem observed is specific to Stylus. Choosing another chain is a separate decision that a portable contract keeps open.

**Preferred direction (owner, 2026-11-30; not yet a decision):** option C, designed so that logic updates are not gated, verification has a backup that keeps governance working, and a post-quantum signature scheme can still be added. See [Preferred design](#preferred-design).

**Update (owner, 2026-12-30):** the Solidity work (items 2 and 3, option C) is **paused** while the owner reviews option H. Item 1, renewing the deployed contracts, is not affected: they still expire in 2027.

Mainnet has no recorded activity, and the owner confirmed (2026-11-30) that no one else currently relies on it. Moving to a new storage address is about as cheap now as it will ever be.

## What happened

- 2026-10-02: the Arbitrum Security Council set the Stylus activation gas to the 64-bit maximum on One and Nova, citing AI-assisted attacks using hand-crafted WASM ([post][sc]). Sepolia reads the same value; I found no explanation for that.
- 2026-10-23: a [proposal][aip] to reopen activations: each build gets a limited audit and an Arbitrum Foundation activation signature. Reactivating an expired or version-outdated program goes the same way. Processing has no fixed schedule; no audit fee is stated.
- 2026-11-18: the proposers said they were still integrating feedback. I found no binding vote or date.
- Offchain Labs commented that gated activation is likely the long-term path, not a stopgap.

The proposal is not in effect and may change.

## Our exposure

| Item | Finding | How known |
|---|---|---|
| Can we ship a contract change? | No. Steps 6.4a and 6.4b (plan 8.3) are blocked, and so would a security fix be | Deploy attempt; `activationGas` |
| Does the design need Stylus today? | No. The verifier only wraps the P-256 precompile. Stylus is kept for later on-chain ML-DSA-44 (ADR-012) | `verifier-module`, `specs/ARCHITECTURE.md` |
| Can the storage contract be replaced? | No. Its address identifies the protocol. Only the logic address it trusts can change | `storage-contract` |
| Mainnet usage | The current logic contract has emitted **no events** from block 496,600,000 (before its initialization) to 529,021,952 | Log scan |
| Sepolia usage | 42 events since block 299,978,845 (about 2026-08-20): cards, policies, presses, sub-cards, domains | Log scan |
| Carried-over logic state | Protocol version reads "0.1" on both chains. The verifier address and any pending verifier upgrade also live in the logic contract | Getter; code |
| Can a failed verifier be replaced? | **No.** Every signature check goes through it, including those approving a new verifier or new logic | `write_gate.rs`, `upgrade_ops.rs` |

### Expiry

Stylus programs expire 365 days after activation or renewal. The Arbitrum docs say expired code must be reactivated, which the pause blocks.

| Contract | Expires about | Renewal fee (simulated minimum) |
|---|---|---|
| Sepolia verifier | 2027-06-21 | 0.000070 ETH |
| Sepolia storage | 2027-07-20 | 0.000133 ETH |
| Sepolia logic | 2027-08-08 | 0.000259 ETH |
| Mainnet, all three | 2027-08-20 | 0.000462 ETH in total |

- `codehashKeepalive` **simulates successfully for all six during the pause** (`eth_call` only; nothing sent). A program must be at least 31 days old; ours are.
- Whether a fee above the minimum is refunded was not checked. Confirm before sending.
- **Do not let a verifier expire.** Without it, no governance operation can be verified, so neither the verifier nor the logic contract could be replaced, and storage accepts only the current logic. Unless the verifier could be reactivated, that deployment would be permanently stuck. On Sepolia it expires first, so renew it first.
- Renewal does **not** protect against a Stylus version change. All six are on version 3, the current one. An ArbOS upgrade that raises it could leave them needing reactivation.

To renew one contract (run it yourself; it uses your key):

```bash
cast send 0x0000000000000000000000000000000000000071 'codehashKeepalive(bytes32)' $(cast codehash <CONTRACT> --rpc-url <RPC>) --value <FEE>ether --rpc-url <RPC> --private-key "$PRIVATE_KEY"
```

## Options

| Option | Removes | Keeps | Main cost |
|---|---|---|---|
| **A. Wait** | Nothing | All of it | Timing and approval outside our control |
| **B. Solidity logic, existing Stylus storage** | Stylus gate on logic upgrades | Stylus storage: expiry, version risk | Port and audit |
| **C. All Solidity on Arbitrum** (recommended) | Dependence on Stylus (a Stylus verifier stays an optional later addition) | Arbitrum admin risk | Port, audit, new addresses |
| **D. C on another EVM chain** | Arbitrum-specific risk | That chain's admin risk | C plus deployment and client changes |
| **E. Non-EVM chain** | Not assessed | Not assessed | Largest rewrite; P-256 and attestation support unchecked |
| **F. Hybrid: presses certify card updates, chain keeps governance** (to explore, after C) | Chain dependence for most writes; most per-write gas | Chain for governance, press list and periodic anchors | A distributed protocol to design and audit; enough independent press operators |
| **G. No chain: governance-signed rules, press-run logic** (to explore, after C; owner's proposal 2026-12-29) | All chain dependence, all gas, Stylus | Optional hash anchors for timing | F's distributed protocol, plus governance, press list and rules all off chain; a bootstrap and freshness story |
| **H. Press network with private cards** (G worked out in detail; discussed with the owner 2026-12-30; specs drafted) | All chain dependence, all gas, Stylus | Nothing on chain | Building and proving a voting protocol; at least five, preferably six, independent press operators |

### F in detail

Added 2026-12-06 to explore, not to decide by 2027-01-31. It builds on `specs/off_chain_registry_migration.md`, but presses co-sign an update before it counts instead of gossiping it and catching cheaters afterwards. None of it is designed in detail, built or tested.

**How it would work**

1. **Certify.** A press sends a card update to every press. Each checks signatures, press authorization, that the version is the previous one plus one, and policy rules. Each press signs a given card version only once. With n = 3f+1 presses, 2f+1 signatures form a quorum certificate.
2. **No conflicts.** Any two quorums share an honest press, so two conflicting updates to one card can never both be certified. Per-card consistency needs no global ordering of writes, so no chain-style consensus is needed for this (compare FastPay and Sui's owned objects).
3. **Verify.** A verifier asks a random sample of presses for the newest certified head and keeps the highest version. A dishonest press can withhold an update but not forge one, so one honest, up-to-date press in the sample is enough. Example: with n = 20 and 6 colluding presses, a sample of 5 is all colluders about 0.04% of the time.
4. **Anchor.** Presses periodically co-sign a Merkle root of all card heads, and that root is anchored on chain. A verifier can then use one quorum-signed root plus an inclusion proof from any single press. That costs one round trip and tells only that press which card is being checked.

**Comparison with the gossip design**

| Risk (`off_chain_registry_migration.md` §10.8) | Gossip only | With quorum certificates |
|---|---|---|
| Provable equivocation | Possible, caught later | Prevented |
| Withholding an update | Only inferred | Bounded by sampling |
| Replay of old state | Needs explicit rules | Handled by certified version numbers |

**What stays on chain:** governance keysets, press authorization, policy authorizer keys, domains, timelocked upgrades and the periodic root anchor. A stall like the Stylus pause would then stop governance, not card writes.

**Open problems**

- **Liveness is a safety issue.** If more than f presses are offline, nothing can be certified, revocations included. Four presses tolerate one bad or offline press; ten tolerate three.
- **Independent operators.** The quorum adds little if one organization runs most presses.
- **Contended objects.** Two racing valid updates to one card can leave neither certified and the card stuck, which needs a recovery path. Open offers are worse, because many holders increment one shared counter (`OpenOfferUseCounts`, `max_acceptances`). They may need to stay on chain or move to per-offer serialization.
- **Membership changes.** Moving presses in and out of the quorum safely is the usual hard part of systems like this. Keeping the press list on chain avoids it for now.
- **Trusted time.** See [Trusted time without per-write chain anchoring](#trusted-time-without-per-write-chain-anchoring).
- **Notary.** Notarizations bind to `chain_state` (`protocol-objects.md` §27). They would need to bind to a co-signed root for card state.

**Attack: registering many presses in bad faith**

Today an extra press gains an attacker little: `AuthorizePress` needs a `PressRegistryBody` quorum (`registry_contract.md` §4.7), and each press writes only under its own policy. Under F, presses become voters, so the number an attacker controls matters:

| Attacker's share of votes | What they can do |
|---|---|
| Under ⅓ | Nothing to the quorum. Can hide the newest update from a verifier whose sample is all theirs; likelier as their share grows |
| Over ⅓ | Freeze certification, revocations included. Certify two conflicting versions of a card, since two quorums need no longer share an honest press |
| Over ⅔ | Certify whatever they choose as current; decide which updates get certified at all |

At every level they still cannot forge updates: a certified update needs valid signatures from the card's press and, where required, its holder. Conflicting certificates carry the same presses' signatures, so they are provable afterwards.

The real target is governance. `PressRegistryBody` starts as one deployer key (`registry_contract.md` §3.6, bootstrap per OQ-15). Under F, capturing it escalates from "can add bad presses" to "can freeze or fork the registry."

Mitigations, roughly in order of value (none designed or tested):

1. **Separate certifiers from press authorization.** A distinct, smaller certifier set with one vote per operator, not per press address or policy. Adding a certifier needs a stricter threshold than `AuthorizePress`.
2. **Rate-limit and delay additions.** On-chain timelock (for example 7 days) so a flood is visible in advance; a cap per period (for example 10% of the set); no vote until a qualifying period passes (compare the 90-day provisional tier in `off_chain_registry_migration.md` §4).
3. **On-chain fallback for revocations.** If certification stalls, a revocation can be written directly on chain. This defeats the freeze for the operation that matters most.
4. **Automatic removal of equivocators.** Submitting two conflicting certificates on chain suspends the certifiers who signed both, without a governance vote.
5. **Verifier sampling weighted by operator and tenure**, not uniform over press addresses.
6. **Stake or bond.** Rejected in the gossip spec; reconsider only if certifier admission proves cheap to game.

Residual risk: a patient attacker gets a few operators admitted, waits out the qualifying period, then acts. Rate limits bound how fast they can reach ⅓; beyond that it rests on how carefully certifiers are admitted, which is a governance question.

**Can an attacker change history?**

Mostly no: changing or deleting a recorded update means forging signatures, and each card's log is a hash chain. An attacker can refuse or delay recording, and hide the newest state from some verifiers. Three exceptions:

1. **Forks above ⅓.** If a card's own press signs two different next versions, more than ⅓ of certifiers can certify both. History is not rewritten, but two valid-looking histories exist. The conflict is provable afterwards, possibly after a verifier has acted on the wrong one.
2. **Timing.** Delaying a revocation past a deadline or a check can do as much harm as never recording it. Above ⅓, the median certified time can be an attacker's reading.
3. **Later forgery of today's certificates.** ADR-012 accepts P-256 for chain writes because a chain signature matters only when the write is checked; afterwards chain state is the record. Quorum certificates persist as evidence. If P-256 is broken later (realistically by a quantum computer), certificates for a different past could be forged. Mitigation: anchor periodic roots by hash (on chain or via OpenTimestamps), or have certifiers sign with ML-DSA.

In every design, today's included:

- **Erasure by loss.** A hash chain shows tampering but does not keep data. If no one stores an IPFS entry, it is gone. History is safe only while independent parties keep copies.
- **Stolen keys.** A holder's or press's key cannot edit the past but can add real-looking entries, such as a false revocation or transfer. This is the likeliest attack in practice.

No design prevents refusal to record. It shrinks only with more honest paths for writers: other presses, other logs, or a direct on-chain fallback for revocations.

**Other tamper-resistant designs**

| Approach | How it resists tampering | Fit for card heads |
|---|---|---|
| Key transparency (CONIKS; WhatsApp's and Apple's deployments) | A log publishes periodic snapshots of an identity-to-key map; clients and auditors check that history is unchanged and everyone sees the same snapshot | Closest match: "card → current head" has the shape of "user → current key", and it is built to catch split views |
| Transparency log with witnesses (Certificate Transparency, Sigsum) | One operator keeps an append-only Merkle log; independent witnesses co-sign each new state after checking it extends the last | Simple and proven at scale; cheap evidence of split views; no revocation freshness by itself |
| Quorum certificates (F as described) | Most presses co-sign each update | Prevents forks rather than detecting them; needs presses online |
| BFT consensus among known validators (CometBFT, HotStuff) | Global order of all writes | Same ⅓ assumption, plus a global order the registry does not need; effectively a private chain |
| Per-writer signed logs (Secure Scuttlebutt, Hypercore) | Each writer signs its own hash chain; forks detectable | No shared view of current state; weak revocation |
| Anchoring to public chains (OpenTimestamps on Bitcoin, or several chains) | Proves a root existed before a time | Protects history cheaply; no freshness or write gating |

These stack. A strong version of F would combine per-card hash chains (already in place), key-transparency-style snapshots of all card heads published by presses, independent witnesses co-signing snapshots, and hash-based anchoring of snapshots to one or more public chains. The anchoring protects history even if P-256 or the quorum later fails. Not designed or tested.

**Requirement on C now (also serves G).** The Solidity storage design should not assume each card head is written on chain one at a time, so moving card heads to certified roots later is a logic upgrade, not a new storage address.

### G in detail

Added 2026-12-29 from the owner's proposal. Explore only; it is not part of the 2027-01-31 decision. It is F with the remaining chain functions moved off chain. The owner's reasons: some communities resist anything on a chain, and presses would never need to hold gas.

**How it would work**

1. **Governance as signed records.** Governance keyset rotations, the approved-press list, and the hash of each approved logic version are hash-chained statements signed by the governance quorum (today's `PressRegistryBody`, `RootPolicyBody` and related bodies in `registry_contract.md §3.6, §6.2`). Presses and verifiers check them from a genesis hash built into released software. The closest existing design is TUF (The Update Framework): threshold-signed roles, version numbers, expiry and a freshness statement.
2. **Rules as a deterministic program.** The registry logic becomes a function from current state and a proposed update to accept or reject. Governance signs the hash of each approved version. Every press runs the same version. The program need not be Solidity. The current logic is Rust compiled to wasm, so most of it could run natively or in a wasm runtime with local storage in place of chain storage. The P-256 verifier needs no precompile off chain. Reusing it keeps one codebase and avoids the Solidity port, at the price of a determinism review (no clocks, no floating point, no unordered iteration).
3. **Certified updates.** As in F, a card update counts only with a quorum certificate from the listed presses. Each press runs the rules before signing. Verifiers check the certificate, the press-list version and the governance chain. They do not re-run the logic.
4. **Timing anchors.** Presses periodically co-sign a Merkle root of all card heads and the governance chain head. That root is published for timing (see below). It gives "this state existed before time T" and bounds how far back a rollback or backdated update could reach.
5. **No gas.** Nothing is paid per write or per operator. Anchoring is the only outward publication.

**Anchoring without holding gas**

The owner wants hashes of the registry posted so state can be dated. Options, none tested, and none requires a press to hold funds:

| Anchor | What it proves | Notes |
|---|---|---|
| OpenTimestamps | The root existed before a Bitcoin block | Free; calendar servers aggregate; uses a chain, but the protocol holds no coins and does not depend on it for correctness. May still meet the cultural objection. |
| RFC 3161 timestamp authorities | A named third party saw the root at time T | Several independent authorities can be used; each is a trusted party |
| Transparency log with witnesses (Sigstore Rekor style, or Sigsum) | The root is in a public append-only log that independent witnesses co-sign | No chain; needs witnesses to exist |
| Roughtime and witness co-signing | Press clocks agree with several external clocks | Checks time, not history |
| Many public mirrors (git hosts, archives) | Weak: a copy existed publicly | Cheap extra evidence only |

The anchor is for timing and rollback evidence, so a protocol that finds all of these objectionable can use only the log and witness option.

**What this removes and what it adds**

| Concern | On chain today | Under G |
|---|---|---|
| Stylus activation pause; contract expiry | Blocks upgrades; deadline 2027 | Gone |
| Gas | Press pays per write | None |
| Governance upgrades | 7-day on-chain timelock | Presses honor a governance-signed delay against their own clocks, backed by anchors |
| Press list | `PressAuthorizations` | Governance-signed list, versioned |
| Ordering of contended rules (domains, open-offer counters, policy registration) | Chain order | Governance signers act as sequencer for the rare ones; open offers remain the hard case (see F) |
| Time | Block time | Quorum timestamps bracketed by anchors (see "Trusted time") |
| Uptime floor | Arbitrum | Whatever the press operators provide |

**New risks specific to G**

1. **Governance freshness (the main gap).** A new press or an offline verifier can be shown an old but validly signed press list or keyset. Mitigations: version numbers, short expiry (`valid_until` is already in the payload format), a governance-signed "current as of T" statement renewed often, and verifier rules that reject statements past expiry. A fresh verifier still depends on whoever gives it the first copy, as with any root of trust.
2. **Governance equivocation.** Two conflicting signed press lists are provable afterwards, not prevented. A public, witnessed log of governance statements limits the window.
3. **Governance key capture.** With no outside timelock observer, capture is visible only to those watching the log. This raises the bar on keeping governance keys with several independent holders. Mainnet governance already needs 3 or more keys (memory note; `contract_audit_decisions`).
4. **Determinism.** Every press must compute the same accept or reject. A divergence stalls certification for the affected updates.
5. **Notary.** The notary anchors `epoch_started` and close records to chain (EAS) and binds notarizations to `chain_state` (`protocol-objects.md §27`). Under G these bind to co-signed roots, and the N13 anchor-first rule needs an equivalent.
6. **All of F's open problems still apply:** liveness above one third offline, independent operators, contended objects, membership changes and the attack of registering many bad-faith presses.

**Phasing that keeps the option open**

- Do C as recommended. Keep the storage design free of per-write chain assumptions (the "Requirement on C now" below).
- Treat the governance statement format, the rules-as-program interface and the root format as the things to design early. They are the same shape whether the substrate is a chain or a press quorum.
- A first G deployment could run a small set of presses under one organization, with the governance chain and anchors in place. That trusts the operator, and says so openly, but does not change the data model when more operators join.
- Mainnet has no recorded activity, so there is no migration to carry. This is cheapest to adopt before real users.

**Open questions for the owner**

1. Is any chain-based anchor acceptable (OpenTimestamps), or must anchors be non-chain (witnessed log, timestamp authorities)?
2. Is a single-organization first deployment acceptable as a stepping stone, given the independence caveat?
3. Who holds governance keys, and how many independent holders are realistic in year one?
4. Should the rules program stay Rust and wasm for consistency, or be a separately specified language?
5. How long a governance expiry window is tolerable, given the cost of renewing it often?

### H in detail

Added 2026-12-30 from discussions with the owner, and updated the same day to include the private card format. Explore only: it does not change the recommendation above. It takes G's no-chain direction and settles most of what G left open.

Full design, in two parts:

- `specs/press_registry.md`: the press network, voting and governance
- `specs/private_card_format.md`: DIDs, content keys, sharing, deletion and the chain of trust

**How it would work**

1. **Create or update.** The person's device builds the card, encrypts it with the card's content key and signs a short header.
2. **Submit.** The wallet sends it to a random press on one network-wide list. If that press does not answer, it tries another.
3. **Check.** Two presses get the content key, read the card and check it against policy: the one that received it, and one assigned by a rule the wallet does not control. The others check signatures, hashes and versions without reading the card.
4. **Vote.** Presses vote twice on each version: first to back an entry, then to lock it in. With six presses, four must agree each time. No leader, and no global order of updates.
5. **Record.** Each press stores the encrypted card, and a registry entry holding only hashes, listed under a hash of the card's DID. Each keeps its own public append-only log, which the others audit.
6. **Show.** The holder sends a signed statement, the DID and the sealed content key. The verifier gets the public key and encrypted card from the DID, checks the registry for the latest version, then opens the card and checks it up to a trusted root.
7. **Govern.** A committee, which need not be the presses, signs a chained governance record holding the press list, trusted root policies, committee keys and rules version. Presses record it and cannot block it.

**How it differs from G**

| Question | G | H |
|---|---|---|
| Who may write for a community | Not settled | Any press on one shared list. Per-community press choice is dropped; it existed because presses paid gas |
| Votes needed | More than two thirds | Four of six, which still holds against one dishonest press |
| Two updates at once | Open problem; a card could get stuck | A second round of voting resolves it, revocations first |
| Who reads card contents | Every voting press | Two presses per update |
| What the registry reveals | Card addresses and links to IPFS | Hashes only |
| Where cards are kept | IPFS, cannot be deleted | Presses, and old versions can be deleted when the policy allows |
| What opens a card | Its public key | A separate content key |
| Card identifier | Hash of its public key | A DID, proposed as `did:webvh` |
| Revocation | In the encrypted log, readable with the public key | In the encrypted card. Anyone who cannot open the latest version is told not to rely on it |
| Root anchors for timing | Optional | Optional. A chain-based anchor is acceptable if it is only a fetch call (no gas, funds or contract held) (owner, 2026-12-31). The protocol must keep working when the anchor service is unreachable, and verifiers treat a missing anchor as "no timing evidence", not as a failure |
| First deployment | Not settled | One trusted press for alpha, growing to the network for beta |

**What it covers**

- **In the first version:** cards, sub-cards, open offers and governance, plus the permanent rules the storage contract enforces today (registry history cannot be deleted or shortened, sub-card deregistration cannot be erased).
- **Domains (DNS): paused (owner, 2026-12-31).** The eight domain operations are left out for now and would have to return before H could replace the contract. Not being worked on. Tracked in `plans/TODO.md`.
- **Dropped:** gas, address forwards, press sequence numbers, per-policy press authorization and separate verifier upgrades.

**Alpha with one press, then beta (owner, 2026-12-30)**

The alpha test has a few initial communities, and they can trust one press run by the owner. So H starts as **one press** and grows into the network above. It is the same protocol set to one press and no dishonest ones tolerated (`n = 1`, `f = 0`): certificates carry one signature, there is no voting, and the one press is both readers. Cards, DIDs, content keys, the governance record format and verifiers do not change between alpha and beta.

- **Alpha gives up** protection from the operator. The press can read every card, refuse or censor, go offline (stopping revocations too), or certify a card that breaks policy. Communities must be told this. It also needs an off-site backup of the press store, since there are no other copies.
- **To reach beta,** governance records add one press at a time, each copying all certificates first. While there are few presses the record uses `f = 0` (availability only), and once there are six independent operators it sets `f = 1` and turns on the second reader and two-pass vote. Details in `specs/press_registry.md` §1.3.
- **Effect on the C-versus-H question.** A working registry no longer needs five or six operators, which was C's main advantage over H. A single press needs no Solidity port, no gas and no Stylus activation, so it avoids the chain problem during alpha.
- **Cost of this path:** the single press and its governance record must still be built, and the alpha communities depend on one operator until the network exists. Cards issued then keep single-signature certificates unless re-certified.

**Main risks**

1. **Operators.** It needs five or six independent ones; the owner expects that many in year one. If more than two of six are offline, nothing can be certified, revocations included. Two dishonest presses out of six can break it.
2. **Unproven protocol.** A simulation of the voting rules found no conflicts in 60,000 runs with one dishonest press of six. That is evidence, not proof.
3. **No ready-made component.** The voting layer must be written. Presses run on Cloudflare, whose KV store is not safe for votes (Durable Objects are the likely replacement), and the maintained log library, Tessera, has no Cloudflare storage driver.
4. **Two dishonest readers** can certify a card that breaks policy. Verifiers who can read the card would detect it.
5. **Presses build up access.** One key opens every version of a card, and after about ten updates nearly every press will have held it. Presses cannot prove they discarded it.
6. **Policies are not hidden from verifiers.** Anyone shown a member's card can read the community's policy and issuer cards.
7. **Much of the existing design changes.** Encryption, key rotation, messaging and login all assume the public key opens the card. Sub-cards and open offers still need designs for the new format.
8. **The DID method depends on a draft.** `did:webvh` fits, but its post-quantum version is not final, and it has not been shown working here yet.
9. G's risks about stale governance records and committee capture still apply.

**Effect on the recommendation, for the owner to decide.** C and H are alternatives for the same job. With no mainnet activity to migrate, porting to Solidity first may be work that H replaces. C still makes sense if a working registry is needed before five or six operators are ready, or as a fallback if H does not hold up in testing.

### Trusted time without per-write chain anchoring

The protocol uses chain time for four things:

| Use | Where |
|---|---|
| Timestamp and ordering of updates | `ARCHITECTURE.md` ADR-003; `registered_at` fields |
| Deadlines and expiry | Offer `expires_at`, payload `deadline_block` (`key_rotation.md`), domain `suspension_expires_at` |
| Governance timelocks | 7-day `UpgradeLogic`, 48-hour `UpgradeVerifier` |
| Notarization close time | `chain_state.block_timestamp` |

Possible replacements, none tested:

- **Quorum timestamps.** Each press signs its own clock reading alongside the update and refuses to sign if the proposed time is more than a tolerance (for example 30 seconds) from its own clock. The certificate's time is the median of the signed readings. With at most f liars, the median lies between honest clocks, so the error is bounded by honest clock drift plus the tolerance.
- **Deadlines.** Honest presses refuse to sign after a deadline by their own clock, so a late update cannot reach a quorum. `deadline_block` becomes a time.
- **Bracketing.** An update names the latest co-signed root, which proves it came after that root. Its inclusion in the next root proves it came before. The root interval sets the precision.
- **Timelocks.** Presses apply a governance change only once the certified time plus the delay has passed. Those changes stay on chain under F anyway.
- **External cross-checks.** The on-chain root anchor proves a root existed before a block. Roughtime (several servers; a lying server can be proven) could check press clocks; RFC 3161 timestamp services add a single trusted party.

Chain time is not exact either: Arbitrum's sequencer sets `block.timestamp` within bounds (from memory, up to about 24 hours behind and 1 hour ahead; not checked). A quorum time with a tight tolerance may be no worse in practice.

### B in detail

It looks feasible: storage checks only that the caller is the current logic address, and calls use the standard Ethereum ABI. The swap would use the normal 7-day timelock. **Untested.**

- The new logic contract must implement the upgrade functions correctly. If it does not, storage can never be repointed.
- Storage's interface takes `uint8[]` where Solidity would use `bytes`, so each byte costs a 32-byte word.
- Mainnet being empty removes the main reason to prefer B over C.

## Preferred design

Option C, with the following. None of it is built or tested.

### Logic updates

The registry's logic and storage are Solidity, so shipping them needs no Stylus activation. The chain's own administrators and the code size limit still apply.

### Verifier and backup

The problem to avoid: today the replaceable verifier checks the signatures that replace it. If it stops working, nothing can be fixed. If it wrongly accepts signatures, anyone could forge governance approvals, including a key rotation, which takes effect at once.

| Signatures | Checked by | If the replaceable verifier fails |
|---|---|---|
| All governance operations, including key rotation and both kinds of upgrade | The logic contract, calling the chain's P-256 precompile itself | Unaffected |
| Press writes and other card operations | The replaceable verifier for the signer's key scheme | Stop, or can be forged, until governance replaces it |

- **One verifier per key scheme.** Adding ML-DSA-44 adds an entry; the P-256 verifier is not replaced.
- **Check before switching.** Confirming a new verifier should require it to accept a supplied valid signature and reject a tampered one.
- **Limit.** A verifier that wrongly accepts signatures could be used for forged writes during the 48-hour replacement delay. Whether governance also needs an immediate pause is open.
- **Cost of the backup.** Moving governance to post-quantum signatures takes a logic upgrade.

### Post-quantum options

| Verifier option | How it works | Catch |
|---|---|---|
| Precompile (preferred if available) | The chain verifies natively | [EIP-8051][e8051] is a draft; I found nothing scheduling it |
| Stylus (next) | Solidity logic calls a Rust verifier | Needs activation approval while the gate applies; expiry and version risk for that piece; Arbitrum only |
| Solidity (fallback) | Works on any EVM chain | Reported costs about 0.85 to 8.1 million gas per signature, some using non-standard variants |
| Zero-knowledge proof | Verify off chain, check a proof on chain | Not researched. From general knowledge, cheap proof systems are not quantum-safe |

- No choice is needed now. ADR-012 puts the urgency on off-chain content signatures, since on-chain keys can be rotated.
- **The backup has an end date.** A built-in P-256 check stops protecting governance once quantum attacks on P-256 are realistic. Before then, a logic upgrade must move governance to a quantum-safe check that has been proven in use, and decide what backs it up.
- Rejected by the architecture spec: checking signatures only off chain, since anyone could then spam writes.

### Storage must accept larger keys

The new storage contract cannot be replaced once deployed, so it must not assume P-256 sizes. The current one does (an ML-DSA-44 public key is 1,312 bytes):

| Current code | Assumption |
|---|---|
| `set_governance_keyset` | Keys total exactly 64 bytes each |
| `set_policy_authorizer_key` | Exactly 64 bytes |
| `set_dns_admin_card_key` | 64 bytes or empty |
| `is_press_active`; logic write gate | A press is valid only with a 64-byte key |
| `rotate_on_chain_key_scheme` (logic) | Always reverts. Never calls an ML-DSA verifier; would store 64 zero bytes as the key |
| Keyset rotation (logic) | Writes `key_scheme` 0 regardless of the request |

So the existing storage, and therefore option B, cannot hold most post-quantum keys as designed. A possible workaround is to store key fingerprints and pass the full key in calldata (untested). In the new contract, store a key scheme with either variable-length keys or fingerprints.

## What a Solidity port involves

- **Size.** The Rust sources are about 7,000 lines: logic 4,272, storage 1,089, verifier 175, shared types 1,410.
- **Code size limit.** The test mock `MockLogic.sol` compiles to 25,987 bytes, over the 24,576-byte limit (EIP-170), with only 27 of the logic contract's 44 public functions. Storage accepts one caller, so the logic needs one entry contract that delegates to modules. That adds security surface.
- **Head start is limited.** The mocks were last changed in June, before the 6.4a and 6.4b payload binding. Treat them as test code.
- **JSON on chain.** Payload parsing and calldata binding must be reproduced exactly. This is the main unknown for gas and correctness.
- **Clients.** Changing `uint8[]` to `bytes`, or any address, touches the press, wallet service, SDKs, dev tests and configuration.
- **Effort (my rough judgment, not measured):** 1 to 2 weeks to prototype; 4 to 8 weeks to port with tests; audit time and cost extra.

### The prototype should answer

1. Gas for `registerCard` and one governance operation, including payload binding.
2. Module layout under the size limit.
3. Whether the existing test suites and spec error codes carry over.
4. Whether to move to `bytes` and calldata arguments in place of JSON lookup.
5. Whether the storage layout holds post-quantum keys, and the gas cost of storing keys or fingerprints.
6. Whether governance stays independent of the replaceable verifier, tested with a verifier that always fails and one that always accepts.

## Cost per transaction

**A Solidity port would probably cost less per transaction. Only the Stylus side is measured.**

Gas used by real Sepolia transactions on the current deployed logic (before 6.4a and 6.4b):

| Operation | Samples | Median gas | Calldata | Arbitrum One cost |
|---|---|---|---|---|
| `registerCard` | 28 | 601,812 | 14,852 B | $0.0205 |
| `registerPolicy` | 5 | 574,558 | 10,404 B | $0.0196 |
| `registerSubCard` | 2 | 778,592 | 21,860 B | $0.0264 |
| `authorizePress` | 4 | 742,064 | 20,164 B | $0.0252 |
| `registerDomain` | 1 | 849,147 | 21,988 B | $0.0288 |
| `setPolicyAddress` | 1 | 499,946 | 8,804 B | $0.0169 |

- Costs use 0.020 gwei, ETH at $1,687.72, and include the mainnet L1 data component estimated by `NodeInterface` (about 2,600 to 5,200 gas, under 1%).
- `updateCardHead`, the likely frequent operation, has no sample.
- `contracts/plans/gas-costs.md` gives 155,113 gas for `registerCard`, from the Solidity mock. Real use is about four times that.

**Why Stylus calls are this large.** The interface takes `uint8[]`, so every byte is sent as a 32-byte word. The transaction base charge plus calldata is 87,176 of the 601,812 gas for `registerCard`; with `bytes` it would be about 31,000. The same arrays are also decoded and passed between contracts. I infer this is a large part of the rest but did not trace it. Stylus with a `bytes` interface would also be cheaper, so the saving is not purely a Solidity advantage.

**Solidity estimate for `registerCard`: 200,000 to 350,000 gas (unmeasured).** The June mock uses 155,000 to 180,000 gas for successful calls, without transaction base cost, calldata, JSON parsing, payload binding and, in most tests, signature verification. The upper bound is my allowance for parsing and binding. The prototype must replace this with a measurement.

| `registerCard` | Gas | Cost |
|---|---|---|
| Stylus today (measured) | about 606,000 | $0.021 |
| Solidity on Arbitrum | 200,000 to 350,000 | $0.007 to $0.012 |
| Solidity on Ethereum (0.319 gwei) | 200,000 to 350,000 | $0.11 to $0.19 |
| Solidity on Base (0.006 gwei) | 200,000 to 350,000 | $0.002 to $0.004, plus L1 data fee |
| Solidity on OP Mainnet (0.001 gwei) | 200,000 to 350,000 | under $0.001, plus L1 data fee |

- On Arbitrum the estimated saving is about 1 cent per card, or roughly $9,000 to $14,000 per million at these prices. All figures scale with gas and ETH prices.
- All are under the spec's target of $0.10 per write, except Ethereum.
- Option B keeps the `uint8[]` calls to Stylus storage, so it would save much less.
- Costs of porting, audit and (under option A) per-build audits are separate.

## Moving to another chain

| Chain | P-256 precompile at `0x100` | Code found at an attestation service (EAS) address |
|---|---|---|
| Arbitrum One | Works | Yes |
| Ethereum | Works | Yes |
| Base | Works | Yes |
| OP Mainnet | Works | Yes |
| Polygon | Works | Yes |

- Precompile test: a freshly signed message returned 1 and a tampered one returned empty, on each chain.
- Gas prices and cost estimates are in the section above. Polygon was not priced.
- `specs/ARCHITECTURE.md` says Ethereum has no P-256 precompile and costs $3 to $5 per create. Both are out of date.
- `block.number` differs between chains (on Arbitrum it tracks the L1 block). `deadline_block` (E-25) needs review in any move.
- Chain references are hard-coded in places, for example `wallet-service/src/chain/subcard-registry.ts` and the press chain clients.
- **Not verified:** each chain's upgrade and emergency powers. Secondary sources disagreed. Check L2BEAT directly before choosing.

## Effect on the records

Accepting this record means amending ADR-012 and `registry_contract.md` (verifier arrangement, governance verification, key sizes) and revisiting ADR-001's chain comparison.

## Dates and triggers

| When | Action or trigger |
|---|---|
| December 2026 | Renew contracts (verifiers first); run the prototype |
| 2027-01-31 | **Decision.** Port unless a binding reopening vote is scheduled and terms are acceptable |
| 2027-03-31 | If we chose to wait and activations are still unavailable, port |
| Any time | A proposed Stylus version change: review at once |
| Any time | A second unplanned restriction on deployment or execution: reopen the choice of chain |
| Before real users | The chosen runtime is live; migration after this is far costlier |

The daily scheduled check `stylus-activation-pause-check` watches the activation value and the proposal thread.

## Open questions for the owner

1. What audit budget applies, under either path?
2. How much Foundation approval is acceptable for a protocol that aims to have no central owner?
3. Is cost or independence from administrators more important if the chain is reconsidered?
4. Should governance be able to pause press writes at once if a verifier fails?
5. For option F: how many independent press operators are realistic in the first year, and is a stuck revocation (too many presses offline) acceptable?
6. For option H: should the Solidity prototype (option C) go ahead in parallel, wait for a test of H, or be dropped? *Paused 2026-12-30 while the owner reviews H.*

## Sources

- [Security Council emergency action][sc]
- [Stylus activation contract proposal][aip]
- [Arbitrum docs: activation and expiry](https://docs.arbitrum.io/stylus/concepts/activation)
- [EIP-8051][e8051]
- [ETHDILITHIUM](https://github.com/ZKNoxHQ/ETHDILITHIUM)
- [Post-quantum authentication cost paper](https://arxiv.org/html/2611.08108)

[sc]: https://forum.arbitrum.foundation/t/security-council-emergency-action-2-10-2026/31530
[aip]: https://forum.arbitrum.foundation/t/constitutional-aip-stylus-activation-contract/31605
[e8051]: https://eips.ethereum.org/EIPS/eip-8051
