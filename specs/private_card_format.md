# Private Card Format — Exploratory Proposal

**Version:** 0.3 (draft)
**Date:** 2026-12-30
**Status:** Exploratory. For review. Nothing here is built.

**Relationship to other documents**

- The companion to `press_registry.md`. This one covers the card; that one covers the press network. Together they are option H in `plans/chain-risk-decision.md`.
- Would replace ADR-006 in `ARCHITECTURE.md`, which derives a card's encryption key from its public key.
- Replaces the hash-only DID idea in the 2026-12-29 interop notes: here the DID gives out the public key. It also reopens `did:webvh`, which those notes ruled out (§3).
- An alternative to `off_chain_registry_migration.md §11`, which gives every version its own key, held by the notary. This uses one key per card and no notary.

---

## 1. The idea

Today a card's public key also unlocks its contents, and the registry links to the card on IPFS. So a "public" key has to be treated as a secret, which clashes with identity standards.

This proposal separates the jobs:

| Item | Job | Who has it |
|---|---|---|
| **DID** | Names the card. Used to look up the public key and the encrypted card | Can be public |
| **Public key** | Checks signatures. Nothing else | Can be public |
| **Private key** | Signs, and proves ownership | Holder's devices and encrypted backup only |
| **Content key** | Encrypts and decrypts the card | Holder, issuer, people shown the card, and the two presses that check policy. Always sent encrypted |
| **Registry entry** | Shows the hash of the latest version | Public, listed under a hash of the DID |

**Showing a card means sending a DID and a sealed content key.** Logs and relays in between see nothing useful.

### 1.1 What is decided and what is proposed

| Point | Status |
|---|---|
| The registry holds hashes only, with no link to the card | Decided (David, 2026-12-30) |
| Entries are listed by a hash of the DID, so scanning the registry does not reveal DIDs | Decided |
| The public key is only for signatures; a separate content key unlocks the card | Decided |
| **One content key per card, for all versions** | Decided. A separate key per version was considered and dropped (§6.4) |
| Presses host the encrypted cards, not IPFS | Decided |
| Someone shown a card can follow later updates, including revocation, until the content key changes | Decided |
| Someone who cannot open the latest version must not rely on the card, and is told so (§7.1) | Decided |
| Cards are encrypted on the updater's device; two presses get the key for the policy check | Decided |
| Community and policy cards are private like any other. Their content keys are shared along with the card being read (§10) | Decided |
| A card's policy defines who can order a deletion (§6.2) | Decided |
| Anyone shown a member's card may read the community's policy and issuer cards | Accepted |
| Revocation and its effective date are inside the encrypted card, not public (§7) | Decided |
| New reader presses for each update, not a fixed pair (§8) | Decided |
| Update frequency may be visible, if it is not clear which card is updating (§8) | Decided |
| Holder and issuer both back up the content key (§5) | Decided |
| Explore `did:webvh` as the DID method (§3) | Requested; looks workable |
| Two-part blobs (§4), fetch tokens (§6.3), revocation orders (§7.2), everything else | Proposed |

---

## 2. How it works

### 2.1 Creating a card

1. The issuer and holder agree and sign, as today. The holder's device makes the card's key pair and its DID.
2. The holder's device makes a random 256-bit content key, encrypts the card and hashes the encrypted blob.
3. It sends a random press the blob, the DID document, a signed update header (§4.3) and the content key sealed to that press. The second reader gets the key sealed to it too.
4. Those two presses decrypt the card and check it against policy. The others check signatures and hashes only.
5. The presses vote as in `press_registry.md §5`. Each stores the blob and the DID document, and records the hash.
6. The holder is told the card is live. The issuer gets the content key, sealed, so it can update or revoke the card.

### 2.2 Showing a card

The holder sends a signed statement, the DID, and the content key sealed to the recipient's encryption key. If a card above it has changed its key, the wallet adds that card's current key too (§10.2). If the recipient has no key on file, their request must include one.

### 2.3 Checking a card

1. Look up the DID at any press. Get the public key and the encrypted card.
2. Check the statement's signature with the public key.
3. Hash the DID's identifier (§3.2) and look that up in the registry, following the read rule in `press_registry.md §7`.
4. Hash the encrypted card, and check it and the DID log's latest version against the latest entry. This shows they are the current versions.
5. Unseal the content key and decrypt the card. **If the latest version will not open, stop: the card cannot be relied on** (§7.1). Use the ancestor keys (§10) to open the policy and issuer cards, and check signatures and policy up to a trusted root.
6. Confirm that the DID written inside the card is the one you were given, and that the card is not marked revoked.

The holder may send the encrypted card directly. The verifier then needs only the registry lookup, and no press learns which card was fetched.

---

## 3. The DID: `did:webvh`

### 3.1 Why it was ruled out, and what changed

The 2026-12-29 notes ruled out `did:webvh` for two reasons:

| Reason | Now |
|---|---|
| Version 1.0 allows only Ed25519 signatures, so every card would need an extra, non-post-quantum key | A draft version 1.1 adds ML-DSA-44, the signature cards already use. A DID can start on it, with no Ed25519 key |
| It adds a second set of signed documents | Still true, but smaller. The log changes only when keys change, and it replaces address forwards and key rotation statements |

This format removes a third obstacle: publishing the public key no longer exposes the card.

**So it looks possible, and it is the proposed method.** It was built for keys that change over time, and other identity tools can read it. A custom `did:mcard` would need everyone else to write new code.

### 3.2 How it would work

`did:webvh:<identifier>:<host>:<path>`

- **The identifier** is a hash of the DID's first log entry, so nobody can swap in a different first key. It never changes, even if the DID moves to another host. **The registry lists cards by a hash of this identifier only,** so moving a DID does not break the link.
- **The log** lists every key the card has had, each change signed under webvh's rules. Old statements can still be checked against the key in use at the time.
- **Next-key commitments.** Each entry can include a hash of the next key. A thief with the current key then cannot take over the DID. This closes a gap noted in `key_rotation.md §2.3`. The next key must be made and backed up in advance.
- **Moving.** A DID can move only if it was marked portable when created, so every card must set that.

**The registry fixes a known weakness.** webvh warns that a host can serve an old, shortened log. Here the registry entry names the log's latest version, so a verifier can tell. webvh's own witness feature is then not needed.

### 3.3 Who hosts it

A webvh DID contains a web address. Proposed: one neutral address for the network, served by the presses.

- **Not the community's domain by default.** That would show which community a card belongs to in the DID itself. The path must not contain names either.
- **Our own verifiers do not depend on it.** They can get the log from any press, or from the holder. Outside tools use the web address, so for them it is a single point of failure.
- **The host sees lookups.** Holders can send the log directly to avoid that.
- The host must not offer a list of DIDs, because someone could hash them all and match them to the registry.

### 3.4 What is not settled

- **Version 1.1 is an unfinished draft.** As of 2026-12-30 its ML-DSA rules are in an open proposal, not in the main text, and may change. Version 1.0 is the published one.
- **Two open-source libraries follow the draft:** `@interop/did-method-webvh` (TypeScript, which suits the presses) and `didwebvh-rs` (Rust, marked experimental). Both are Apache-2.0.
- **It has not been shown working here.** A short trial with the TypeScript library stopped at an error: the installed package refused an ML-DSA key as a next-key commitment, although its documentation says that is supported. The cause was not found. This must be the first thing the prototype checks.
- **Other tools must support 1.1** to read these DIDs. Many may support only 1.0 today.
- **Size.** A sample log with one key change is about 19 KB, or 8 KB compressed. That is only fetched when keys are looked up.
- **It does not make cards readable by standard tools.** They could resolve the DID and check signatures by its key, but the card is still our own format.

**If 1.1 stalls:** start on 1.0 with an added Ed25519 key and upgrade later, which webvh's draft allows, or fall back to `did:mcard`. The first weakens the post-quantum position in the meantime.

The DID document holds the card's current public key, a separate key for receiving sealed messages, and the address for fetching the encrypted card. It never holds the content key.

Losing the current private key still needs the recovery process in `key_rotation.md`, adapted to this format.

---

## 4. Formats

### 4.1 Registry entry

```json
{
  "card":       "<SHA3-256 of the DID's identifier>",
  "version":    3,
  "blob":       "<SHA3-256 of the encrypted card>",
  "did_log":    "<latest version ID of the DID log>",
  "prev":       "<digest of the version 2 entry>"
}
```

The press certificate covers this entry. Entries are append-only. **Nothing in an entry shows whether the card is revoked.**

### 4.2 The encrypted card

Each version has two parts, both encrypted with the content key:

- **Proof part:** DID, version, policy, issuer, dates, **whether it is revoked and from when**, update code, all signatures, the ancestor keys (§10), and a salted hash of the content part.
- **Content part:** the card's fields, any notes, and the salt.

The registry hash covers the proof part, which names the hash of the encrypted content part. Signatures cover the salted content hash, not the content itself. So the content can be deleted later and the signatures still check.

**Why hash the encrypted form?** Encryption uses a random nonce, so nobody can guess a card's contents and test the guess against the registry. Presses can also confirm that a blob matches without being able to read it.

**The encryption must commit to its key.** With plain AES-GCM, someone who controls the keys can craft one blob that opens as two different cards under two keys. A card could then show one thing to the presses and another to a verifier. The scheme must rule this out, for example by putting a commitment to the content key in the proof part and checking it.

### 4.3 The update header

The person making an update signs a small header: DID hash, new version, previous entry digest, blob hash and time. Every press can check it. Whether that person is **allowed** to make the update depends on the policy, so only the two readers check that.

---

## 5. Updates by someone else

**The holder and the issuer both keep the content key, and both include it in their encrypted backups.** If one loses it, the other can supply it.

A holder must not be able to change the key and keep it from the issuer, which would block revocation. So when the key changes, a reader press seals the new key to the issuer itself and stores it for collection. It does not rely on the holder to do it.

An issuer who updates or annotates a card uses the same content key and signs with **their own** private key.

Anyone who has the content key could encrypt a fake version. It would do nothing: without a valid signature from someone the policy allows, the readers refuse it and it never reaches the registry.

**Lost ties.** An update is now built and encrypted against a specific prior version. If it loses to a competing one, the updater's device must rebuild it. Revocations avoid this problem (§7).

---

## 6. Keeping and deleting

### 6.1 Deleting a version

Suppose someone adds personal information to a card to dox another person.

1. **Publish a clean version.** Each version carries the card's full current state, so harmful content may have been copied forward.
2. **Issue a signed deletion order** naming every version that contains it. It goes in the log.
3. **Every press deletes** the content part of those versions, including caches and backups, by a deadline (proposed: 7 days for live copies, 30 for backups), and signs a receipt.
4. **The registry keeps the hashes,** so the history still shows that those versions existed and were removed.

The proof part stays, so issuer and holder signatures still check. If the harmful text is in the proof part, for example in a DID or a policy reference, it needs a different fix. No free text should be allowed there.

A press must stop serving the content as soon as it sees the order.

### 6.2 Who can order a deletion

The card's policy says, in a new field, `deletion_permissions`. It works like `revocation_permissions`: a rule about which cards the requester must hold. A community could name the holder, the issuer or a moderator role. Requiring several people to agree would need a new kind of rule, because today's rules look at one requester at a time.

- **Checked like an update.** The two reader presses check the order against the community's **current** policy, so a community can fix a bad rule for cards it has already issued.
- **Policy cards** follow the policy above them.
- **The person harmed may have no standing.** Someone doxxed on another person's card must ask whoever the policy names. Policies should say how to reach them.
- **Deleting is not hiding.** The order, who signed it, the version numbers and each version's update code all stay. A holder can remove the text of a negative note, but not the fact that one was added.

**If a policy does not say** (proposed): the issuer can delete any version, and the holder can delete versions they wrote themselves. Letting holders delete everything would let them remove criticism of themselves.

**Out of scope:** cases where the people a policy names are the ones causing the harm. These are handled separately (David, 2026-12-30).

### 6.3 Stray copies

| Someone kept | Can they read it? |
|---|---|
| The encrypted blob, no content key | No. But if they ever get the card's content key, yes |
| The blob and the content key | Yes. Deletion cannot undo this |
| The decrypted card | Yes. No system prevents this |

To make the first case rare, **presses should not hand blobs to everyone who knows a DID.** Proposed: a **fetch token**, a password for downloading the encrypted card.

- The verifier's software computes it from the content key, so nobody has to send or remember anything extra.
- The press keeps only a hash of it. It can check the token, but cannot work out the content key.
- Someone with only the DID can still get the public key and check signatures. They just cannot download the encrypted card.

This limits casual copying. It does not stop a dishonest press from leaking its blobs.

### 6.4 Why not a key per version?

With a key per version, locked by a longer-lived read key, destroying one key would make every stray copy of that version unreadable. But anyone with the read key could already have saved the version key. It helps only if blobs spread more widely than version keys, as they would on IPFS. Since presses host the blobs and can delete them, it adds complexity for little gain.

**What is given up:** a stray blob stays readable by anyone who has, or later gets, the content key.

### 6.5 Cutting off past viewers

Choose a new content key with the next update and send it, sealed, to those who should keep access. Others:

- can see that the card changed, and are told they no longer have access, so they cannot rely on it (§7.1)
- are not told whether it was later revoked
- cannot read new versions
- can still read versions they had the key for, if they saved them or if presses still host them

Old versions are not re-encrypted. To close them off as well, delete them.

---

## 7. Revocation

Revocation and its effective date are inside the encrypted card. The registry shows only that an unknown card got a new version, the same as for any update.

### 7.1 If you can't read it, don't trust it

A verifier always checks the **latest** version. There are three results, and software must show them plainly:

| Result | What the person sees |
|---|---|
| Opens, not revoked | Valid |
| Opens, revoked | Revoked, from this date |
| **Does not open** | **"You no longer have access to this card. Don't rely on it. Ask the holder to share it again."** |

So if a card's content key is changed and the card is then revoked, someone with the old key is not told about the revocation, but is told to stop relying on the card. That is the safe result. If the holder shares it again, the new key shows the revocation.

Software must never fall back to the last version it could read. It must not guess why access ended either, because a key change is not a sign of wrongdoing.

Once a card is revoked, every later version stays marked revoked, so a verifier who can open the latest version cannot miss it.

### 7.2 Getting a revocation published

This is about the step **before** any verifier is involved. A revocation is a new version of the card, and presses accept only one new version at a time. If the holder sends a constant stream of updates, the issuer's revocation could keep arriving too late and never be published.

1. The issuer signs a **revocation order** that names the card but no version, and seals it to the reader presses.
2. The submitting press, which has the content key, builds the revoked version on top of whatever is current. The second reader checks it.
3. If another update gets in first, the press rebuilds it and tries again. The issuer does not need to be online.
4. Once a reader press holds a valid order, it must not approve ordinary updates to that card.

Presses taking part in the vote can infer that it is a revocation, because it gets priority. That must not appear in the certificates or public logs.

If a card is revoked, its holder can no longer update it. Whether a revoked card can become active again is not decided.

---

## 8. What each party can see

| Who | Sees |
|---|---|
| Someone scanning the registry | Hashed entries, and when and how often each changes. No DIDs, no contents, and no sign of which are revoked |
| Someone who knows a DID | When that card changes, and its public keys. Not its contents or whether it is revoked |
| Someone with an older content key | The above, plus any old versions they kept. They are told not to rely on the card |
| Someone shown the card | The card, its future versions until the key changes, and its status. Also its policy and every card above it (§10) |
| Relays and logs between them | A DID at most |
| Presses that did not read it | The DID, the public key, who signed updates, and lookups. Not its contents |
| Presses that read it for a policy check | The card. **See below** |

**One key opens every version, so reader presses gain lasting access.** Two presses read each update, one of them chosen at random. After ten updates it is likely that nearly every press has held the key at some point. Presses must discard it after each check, but nobody can prove that they did. Today's design has the same exposure, because a press reads each card it updates. Changing the content key resets it. Using new readers each time is the chosen approach (David, 2026-12-30), so no pair has lasting control over a card.

**Update frequency.** Scanners cannot tell which card is updating. Someone who knows a card's DID can, because they can compute its hash. If that is too much, the registry could list cards by a hash that also uses a secret inside the card, so only people shown the card could find its entries.

---

## 9. Effect on the rest of the specs

`press_registry.md` already reflects this format (version 0.2).

Still to change if adopted: ADR-006, `object_specs/ipfs_card.md`, `protocol-objects.md` §1 to §5, `key_rotation.md`, messaging and login. They all assume that the public key opens the card.

**Not designed yet:** how sub-cards and open offers get DIDs and content keys.

---

## 10. The chain of trust

Checking a card means also reading its policy, the issuer's card, and so on up to a trusted root. Those cards are private too, so whoever is shown a card needs their content keys as well.

### 10.1 How the keys are shared

Each version of a card carries an **ancestor list** in its encrypted proof part. For each card needed to reach the root it gives the DID, the version relied on, that version's blob hash, and its content key.

- **The holder still sends one key.** It opens their card, and the card holds the keys to the rest.
- **The list is signed** along with the rest of the card. A swapped key or version fails the hash check.
- The two reader presses open the chain the same way.

This matches today's `ancestry_pubkeys`, which gives the same access using public keys.

### 10.2 When a community changes its key

Two different questions need two different versions of the community's card:

| Question | Version needed | Key |
|---|---|---|
| Did this card follow the policy when it was issued? | The policy in force **at issuance** (`card_protocol_spec.md`, "Policy compliance is always anchored to `policy_id`") | In the member's card already |
| Is the community or issuer card still good **today**? | The **latest** version | The current key |

So after a community changes its key, members need the new one, or people they meet will be told the community's status cannot be confirmed.

1. The community's device seals the new key to each card it issued and leaves the copies with the presses.
2. Each member's wallet collects it automatically.
3. The wallet includes the current key whenever it shows the card. The member's card does not need reissuing.
4. An issuer further down the chain passes the new key on to the cards it issued in the same way.

A member whose wallet has not collected the new key cannot fully prove their card until it does. The same key is needed to update a card, because updates are checked against the current policy.

This makes changing a community's key a real event for everyone below it. It should be rare.

### 10.3 What this means for communities

- **Community cards are private from the public, not from people its members meet.** Everyone shown a member's card can read the community's policy and every card above it. Changing the key hides only later versions.
- **An issuer's own card is exposed the same way.** Like every card it holds no personal details (it verifies one thing: that the holder has this standing in the community), so exposure reveals that, and the issuer's DID. A new person taking over the work gets a new card; cards are never transferred, and the old one is revoked.
- **A policy version cannot be deleted without cost.** Cards issued under it could no longer be fully checked. Such a deletion should warn how many cards depend on it, where the community knows, and those cards would need reissuing.
- **Cards get slightly larger,** by roughly 200 bytes for each ancestor.

### 10.4 Alternatives not chosen

- **Making community and policy cards public.** Simpler and closer to standard tools, but ruled out: they should not be public (David, 2026-12-30).
- **A press-certified summary of the chain.** Ancestors would stay hidden from verifiers, but verifiers would have to trust the presses for it. It could be offered later to communities that need more privacy.

---

## 11. Open questions

Most of the first round was answered on 2026-12-30 (§1.1). Remaining:

1. **Should presses require the fetch token** (§6.3), or serve encrypted cards to anyone with the DID?
2. **DID method.** Is it acceptable to depend on a draft of `did:webvh`, and to wait for it to be final before real use? (§3.4)
3. **DID host.** Who owns the network's web address? (§3.3)
4. **Is it acceptable that someone who knows a card's DID can see when it changes?** (§8)
5. **Can a revoked card become active again?**
6. **Sub-cards and open offers** (§9).

---

## 12. Tests to add to the prototype

1. Scanning the full registry reveals no DID and no link to a stored card.
2. A person with only the DID can check a signature but cannot read the card.
3. Showing a card through a logging relay leaks no content key.
4. An old version shown after an update or a revocation is detected.
5. A blob built to open as two different cards is rejected.
6. After a deletion order, no press serves the content, and the card's current version still checks.
7. After a content key change, a past viewer is told they no longer have access and must not rely on the card, whether or not it was then revoked. The software never falls back to an older version.
8. A revocation succeeds while the holder is submitting updates continuously.
9. A press that is not a reader can check a signature but not decrypt.
10. A verifier given one content key can check a card all the way to the root.
11. After a community changes its key, a member whose wallet has collected the new key can prove and update their card without reissuing. One whose wallet has not gets "community status cannot be confirmed".
12. A card with an altered ancestor key or version is rejected.
13. From the registry and public logs, a revocation cannot be told apart from an ordinary update.
14. After a holder changes the content key, the issuer can still get it and revoke.
15. A `did:webvh` 1.1 DID using only ML-DSA-44 can be created, change keys with a next-key commitment, move host and resolve. **Do this first.**
16. A shortened DID log is detected using the registry.
17. A deletion order from someone the policy does not allow is refused.
18. After a holder deletes a negative note they are allowed to delete, verifiers still see that one existed.

---

## Sources

- [did:webvh specification repository](https://github.com/decentralized-identity/didwebvh), including the version 1.0 text and the version 1.1 draft
- [did:webvh 1.1: proposal to add ML-DSA](https://github.com/decentralized-identity/didwebvh/pull/324) (read from its source files; the discussion page could not be loaded)
- [did-method-webvh, TypeScript library](https://github.com/interop-alliance/did-method-webvh)
- [didwebvh-rs, Rust library](https://github.com/decentralized-identity/didwebvh-rs)
- [2026-12-29 interop notes](https://app.notion.com/p/4454481583f781c59933c9c08eb4e235) (private)
