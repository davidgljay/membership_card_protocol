# Private Card Format — Exploratory Proposal

**Version:** 0.2 (draft)
**Date:** 2026-12-30
**Status:** Exploratory. For review. Nothing here is built.

**Relationship to other documents**

- Changes how cards are identified, encrypted, stored and shared. Designed to run on option H, the press network (`press_registry.md`). §9 lists what it changes there.
- Would replace ADR-006 in `ARCHITECTURE.md`, which derives a card's encryption key from its public key.
- Replaces the hash-only DID idea in the 2026-12-29 interop notes: here the DID gives out the public key.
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
| Someone shown a card can follow later updates, including revocation | Decided |
| Cards are encrypted on the updater's device; two presses get the key for the policy check | Decided |
| Community and policy cards are private like any other. Their content keys are shared along with the card being read (§10) | Decided |
| A card's policy defines who can order a deletion (§6.2) | Decided |
| DID method (§3), two-part blobs (§4), fetch tokens (§6.3), revocation flag (§7), everything else | Proposed |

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

The holder sends a signed statement, the DID, and the content key sealed to the recipient's encryption key. If the recipient has no key on file, their request must include one.

### 2.3 Checking a card

1. Look up the DID at any press. Get the public key and the encrypted card.
2. Check the statement's signature with the public key.
3. Hash the DID and look that up in the registry, following the read rule in `press_registry.md §7`.
4. Hash the encrypted card and the DID document, and check both against the latest entry. This shows they are the current versions.
5. Unseal the content key and decrypt the card. Use the ancestor keys inside it (§10) to open the policy and issuer cards, and check signatures and policy up to a trusted root.
6. Confirm that the DID written inside the card is the one you were given.

The holder may send the encrypted card directly. The verifier then needs only the registry lookup, and no press learns which card was fetched.

---

## 3. The DID

Proposed: `did:mcard:<hash of the card's first public key>`.

- **Anyone can check it.** The first key must hash to the DID, so a press cannot substitute its own.
- **It survives key changes.** Later keys are listed in the DID document, each signed by the one before. Today a new key means a new address and a forward. That would no longer be needed.
- **It cannot be guessed,** so hashing guesses does not reveal which registry entry is whose.

The DID document holds the current key, earlier keys with the dates they applied (so old statements still check), and where to fetch the encrypted card. It never holds the content key. Its hash is in the registry entry, so a press cannot serve an old or altered one.

Losing the current private key still needs the recovery process in `key_rotation.md`, adapted to this format.

---

## 4. Formats

### 4.1 Registry entry

```json
{
  "card":       "<SHA3-256 of the DID>",
  "version":    3,
  "blob":       "<SHA3-256 of the encrypted card>",
  "did_doc":    "<SHA3-256 of the DID document>",
  "prev":       "<digest of the version 2 entry>",
  "status":     "active | revoked",
  "effective":  "<ISO 8601, when revoked>"
}
```

The press certificate covers this entry. Entries are append-only.

### 4.2 The encrypted card

Each version has two parts, both encrypted with the content key:

- **Proof part:** DID, version, policy, issuer, dates, update code, all signatures, the ancestor keys (§10), and a salted hash of the content part.
- **Content part:** the card's fields, any notes, and the salt.

The registry hash covers the proof part, which names the hash of the encrypted content part. Signatures cover the salted content hash, not the content itself. So the content can be deleted later and the signatures still check.

**Why hash the encrypted form?** Encryption uses a random nonce, so nobody can guess a card's contents and test the guess against the registry. Presses can also confirm that a blob matches without being able to read it.

**The encryption must commit to its key.** With plain AES-GCM, someone who controls the keys can craft one blob that opens as two different cards under two keys. A card could then show one thing to the presses and another to a verifier. The scheme must rule this out, for example by putting a commitment to the content key in the proof part and checking it.

### 4.3 The update header

The person making an update signs a small header: DID hash, new version, previous entry digest, blob hash and time. Every press can check it. Whether that person is **allowed** to make the update depends on the policy, so only the two readers check that.

---

## 5. Updates by someone else

There is no second key owner. An issuer who updates or annotates a card uses the same content key and signs with **their own** private key.

Anyone who has the content key could encrypt a fake version. It would do nothing: without a valid signature from someone the policy allows, the readers refuse it and it never reaches the registry.

**Lost ties.** An update is now built and encrypted against a specific prior version. If it loses to a competing one, the updater's device must rebuild it. Under option H's current draft, a press could simply re-apply it. Revocations avoid this problem (§7).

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

**Known gap.** If the only people a policy names are the ones doing the harm, nobody can order the deletion. See §11.

### 6.3 Stray copies

| Someone kept | Can they read it? |
|---|---|
| The encrypted blob, no content key | No. But if they ever get the card's content key, yes |
| The blob and the content key | Yes. Deletion cannot undo this |
| The decrypted card | Yes. No system prevents this |

To make the first case rare, **presses should not hand blobs to everyone who knows a DID.** Proposed: the fetcher sends a token derived from the content key. Presses store only a hash of the token, so they can check it without learning the key. Only people who have been shown the card can then download it.

This limits casual copying. It does not stop a dishonest press from leaking its blobs.

### 6.4 Why not a key per version?

With a key per version, locked by a longer-lived read key, destroying one key would make every stray copy of that version unreadable. But anyone with the read key could already have saved the version key. It helps only if blobs spread more widely than version keys, as they would on IPFS. Since presses host the blobs and can delete them, it adds complexity for little gain.

**What is given up:** a stray blob stays readable by anyone who has, or later gets, the content key.

### 6.5 Cutting off past viewers

Choose a new content key with the next update and send it, sealed, to those who should keep access. Others:

- can still see that the card changed or was revoked
- cannot read new versions
- can still read versions they had the key for, if they saved them or if presses still host them

Old versions are not re-encrypted. To close them off as well, delete them.

---

## 7. Revocation

Revocation is a plain flag in the registry entry, with an effective date. The reason and code stay inside the encrypted card.

- **Everyone shown the card can see it,** even if they no longer have the current content key.
- **It cannot be blocked by a flood of updates.** It names the card, not a prior version, and does not touch the encrypted card, so presses can apply it on top of whatever version is current.
- **Scanners learn** that some unknown card was revoked, but not whose.

---

## 8. What each party can see

| Who | Sees |
|---|---|
| Someone scanning the registry | Hashed entries, and when and how often each changes. No DIDs, no contents |
| Someone who knows a DID | The above for that card, its public keys and its revocation status. Not its contents |
| Someone shown the card | The card, its future versions until the key changes, and its status. Also its policy and every card above it (§10) |
| Relays and logs between them | A DID at most |
| Presses that did not read it | The DID, the public key, who signed updates, and lookups. Not its contents |
| Presses that read it for a policy check | The card. **See below** |

**One key opens every version, so reader presses gain lasting access.** Two presses read each update, one of them chosen at random. After ten updates it is likely that nearly every press has held the key at some point. Presses must discard it after each check, but nobody can prove that they did. Today's design has the same exposure, because a press reads each card it updates. Changing the content key resets it. Keeping the same two readers for the life of a card would limit it, but gives those two more power.

---

## 9. What this changes in option H

| `press_registry.md` | Change |
|---|---|
| §3 Storage | Encrypted cards and DID documents move from IPFS to the presses |
| §5.4 Losing updates | The updater rebuilds the update. Revocations are re-applied by presses |
| §6.1 Digest | Presses vote on the registry entry in §4.1. The updater's device fixes the encrypted blob, so all presses hash the same bytes, and presses no longer add fields or signatures inside the card |
| §6.3 Other presses | **Stronger.** They can also check the updater's signature, without being able to read the card |
| §6.4 Two dishonest readers | They could still approve something the policy forbids, but could no longer invent an update nobody signed |
| §8.4 Address forwards | Not needed. The DID stays the same when keys change |
| §9 Sub-cards and open offers | Need reworking for DIDs. Not covered here |

Elsewhere: ADR-006, `object_specs/ipfs_card.md`, `protocol-objects.md` §1 to §5, `key_rotation.md`, messaging and login all assume that the public key opens the card.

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

**Existing cards keep working.** A card is judged by the policy version in force when it was issued (`card_protocol_spec.md`, "Policy compliance is always anchored to `policy_id`"). That version still opens with the key in the card's list. Whether an ancestor has since been revoked is a public flag (§7), so no key is needed to check it.

| Situation | What happens |
|---|---|
| Checking an existing card | Works with the keys it carries |
| Issuing a new card | It carries the new key |
| Updating an existing card | Today's rules check updates against the **current** policy, so the updater needs its key. The new version then records the policy version and key it was checked against |

For that last case, the community seals its new key to each member's card and leaves it with the presses to collect. A member who has not collected it cannot update their card until they do.

### 10.3 What this means for communities

- **Community cards are private from the public, not from people its members meet.** Everyone shown a member's card can read the community's policy and every card above it. Changing the key hides only later versions.
- **An issuer's own card is exposed the same way.** A person who issues cards should do it from a role card with little personal information, not their own membership card.
- **A policy version cannot be deleted without cost.** Cards issued under it could no longer be fully checked. Such a deletion should warn how many cards depend on it, where the community knows, and those cards would need reissuing.
- **Cards get slightly larger,** by roughly 200 bytes for each ancestor.

### 10.4 Alternatives not chosen

- **Making community and policy cards public.** Simpler and closer to standard tools, but ruled out: they should not be public (David, 2026-12-30).
- **A press-certified summary of the chain.** Ancestors would stay hidden from verifiers, but verifiers would have to trust the presses for it. It could be offered later to communities that need more privacy.

---

## 11. Open questions

1. **Is there a backstop for deletion?** The policy decides who can order one (§6.2). Should the governance committee be able to step in when a policy names nobody suitable, such as for illegal content? That would help people harmed by a hostile community, but gives the committee power over every card.
2. **Is it acceptable that anyone shown a member's card can read the community's policy and issuer cards?** (§10.3) If not, the certified summary is the main alternative.
3. **Should presses require the fetch token,** or serve encrypted cards to anyone with the DID, as many standard tools expect?
4. **Is a public revocation flag acceptable?**
5. **DID method.** A custom `did:mcard` needs a resolver that others would have to adopt. `did:web` works today, but ties a card to a domain name. The earlier notes ruled out `did:key` and `did:webvh`.
6. **Same two readers for a card's life, or new ones each time?** (§8)
7. **Hiding update frequency.** Each version could instead sit at an unlinkable spot in the registry, found with a secret in the card. It hides activity, but is more complex. Worth it later?
8. **Backup.** The holder now has two secrets to back up per card. Losing the content key makes the card unreadable unless the issuer still has it.

---

## 12. Tests to add to the prototype

1. Scanning the full registry reveals no DID and no link to a stored card.
2. A person with only the DID can check a signature but cannot read the card.
3. Showing a card through a logging relay leaks no content key.
4. An old version shown after an update or a revocation is detected.
5. A blob built to open as two different cards is rejected.
6. After a deletion order, no press serves the content, and the card's current version still checks.
7. After a content key change, a past viewer sees a revocation but cannot read new versions.
8. A revocation succeeds while the holder is submitting updates continuously.
9. A press that is not a reader can check a signature but not decrypt.
10. A verifier given one content key can check a card all the way to the root.
11. After a community changes its key, existing cards still check, and a member can update theirs once they collect the new key.
12. A card with an altered ancestor key or version is rejected.
13. A deletion order from someone the policy does not allow is refused.
14. After a holder deletes a negative note they are allowed to delete, verifiers still see that one existed.
