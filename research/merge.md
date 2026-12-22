# Merging two identities

Proposal, design only. A person makes a second identity B, on a second device, before realising they already have
identity A. They want B folded into A: everything that names B should count as A, and B should stop. This file says
what muid adds so that "B is merged into A" can be checked by anyone from the witness's records and log, and what does
not move. Moving an application's own data from B to A is the application's part, not muid's.

Preventing the mistake comes first. The id page asks "New here, or already have an identity on another device?" before
it makes any passkey, and puts joining an existing identity next to creating one (§8). A merge is for the cases that
get through anyway.

## Findings

1. **No merge in established identity systems; the pattern is a signed, delayed, cancellable change.** Account
   linking in OIDC and email providers is a server's decision, recorded nowhere a third party can check. did:plc and
   KERI have rotation and recovery, with no operation that folds one identifier into another. The nearest checkable
   pattern is the one R1–R5 and R11 already combine: a change signed by a majority of the keys it binds
   (TUF root rotation, KERI), sequenced once per predecessor (did:plc `prev`), queued for a window during which
   anyone entitled may cancel it (Zodiac Delay, Candide, Argent). See [prior-art.md](prior-art.md).
2. **A merge binds both identities, so both must sign it, each as it signs its own changes.** A merge gives B's
   history to A, which only B may grant, and makes A answer for B's history, which only A may accept. So each side
   signs as R1 asks for one of its own changes: a strict majority of its settled roots. One device with a root in both
   identities signs for both (its signature counts on each side), which is how the common case works: the person first
   adds B's passkey to A with an ordinary change (R1, the id page's Add another device), then signs the merge from
   that device.
3. **A merge must not carry keys.** A TLA+ model of merging shows that if a merge statement could carry a key for
   A to receive B's things, a thief holding a B device could replay an honest statement naming that key. So the
   statement says who merged into whom, and nothing else. Adding B's passkeys to A is a separate, ordinary membership
   change on A, which each added root co-signs (R1). A key that an application needs comes from A's own records.
4. **A merge that is cancelled must leave no trace.** An identity a contest ends (R5) is the right answer for a
   disputed membership change: a thief may hold every root the owner holds, so a reverting contest would let the two
   take turns for ever (R5's prior art). A merge is different. Neither identity loses a root by it, and an owner who
   cancels a merge they did not ask for has nothing to gain from B ending. So a merge is cancelled as a recovery under
   notice is (R11): any root of either identity cancels it, and both identities are as if it was never asked. The cost
   is R11's: a thief with a root of B can keep cancelling the owner's merges. The owner answers that as they answer it
   for a recovery: they remove the thief's root first (R1).

## Proposed rule (R12, not yet in SPEC)

- **Record.** A **merge** `{ identity, into, prev, into_prev }`, where `identity` is B, `into` is A, `prev` is B's
  settled membership id and `into_prev` is A's, so a merge signed against an older state of either is refused, as a
  membership record's `prev` is (R3). It is signed by a strict majority of the roots of `prev` and a strict majority of
  the roots of `into_prev`. It carries no root, key or designation.
- **Witness.** It accepts a merge only if both identities are alive, neither is frozen, neither has a pending
  membership record or a recovery under notice, A is not itself merged, and no other merge of B is under notice. It
  then signs a **notice** `{ identity, record, at }` for B (and the same for A, so A's readers see it), and appends
  it to its log, as for R11. While a merge is under notice, neither identity can anchor a membership record and B
  can't be named by another merge.
- **Cancel.** A root-signed **cancel** `{ identity, record }` by any root of B's or A's settled membership ends the
  notice. The witness signs **cancelled** and nothing of the merge remains: no state of B or A depends on it.
- **Maturing.** `CONTEST_WINDOW` after the notice, the witness signs **matured** for it. From then on, B's state is
  `{ ok: true, dead: true, merged: A, at }` where `at` is the matured statement's time. B has no authority, signs
  nothing, and gets no heads (R9), so every delegation issued under B stops verifying. A's state is unchanged, except
  that it lists `merged: [B, …]`. It is final: B never has a membership again, and no later record can merge B
  elsewhere, since a dead identity anchors nothing.
- **Reading.** `membershipState` of B's records gives `merged`, checked from B's and A's records together (both
  majorities). A reader counts B's past work as A's for work logged before the matured `at`. For work in the notice
  window it waits for the matured statement, or counts it as B's alone if the merge is cancelled.

## What does not move

- **Delegations issued as B.** They name B's membership. After maturing, B gets no head, so they stop verifying.
  An application re-grants under A, or lists them for the person to redo. The id page lists them from what it holds.
- **Anything signed or logged as B.** Receipts, logged delegations, revocations and log entries stay B's; they are
  facts about B. A reader maps B to A only through the matured merge: the log is never rewritten.
- **B's recovery parties.** They designate for B, which ends; to keep them, the person designates them again for A.
- **B's passkeys.** The merge doesn't add them to A; an ordinary change on A does, before or after. A passkey left
  only in B becomes useless once the merge matures.

## Without both passkeys

A merge needs a majority of each identity's roots, so it can't happen without the person's passkeys for both. The one
other way is R11: if either identity's roots were recovered by its parties after a notice, the recovered root can sign
the merge, again under a notice that the old roots can cancel. Nothing else signs a merge.

## What it takes in muid

- SPEC: R12, as above, and the `merge` record in §5's types.
- `src/membership.js`: verify a merge against both identities' records; `merged` in the state; refusals for a stale
  `prev` or `into_prev`.
- The witness: the acceptance rule, the notice, cancel and maturing (R11's code paths), and both identities' heads
  stopping or noting it.
- The model: `model/settled.mjs` states R12, and a TLA+ model checks that a cancelled merge leaves no
  trace and that no merge statement carries a key, and the core and witness are each tested against the model.
- The id page: "Merge another identity into this one", shown on a device with a root in both, listing what does not
  move before it signs.

## Consequences for the spec

- not yet in spec: R12 MERGE, as proposed above.
- §8: the id page asks "New here, or already have an identity on another device?" before making a passkey (muid
  #285).

## Unverified

- That no deployed identity system offers a verifiable merge: from the systems named in finding 1. A wider search may
  find one.
