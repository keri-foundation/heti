> This is a working paper from heti's development, kept for its history. It is not maintained, it may describe things that have since changed, and it cites the project's internal records freely. The current documentation starts at the [README](../../README.md).

# Delegated AIDs — the tranche plan

*Approved 2026-08-13. This is the tranche's shape and the research behind it; it is **not** a
`this.i` decision — each consequential choice below still gets its own node and its own commit
before the code it justifies (`dev/methodology.md`). The per-group test catalogue lands separately
as `docs/delegation-tdd.md`, matching `docs/produce-tdd.md`.*

*Ticks opened from this document: `5gpt` (the OOBI precondition, T0), `7oxg` (consume half, T2–T3),
`5kyr` (produce half, T4–T5), `5t5x` (the upstream keripy route fix), `26e5` (the keripy#1498
dependency), `22il` (the `DID` trait), `6rdy` (the spec question), `2jae` (keripy's OOBI client).*

## 1. Recommendation

Delegated AIDs are the right next tranche. Multisig and dossier-style joint issuance both need
machinery delegation will build (a counterparty ceremony, a cooperative gate on an establishment
event), delegation is the only one of the three with a concrete blocked consumer already recorded
(tick `7252`), and it is the one that keripy implements most completely today, so heti is wrapping
rather than pioneering.

The one thing genuinely upstream of it is not a tick: the anchored-consume contract is single-AID by
construction, and delegation is the first thing that breaks that. That is inside this tranche, not
before it.

## 2. Open ticks — none are preconditions

| tick | relation to delegation |
|---|---|
| `7oxg` | **is** the consume half of this tranche |
| `7252` | **blocked by** it — keria agent AIDs are delegated, so the external-oracle KEL debt gets unblocked as a by-product |
| `2lpy` seal-anchored verification | **not** a precondition. keripy's `Kevery` finds and checks the delegating seal itself during replay (`core/eventing.py:validateDelegation`), so KEL delegation needs no seal API from heti. The produce-side delegator role does build "find this seal in that KEL", which is a chunk of `2lpy`'s KEL side delivered early. |
| `3bz4` | rides on `2lpy`; ACDC/TEL, untouched |
| `3zoj` party construction / AID shape | **coupled, not blocking.** A delegated AID is a third party shape beside naked-non-transferable and transferable+witnesses. Minting one forces part of `3zoj`'s question, so record the answer for the delegated case and leave the rest open. |
| `4onh` | independent, but delegation touches the same rule — an empty `n` in a `dip` means non-transferable, in a `drt` means abandoned (spec `spec/spec-body.md:340`). Cheap to close in passing if the delegated shape makes the fixture reachable. |
| `2rpm`, `3izs`, `3jny`, `5hmx`, `6wup`, `2y74` | independent |
| `7buu` | housekeeping; do it in passing |

## 3. What the spec requires, from `[private reference]`

The subtleties that must not be got wrong:

- **A delegation is a pair of events, and the binding is two-way** (`:1609`, `:1611`). The delegatee's
  `dip` names the delegator in `di`; the delegator anchors a Key Event seal `[i, s, d]` for that
  exact event in its own KEL. Both are required. The delegatee's AID is the SAID of a `dip` that
  contains `di`, so the delegatee is cryptographically bound to its delegator from birth.
- **`drt` carries no `di`** (`:814`). The delegator comes from the `dip` and can never change. A
  delegated AID has exactly one delegator for its whole life.
- **One delegating event may approve several delegations** (`:1613`), and seal order within the `a`
  list is load-bearing for superseding rule B2.
- **The validator's obligation** (`:1779`): a party that is not controller, witness or delegator MUST
  verify controller signatures, witness signatures, and the delegator's anchoring seal before
  accepting the event. That is exactly heti's consume half.
- **The delegator's obligations** (`:1777`): MUST verify the delegatee's controller and witness
  signatures before anchoring; MUST NOT approve a remote-sourced delegable event; SHOULD NOT
  auto-approve a delegated rotation whose witness-pool change drops below the prior threshold —
  because that is precisely how a compromise of the delegatee's pre-rotated keys escapes the witness
  pool's local-only protection.
- **`DND`** (`:381` region): a validator MUST drop delegated events whose delegator carries the
  Do-Not-Delegate trait. keripy checks it (`dkever.doNotDelegate`).
- **Superseding rules B1/B2/B3 and the C recursion** (`:1812`–`:1824`): a delegated rotation may
  supersede only the **latest-seen** delegated rotation, and only by reference to the delegator's
  KEL. heti must not reimplement this; it must not *defeat* it either, which is a live risk because
  `_forks_reversed` replays evidence in reverse order specifically to make superseding
  order-independent, and the delegated rules depend on the delegator's KEL being present in both
  passes.
- **`DID` (Delegate-Is-Delegator)** is in keripy's `TraitCodex` but enforced nowhere, and the spec
  prose that pins it to the delegatee's `dip` is an unmerged PR against the `v1.1` branch
  (trustoverip/kswg-keri-specification#306, Bakobo-authored). heti **reports** the trait in
  `KeyState.traits` — it already would — and acts on nothing, per `@tynop7` and `@3pszqp`. Nothing
  builds authority equivalence on it while the normative text is in flight.

## 4. In-flight work to account for

- **WebOfTrust/keripy#1498** (lenkan, open) — witnesses accept `dip`/`drt` before the delegator has
  anchored, and never back-fill the authorizer event seal, so a witness serves a delegated KEL that
  is permanently missing its `-S` source-seal couple. **Not in heti's pinned fork.** Consequence:
  evidence fetched from a delegatee's witness may lack the couple, and heti must rely on keripy's
  eager KEL walk (`processEscrows` → `processEscrowPartialDels`, which passes `eager=True`) with the
  delegator's KEL already loaded. That path works — measured — but it means the gather cannot treat
  a missing couple as a fault.
- **WebOfTrust/keripy#1343** (kentbull, open) — Doer-level multisig delegation integration tests.
  Worth reading before writing heti's ceremony: it is the reference for what the delegator and
  delegatee each have to run (`MultisigDelegationApprover`, `KeystateQueryDoer`), and it names the
  discovery step the delegatee needs — query the delegator's KEL until the approving seal appears.
- **Bakobo-authored spec PRs #306, #307, #309, #310** — all delegation-adjacent, all unmerged. #306 is the
  one with normative weight.
- No third-party spec PR touches delegation.

## 5. What is already broken in heti, measured not guessed

Probes run against the pinned fork on 2026-08-13, using `heti.testing.baseline`'s existing
`Baseline.delegate()`:

- **Replay works when the chain is present, in either segment order.** A delegator segment and a
  delegatee segment fed to `_accumulate` establish both key states regardless of which comes first,
  because the single `processEscrows()` pass resolves the partial-delegation escrow eagerly. Depth-2
  chains are **unmeasured** — one pass may not reach a fixed point, and the kit cannot build one yet.
- **`_rewind` cannot re-establish a delegated AID at all** (`src/heti/anchored/consume/resolve.py:263`).
  It clones only `pre=aid` into a fresh environment, so the delegator's KEL is absent and the
  delegatee never enters `kevers`. Every `as_of` on a delegated AID would fall through to
  `e.state.missing.kel.r`.
- **`_agreement` marks every source as lagging** (`resolve.py:354`). It replays each segment *alone*;
  a delegatee segment alone establishes nothing, so no source ever agrees and any threshold is
  unreachable.
- **`_versions` and `_forks_reversed` have the same single-segment problem** (`resolve.py:210`,
  `:166`), so duplicity on a delegated AID would be neither detected in the reversed pass nor
  attributed to a source.
- **`_why_nothing_was_established` does not read the partially-delegated escrow** (`resolve.py:287`),
  so a chain missing its delegator reports a generic missing KEL rather than naming which AID is
  missing.
- **Produce: the delegator primitive already exists.** `OwnFacet.anchor(seals=[...])` accepts an
  event seal `{i, s, d}` today (`produce/facets.py:324`). What is missing is the checking that must
  precede it.
- **Produce: the second gate is unknown to the code.** `_settle_prior` and `_demand_witnessed`
  (`produce/facets.py:216`, `:236`) treat toad as the only completion condition. A delegated
  establishment event needs the delegator's seal *as well*, and keripy reports `accepted=True` with a
  kever at sn 0 before any approval exists — the landmine `.ignored/produce-handoff.md:88` flagged.

## 6. The plan

**T1 — Design, recorded in `this.i` before any code.** The contract questions delegation forces:
what evidence for a chain is (this supersedes the single-AID reading of `@nh3txp` and `@4ixjgb`);
what a verdict says about the chain above the subject AID; what agreement and duplicity mean per AID
in a chain; whether there is a depth bound; where the produce-side ceremony's seam falls. `@axzxac`
gets amended rather than replaced — the refusal stays for a chain heti cannot complete, it stops
being unconditional.

**T2 — Consume half, pure path.** Accept a delegated AID when the evidence carries the chain; refuse
with an error that *names the missing delegator* when it does not. Fix `_rewind`, `_agreement`,
`_versions`, `_forks_reversed` to carry chain context. Drive escrows to a fixed point and measure
depth-2. Report `DND`, delegator abandonment, and duplicity found in a delegator's KEL. Superseding
stays keripy's, tested through rather than reimplemented. The testing kit grows depth-2, a
DND-delegator recipe, an unapproved rotation, and a superseded delegated rotation.

**T3 — Consume half, gather.** Walk the chain from `di` upward, and answer the addressing question
in §7. Per-AID silence and omission semantics.

**T4 — Produce half, delegatee.** `mint(delegator=…)` producing a `dip`; a facet that honestly
reports *incepted but unapproved* rather than pretending sn 0 is key state a verifier would accept;
the two-gate completion (delegator seal **and** toad) applied to `dip` and `drt` alike; the approval
request as a conveyable artifact; the poll-for-seal loop against the delegator's witnesses, which is
the consume half's `WitnessWatcher` reused.

**T5 — Produce half, delegator.** `approve(...)` that performs the spec `:1777` checks before
anchoring: delegatee signatures, witness signatures at the delegatee's own toad, and the
witness-pool-change refusal on a `drt`. `do_not_delegate=True` at mint, mirroring
`establishment_only`.

**T6 — Debts.** Capture a keria agent KEL and close `7252` — the external oracle the consume half
has owed since its own tranche. Close `7oxg`. Revisit `4onh` and `7buu`.

Sequencing note: T2 is the largest and the one with the most measured breakage. T4 and T5 can be
built in either order but must be tested together, since the ceremony is only real when both sides
run — which is exactly why this can be a heti tranche at all and multisig-with-a-wallet cannot: heti
can be both parties without faking either.

## 7. How the consume half finds the delegator's evidence — settled by research

*Researched 2026-08-13 against `[private reference]` main (`9d01c5dd5`) and the spec. Supersedes the
three-option question this section originally posed.*

### 7.1 The delegator's OOBI does not appear in the delegate's KEL

Disproved, and the reason is structural rather than incidental. A KEL contains no URLs at all: key
events are `icp`/`rot`/`ixn`/`dip`/`drt`, and endpoint information travels in `rpy` messages with
routes `/end/role/...` and `/loc/scheme` (spec `spec-body.md:2626` ff., stored in keripy's `db.ends`
and `db.locs`). A `dip` carries `di`, which is the delegator's **AID** and never an address. Nor
could a delegatee assert one: a loc-scheme reply is signed by the AID it is about, so a delegatee
has no standing to publish its delegator's endpoint.

### 7.2 But the delegate's OOBI *response* carries the delegator's whole KEL

This is the better version of the theory, and it is true today.

`OOBIEnd.on_get` (`src/keri/end/ending.py:520`) serves a controller OOBI via `hab.replay(aid)`, and
`Hab.replay` (`src/keri/app/habbing.py`) begins with `self.db.cloneDelegation(kever=kever)` before
`clonePreIter(pre)`. `Baser.cloneDelegation` (`src/keri/db/basing.py`) is **recursive** — it walks
`kever.delpre` to the root and yields each delegator's KEL, root-first, ahead of the delegatee's own.

`OOBIEnd` also refuses to serve a delegated AID at all unless it holds the delegator:

```python
if kever.delegated and kever.delpre not in self.hby.kevers:
    rep.status = falcon.HTTP_NOT_FOUND
```

Measured (`/tmp/heti-clonedeleg.py`, against heti's pinned fork): for a depth-1 delegation,
`cloneDelegation` yields 1127 bytes containing the delegator's AID, and the concatenation
`cloneDelegation + clonePreIter` **establishes the delegatee's key state on its own**. `clonePreIter`
alone does not.

### 7.3 And the ceremony does push the delegator's KEL to the delegatee's witnesses

The second theory, also true — as a keripy convention, not a spec MUST. `Anchorer` (the delegatee's
side of the ceremony, `src/keri/app/delegating.py`) in `processUnanchoredEscrow` waits for the
delegator's approving seal, pins the authorizer event seal into `db.aess`, and then calls
`publishDelegator(pre)`, whose body is exactly `for msg in hab.db.cloneDelegation(hab.kever):
publisher.msgs.append(...)` — the delegatee publishing its delegator's KEL to its **own** witnesses,
before waiting for receipts. That is what makes `OOBIEnd`'s guard normally satisfiable at a witness.

Nothing in the spec requires it. A non-keripy delegatee, or a keripy one that did not run `Anchorer`,
leaves its witnesses unable to serve its OOBI at all.

### 7.4 The finding that actually matters: heti is on the wrong route

keripy's stock witness (`indirecting.setupWitness`, which heti's own produce tests already run)
mounts both routes on one server, and they disagree about delegation:

| route | implementation | serves the chain? |
|---|---|---|
| `/oobi/{aid}/{role}/{eid}` | `OOBIEnd` → `hab.replay` → `cloneDelegation` + `clonePreIter` | **yes**, recursively, root-first |
| `/query?typ=kel&pre=` | `QueryEnd` (`app/indirecting.py:1191`) → `clonePreIter` only | **no** |

heti's `WitnessWatcher` (`src/heti/anchored/consume/witnesses.py:43`) uses `/query`, chosen by
`@pskhoz` to stay outside keripy's signed-`qry` layer and keep the consume half keystore-free. That
reasoning holds for the OOBI route too — it is equally unauthenticated — so the option is open.

Note also that `QueryEnd`'s `clonePreIter` omits the `-S` source-seal couple whenever the witness
never back-filled it, which is the open bug in WebOfTrust/keripy#1498. So on the `/query` route heti
gets neither the chain nor the couple.

### 7.5 What to do

**Evidence carries the chain, and heti fetches it from the OOBI route.** Option (1) of the original
three, with the discovery problem dissolved rather than solved: nothing has to find the delegator's
address, because the delegatee's own witness already serves the delegator's KEL when asked on the
right path. Caller-supplied delegator watchers stay as the escape hatch for a witness that 404s.

Two consequences for the plan: T3 gains "fetch on the OOBI route, and reconcile that with the
`Segment`/`Source` contract, since one response now carries several AIDs"; and T2 must treat a
delegated AID whose chain is absent as a *fetch-path* failure with a specific error, not a generic
missing KEL.

**Worth contributing upstream:** make `QueryEnd` use `hab.replay` instead of `clonePreIter`, so the
two routes stop disagreeing. Small, obviously correct, and independent of #1498. heti is not blocked
on it.

## 8. Precondition: OOBI resolution robustness

Audited 2026-08-13. heti's OOBI resolution is **not** robust to the standard set out here, and the
gap is real enough to be worth closing first.

What heti already does right: `_oobis_for` (`src/heti/anchored/produce/lockbox.py:346`) widens from
the bootstrap URL to one canonical OOBI per witness **in the proved current key state**, built in
keripy's `/oobi/<aid>/witness/<witness>` form. That is the "as many canonical OOBIs as there are
witnesses" requirement, and it reads the witness set from the replayed KEL rather than from whoever
supplied the URL.

The gaps:

1. **Resolution is single-source.** `_resolve_other` (`lockbox.py:251`) fetches exactly one URL and
   accepts what it establishes. The consume half's `gather` pools a watcher set with a threshold;
   the produce half's address book does not. So heti resolves contacts to a weaker standard than it
   verifies them to, which inverts the relationship those two halves should have.
2. **No second pass against the widened set.** The current witness set is only *known* after the
   first fetch, and an honest witness may report a later state including a witness rotation. heti
   computes the widened canonical list and never re-fetches through it, so a rotation that moved the
   AID off the introducing witness is learned but not acted on.
3. **Duplicity is checked within one response.** `_resolve_other` reads `db.ldes` after absorbing,
   but a fork visible only across witnesses cannot appear in a single witness's answer. Same root
   cause as (1).
4. **The OOBI's EID is parsed away.** `_aid_in` (`lockbox.py:488`) takes only `parts[1]`, the CID, and
   discards `parts[3]`, the EID. So heti cannot report that an introducing witness is not in the
   proved current witness set — which is not an error (the OOBI may simply be older than a rotation)
   but is worth being able to say.
5. **`lax=True` in `_absorb_replies`** (`lockbox.py:524`) against `lax=False` in the consume half's
   `_accumulate` (`resolve.py:141`). Verified not to bypass delegation validation — `locallyOwned`
   reads `.prefixes`, not `lax` — but the two paths should differ deliberately or not at all.

keripy is no better here, for the record: `Oobiery.processClients` (`app/oobiing.py:489`) fetches one
URL, parses, and marks resolved; it even takes `obr.cid` from a server-asserted response header. So
this is heti getting it right rather than heti catching up.

**Recommendation.** Make OOBI resolution go through the watcher-set posture the consume half already
owns, rather than keeping a second, weaker fetch path in the produce half: resolve once to learn the
key state, widen to the canonical OOBIs the proved state designates, re-fetch across a
toad-satisfying subset, and pool the results as `Segment`s exactly as `gather` does. That is a
consolidation worth doing on its own merits, and delegation makes it load-bearing, because a chain
multiplies the number of AIDs whose OOBIs must be resolved. It becomes **T0**, ahead of T1.

*Not yet measured end-to-end over HTTP.* Confirming the two routes' behaviour against a live witness
needs a delegated AID standing up in the produce half's witness harness, and driving a delegation
ceremony is T4/T5 work. The reading and the `cloneDelegation` measurement are unambiguous, but the
first thing T3 should do is prove it over the wire.

## 9. Every finding, and what happens to it

Nothing above is left as knowledge without a disposition.

**Inside the tranche** — no separate ticket, because the plan is the ticket:

| finding | where it lands |
|---|---|
| `_rewind` cannot re-establish a delegated AID (`consume/resolve.py:263`) | T2, noted on `7oxg` |
| `_agreement`/`_versions`/`_forks_reversed` replay each segment alone (`resolve.py:354`, `:210`, `:166`) | T2, noted on `7oxg` |
| `_why_nothing_was_established` never reads `db.pdes` (`resolve.py:287`) | T2, noted on `7oxg` |
| one `processEscrows()` pass proven at depth 1, unmeasured beyond | T2 — measure before relying on it |
| heti's watcher is on the delegation-blind `/query` route (`consume/witnesses.py:43`) | T3 — move to the OOBI route, prove it over the wire |
| a single OOBI response now carries several AIDs | T3 — reconcile with the `Segment`/`Source` contract |
| `OOBIEnd` 404s a delegated AID whose delegator the witness lacks, and requires `fullyWitnessed` | T3 — both are ordinary fetch failures, and must read as such rather than as verdicts |
| the two-gate completion of a delegated establishment event (`produce/facets.py:216`, `:236`) | T4, tick `5kyr` |
| the delegator's pre-approval checks, spec `:1777` | T5, tick `5kyr` |
| `do_not_delegate` at mint | T5, tick `5kyr` |
| OOBI resolution is single-source, and four gaps under it | **T0**, tick `5gpt` |

**Outliving the tranche** — each has a tick, and each says what would close it:

- **`5t5x`** — `QueryEnd` should serve `hab.replay`, not `clonePreIter`, so keripy's two routes stop
  disagreeing about delegation. **Two destinations, and they are not the same act.** `bakobo/keripy`
  is Bakobo's own fork and heti's pin, so the change can land there directly. `WebOfTrust/keripy` is
  the real upstream, and the standing rule for that org is that Daniel does every act of
  communication himself — so the deliverable there is a prepared branch pushed to `dhh1128/keripy`
  plus the PR text, and Daniel opens it. **Timing: during T3**, not before, because that is when
  heti will have proved the route difference over the wire and the PR can cite a test rather than a
  reading.
- **`26e5`** — keripy#1498 is absent from the pin, so a witness's copy of a delegated event lacks
  its `-S` couple. Closes when the fork is re-pinned past the merge and the leniency it forces comes
  back out.
- **`22il`** — the `DID` trait. heti reports and does not act. Closes, or becomes an upstream
  contribution, only if spec PR #306 lands and makes the placement rule normative.
- **`6rdy`** — nothing normative requires a delegatee to make its delegator's KEL discoverable.
  Held deliberately: raise it, if at all, after the tranche has produced implementation experience,
  and Daniel raises it in his own words.
- **`2jae`** — keripy's `Oobiery` files a contact under a server-asserted AID. No heti impact;
  recorded so it is not re-derived.

**Unblocked rather than owed:** `7252`, the external-oracle KEL, which delegation support turns from
blocked into a capture job — taken from the OOBI route, per `5t5x`.
