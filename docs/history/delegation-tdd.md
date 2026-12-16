> This is a working paper from heti's development, kept for its history. It is not maintained, it may describe things that have since changed, and it cites the project's internal records freely. The current documentation starts at the [README](../../README.md).

# Test strategy for the delegation tranche

*Approval gate: `dev/methodology.md` §5 step 6 requires this be approved before implementation.
Coverage target is unchanged — 100% branch of new code, CI-enforced. The tranche's shape and the
research behind it are in [`delegation-plan.md`](delegation-plan.md); this is the catalogue.
Derived from `this.i`: `@7xvdw8yv` (corroboration) for T0, with the later groups' nodes recorded as
each group is reached.*

Group letters continue `docs/produce-tdd.md`'s (`P`, `M`, `R`, `A`, `S`, `O`, `L`, `X`, `W`, `E`) and
do not reuse them. **[D]** marks a row whose failure would be a *design* defect rather than a coding
one — the rows worth arguing about before they are written.

## 1. What makes this tranche different from the last two

The consume half's adversarial cases were byte strings; produce's were state and races. Delegation's
are **relationships between two parties that neither can complete alone**, and the honest way to test
that is to run both parties for real. `tests/produce/witnesses.py` already stands up genuine keripy
witnesses behind controllable relays, and `tests/produce/test_others.py` already runs a second
lockbox as a genuine counterparty rather than a mock of one. Both carry straight over: a delegator
and a delegatee are two lockboxes, and every posture a test needs from a witness is a relay mode.

The one thing that is genuinely new is that a **single answer now concerns several AIDs**. Every
type in the anchored-consume contract was written single-AID (`@nh3txp`, `@4ixjgb`), so the rows
below that look like they are about plumbing are really about that contract.

## 2. Corroborated OOBI resolution (`C`) — T0, tick `5gpt`

Resolution becomes two phases (`@7xvdw8yv`): bootstrap from the URL the caller was handed, which is
the only step that can teach an endpoint at all, then corroborate the *proved* key state across the
witnesses that state designates, requiring **toad answers** — not toad agreement.

| # | Scenario | Expected |
|---|---|---|
| C1 | **[D]** Add a contact whose proved state designates 2 witnesses at toad 2, both up | Resolves; both witnesses were asked, not just the introducing one |
| C2 | **[D]** Same, one witness down so only 1 of 2 answers | `e.state.pending.corroboration.r`; **no contact is written** |
| C3 | **[D]** Retry C2 with the witness back up | Resolves; no duplicate entry |
| C4 | **[D]** Bootstrap OOBI names a witness the contact has since rotated *out* | Resolves anyway, corroborated by the current set; the stale witness's answer counts toward nothing and is not an error |
| C5 | **[D]** `learn_witness` against a witness (non-transferable, designates none of its own) | Bootstrap only; no corroboration attempted, and toad 0 is satisfied trivially |
| C6 | **[D]** Contact that is transferable but designates no witnesses | Bootstrap only; same carve-out, reached by a different route |
| C7 | **[D]** Two witnesses serving conflicting versions of one event | `e.state.conflict.duplicity.f` — and it is only reachable *because* both were asked |
| C8 | **[D]** One witness holds a rotation the other has not served yet | The rotation is adopted (union, not ballot); the laggard still counts toward toad |
| C9 | Corroborating witness answers with garbage | Treated as no answer; toad is short by one |
| C10 | Corroborating witness answers with a KEL for a different AID | Same as C9 — contributes nothing, and is not a format error (`@wrhnq3`) |
| C11 | `refresh` on an existing contact | Corroborates the same way a first resolution does; the two share one path |
| C12 | `refresh` after the contact rotated its **witness set** | Corroborates against the *new* set, not the set held before the refresh |
| C13 | A key state notice arriving in an OOBI response | Not accepted from an untrusted source; `lax=False` (`@lg5q7y`) |
| C14 | `oobis` on a resolved contact | Unchanged from O15 — widened from the KEL — but now every one of them has been fetched from |
| C15 | Bootstrap URL that never answers | `e.env.oobi.timeout.r`, unchanged from O5: corroboration never begins |
| C16 | Contact designating 3 witnesses at toad 2, all 3 up | Stops at toad rather than insisting on all three |
| C17 | **[D]** Contact rotates onto a witness the resolving party has no address for | Refuses, **naming** that witness — a partition must not silently lower a declared threshold |
| C18 | Bootstrap host answers, then goes dark before it can teach the rest of the set | Reported as the shortfall it is, not raised as a transport failure |

Rows C1–C8 are the design surface. C9–C16 guard the edges the two-phase shape opens. C17 and C18
were **added during implementation**, and C17 is the more interesting of the two: it records a limit
that only appeared once the code ran against three real witnesses. Only a witness can publish its own
address — an OOBI response carries whatever loc-scheme replies its server happens to hold, and a
witness does not hold its peers' — so a controller that rotates onto a witness nobody in the exchange
has heard of leaves that witness unreachable, and asking the others harder does not fix it. C4 keeps
its claim (a stale EID costs nothing) and C17 states the claim it does *not* make (reaching the
current set is still required).

## 3. Delegated identifiers in the consume half (`D`) — T2, tick `7oxg`

Landing in two steps. The first is the escrow fixed point, which is a precondition for anything
deeper than one link and is where the kit grows chains.

| # | Scenario | Expected |
|---|---|---|
| D1 | One-deep chain, root + delegatee | Every link establishes |
| D2 | **[D]** Two-deep chain | Every link establishes — the row the fixed point exists for (`@3gx32zqn`) |
| D3 | Three-deep chain | Same, with no further help: a fixed point, not a second pass bolted on |
| D4 | **[D]** Delegatee whose delegator sealed nothing | Still establishes nothing — iterating must not become a way of eventually accepting what fails closed |
| D5 | **[D]** Root carrying `DND` | Only the root establishes; the identifier it purported to delegate does not (spec `:381`) |

| D6 | **[D]** A delegated identifier resolved rather than refused | The blanket refusal is gone (`@8zy2zrh3`) |
| D7 | **[D]** `verdict.delegation` on a two-deep chain | The chain's key states, immediate delegator first, root last |
| D8 | A root identifier | `delegation` is empty rather than absent — one shape, not two |
| D9 | **[D]** Evidence with the subject but not its delegator | `e.state.missing.kel.r` **naming the delegator**, read off keripy's `pdes` escrow |
| D10 | **[D]** `as_of` on a delegated identifier | Rewinds; the chain is loaded into the rewind environment before the subject replays |
| D11 | **[D]** A fork in the **delegator's** KEL | `e.state.conflict.duplicity.f` naming the delegator — same code, since it IS-A the same fact elsewhere (`@jqffos`) |
| D12 | An unapproved chain in evidence, asked about a *different* absent AID | The identifier asked about is the one named; somebody else's shortfall is not attributed to it |

D9 and D11 are why two error contracts changed: `DUPLICITY` gained the AID it was found in, and the
missing-KEL refusal learned to name somebody other than the subject. `e.feature.unsupported.aid.deleg.f`
is **retired** — nothing raises it, and a registry entry nobody raises is a promise heti never keeps.

## 4. Gathering a chain (`G`) — T3, tick `7oxg`

The watcher asks `/oobi/<aid>/witness/<eid>` and falls back to `/query?typ=kel` on a 404
(`@9ffgeyjj`). Rows G1–G5 run against a stand-in that serves both routes the way keripy's own ends
do — including the difference that motivated the move, since serving one body from both paths would
test nothing. C19 and C19b in `tests/produce/test_corroboration.py` re-take the same measurements
against real keripy witnesses over a real socket.

| # | Scenario | Expected |
|---|---|---|
| G1 | **[D]** Which route is asked first | The OOBI route — the only one that can establish a delegated AID |
| G2 | **[D]** A delegated AID gathered end to end | Verifies, and the verdict carries its delegator |
| G3 | **[D]** OOBI route 404s (latest event short of toad) | Falls back to `/query` and still gathers |
| G4 | The fallback's shape | One source, one segment — two attempts at one answer, never two answers |
| G5 | **[D]** The fallback on a *delegated* AID | Cannot establish it, and the refusal names the delegator |
| D13 | **[D]** A stream carrying the endpoint replies an OOBI serves | No fault attributed to the subject; before the fix a healthy stream read as a bad controller signature |
| C19 | Gather over the real keripy OOBI route | Verifies at threshold 2 against two real witnesses |
| C19b | A real OOBI 404 on an under-witnessed identifier | The fallback carries it; the last fully witnessed state is reported |

**Still owed:** the wire proof for a *delegated* AID against real witnesses. It needs a delegated
identifier standing up in the produce harness, which is T4's work — heti cannot yet mint one. D13
and G2 prove the chain path at the unit level and against the stand-in; C19 proves the route against
keripy. The gap between them closes when T4 lands.

## 5. The delegation ceremony (`K`) — T4 and T5, tick `5kyr`

Two lockboxes, both real, against real keripy witnesses (`@8vhr5458`, `@9uedl5cg`). The ceremony is
four verbs and two artifacts: `mint(delegator=…)` → `approval_request()` → `approve(request=…)` →
`accept(approval=…)`, with both artifacts ordinary genus-pinned KEL bytes.

| # | Scenario | Expected |
|---|---|---|
| K1 | A freshly minted delegatee | It has a key state and `approved` is False — keripy accepts its own `dip` locally, which is the landmine |
| K2 | **[D]** What `mint(delegator=…)` does on the unapproved path | Returns the facet; approval is not heti's to finish, so its absence is not a failure |
| K3 | **[D]** `sign`, `rotate`, `anchor`, `abandon` while unapproved | All refuse — each would emit something no validator could accept (spec `:1779`) |
| K4 | A root facet | `approved` is True without anyone saying so; one shape, not two |
| K5 | **[D]** The whole ceremony | Completes, and the delegatee signs |
| K6 | **[D]** The approved delegatee through the consume half | Gathered over the OOBI route from real witnesses and verified, with the chain in the verdict |
| K7 | **[D]** A delegated rotation | `approved` goes False again — every delegated establishment event is sealed, not just the first |
| K8 | The artifacts | Both `bytes`, both genus-pinned, carried by the caller |
| K9 | **[D]** A request naming a different delegator | Refused — sealing it would put an unbacked claim in this KEL permanently |
| K10 | Bytes that are not a key history | Refused as malformed |
| K11 | **[D]** A request short of the delegatee's own toad | `e.state.pending.witness.r` — the spec's MUST (`:1777`) |
| K12 | **[D]** A rotation swapping the witness pool wholesale | Refused, naming the remedy — the spec's SHOULD NOT, and the attack delegation exists to stop |
| K13 | **[D]** `do_not_delegate=True` at mint | `DND` in the traits; inception-only, so stated then or never |

K6 closes the wire proof §4 owed: a delegated identifier standing up in front of real witnesses,
fetched over the OOBI route, verified by the keystore-free consume half.

**How the delegator's MUSTs are enforced is worth recording.** heti does not re-verify signatures or
count receipts itself. A delegator cannot accept a delegatee's event into its own copy of that KEL —
keripy holds it back precisely because the delegation is not sealed yet — but on the way there
keripy verifies the controller signatures and requires the delegatee's own toad, and only an event
that survives both reaches the **delegable escrow**. So heti reads that escrow, and the spec's
obligations are enforced by the implementation that already knows how (`@4zqk7d`). The request is
absorbed as **local**, which is the spec's own distinction: a delegator MUST NOT approve a
remote-sourced delegable event, and a caller carrying the artifact by hand is the protected channel
that rule is about.

## 6. Still to be written

Groups for T4 (produce delegatee) and T5 (produce delegator) land as each group's `this.i` nodes
are recorded. They are deliberately not
sketched here: writing a catalogue before the decision it tests is how a test suite ends up
ratifying an implementation instead of constraining it.
