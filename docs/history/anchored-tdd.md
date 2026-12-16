> This is a working paper from heti's development, kept for its history. It is not maintained, it may describe things that have since changed, and it cites the project's internal records freely. The current documentation starts at the [README](../../README.md).

# Test strategy for the anchored bundle

*The test plan `dev/methodology.md` §5 step 6 requires be approved before implementation. Coverage
target is unchanged: 100% branch of new code, CI-enforced (`@g7t4mp`). Revised 2026-08-06 against
[`reviews/2026-08-06-anchored-contract/`](../reviews/2026-08-06-anchored-contract/), and again the
same day against the kit as built — where three rows turned out to be asserting behaviour keripy
does not offer, and one to be asserting the wrong disposition.*

## 1. The fact that shapes everything

`@lg5q7y` made verification **pure**: it takes evidence bytes and returns a verdict, consulting no
peer. (Pure means no *network* I/O and nothing external to trust — replay still accumulates into a
memory-mapped keripy database, since LMDB has no anonymous mode; see `@wklziv`.) So almost every
adversarial case is **data, not behaviour**. A malicious witness is a byte string. A
forked KEL is a byte string. A colluding witness set is a byte string. None of them need a mock, a
patch, or a fake collaborator — they need a *fixture*.

That inverts the usual answer to "what do we mock." The investment is a **scenario builder for
evidence**, and mocking is a thin afterthought confined to the two things that genuinely are
behaviour: a watcher (async I/O) and the clock (cache expiry).

## 2. The three test doubles, in order of cost

### 2.1 Evidence fixtures — the whole investment

A builder that produces `Evidence` (one endorsed, genus-pinned CESR segment per source) exhibiting a
named pathology.

**Build valid material with keripy, then mutate it.** Never hand-roll adversarial KELs. The risk that
justifies this rule: a homegrown builder is a *second implementation of KERI event construction*, and if
it is wrong in the same way heti's verifier is wrong, the tests pass and the code is broken. Producing
the baseline with keripy's own `Habery`/`eventing` and then applying explicit mutation operators keeps
exactly one implementation in play, and makes every fixture's deviation from valid a single readable
step.

```python
kel = baseline.inception(witnesses=3, tally=2).interact().rotate()   # keripy does the real work
evil = kel.mutate(resign_event(sn=2, with_=other_key))               # one named deviation
```

Mutation operators the catalogue in §4 needs. Over events: `resign_event`, `break_prior_digest`,
`receipt_over`, `receipt_from_stranger`, `drop_receipts`, `truncate`, `desync`, `reorder`,
`drop_event`, `abandon`. Over segments, which the endorsed-segment shape adds (`@4ixjgb`):
`endorse`, `strip_endorsement`, `forge_endorsement`, `endorse_from_stranger`, `strip_genus`,
`regenus`.

Two the first draft named are gone. A **fork** is not an operator at all: two recipes off one trunk
share a salt, so they share the identifier and the keys up to the divergence, and `forked_with`
joins the branches keripy signed — which is why `@d6gxvs` can leave to keripy the question of
whether a fork is duplicity or lawful recovery. And **`retarget_aid`** was never needed: evidence
about a different identifier is a second `Baseline` with a different salt, which `test_resolve.py`
has used since it was written, while rewriting `i` in place would invalidate every signature and
SAID, leaving no valid material to deviate from.

`resign_event` is what forces the per-event assembly path: the replay is framed by `messagize` from
the event and the signatures over it rather than cloned wholesale, so keripy still assembles and is
simply handed a wrong part. `clonePreIter` stays for the pristine baseline, so the happy path keeps
the production shape, and a control test replays a reassembled but unmutated log — without it a
defect in the reframing would be invisible in every fixture built on it and in none of their tests.

`truncate` and `desync` are deliberately separate operators, because they assert opposite dispositions
(`@wrhnq3`): a short segment is retryable, a desynced one is not.

### 2.2 A fake watcher — trivial, because the port is one method

`Watcher` is a protocol with a single async method, so the fake is a few lines returning scripted
`Evidence`. Its behaviours are silence, lag, fork, omission, and timeout (§4.2). No mocking library
needed; a hand-written class is clearer and typed.

### 2.3 An injected clock — small, and never patched

Cache-tier expiry and `max_age` need controllable time. Pass a `now()` callable into `Verifier` rather
than patching `datetime`, so tests stay parallel-safe and the dependency is visible in the signature.

## 3. Where the builder lives

A `heti.testing` package, built to public-API standard from the first commit (`@4zqk7d`) because imbu
and another consumer will both consume it — each needs to test its own verification paths against adversarial
evidence, and each would otherwise re-derive a KEL mutation kit. It sits above both bundles and may
import either, so the import-boundary tests must know it belongs to neither. It is not a place for
test-only conveniences that consumers would come to depend on.

**Published** (`@tax6he`, closing `@gsjd5k`'s hold and tick `3bw7`); it *was* held until `Evidence` settled. The shapes the kit
would freeze — `Evidence`, `Segment`, `Source`, `KeyState` — are the ones this review revised, and
publishing first would turn each revision into a breaking change for two repos. The trigger to publish
is a settled type, not a date; a consumer's test that someone needs before then and cannot write
without the kit publishes it early.

## 4. Scenario catalogue

### 4.1 Evidence pathologies (pure, no doubles at all)

Two axes decide these, and they answer different questions. **Escrow state** (keyed by identifier)
says what the log held back and why; **keripy's fault sink** (stream-wide, opt-in since
`bakobo/keripy@6d55f8e2`) says what the parse loop did. A fault is not a rejection — a stream cut
after its inception faults on the tail and still establishes the head — so heti judges by what was
established and reads faults only to explain a failure it has already found. Discriminate on a
fault's `disp`, which keripy documents as its stable axis: `flush` means framing was lost, `resume`
means a message-level fault the log-level checks already speak for.

One correction to that, learned on contact. The escrows do **not** account for an event keripy
refuses outright — a signature that verifies under no current key, a prior digest that chains to
nothing — because such an event is not held back at all, it is dropped. Only the fault records it,
and the escrows then show the *consequence*: every later event out of order behind a gap that will
never be filled. So a refusal is read from the faults and outranks the escrows it caused, by an
allow-list of kinds rather than a deny-list, since keripy documents `kind` as unpinned and an
unrecognised name must fall through to the reading it would have had rather than be promoted to a
permanent refusal.

| # | Scenario | Expected |
|---|---|---|
| E1 | Event signed by a key that isn't in the current key state | `e.proof.event.sig.f` |
| E2 | Prior-event digest doesn't chain | `e.proof.event.chain.f` — a distinct leaf, since keripy's `MisdigestError` now separates it from E1; match `e.proof.event.` for either (`@2mvzoq`) |
| E3 | Two valid conflicting events at one sn that the superseding rules do **not** reconcile (rot vs rot — rule A1) | `e.state.conflict.duplicity.f`, and in either segment order (`@d6gxvs`) |
| E4 | Receipt is over a different event digest | `e.state.pending.witness.r` — keripy drops the forgery, so the event is short of its tally and another honest witness settles it. **Not** `proof.receipt.sig`: a final code there would dress a liveness loss as a soundness verdict (`@2mvzoq`, `@wrhnq3`) |
| E5 | Receipt from an AID not in the designated witness set | `e.state.pending.witness.r`, same reasoning. The assertion that carries the weight is the property: standing is not transferable, so a stranger's verifying receipt never stands in for a silent witness |
| E7a | A segment is **desynced** — bad tritet, unknown code, mis-framed group | `e.input.format.evidence.f` |
| E7b | A segment is **short** — ends mid-primitive or mid-group | `e.state.missing.kel.r` |
| E6 | Fewer valid receipts than the controller's declared tally | `e.state.pending.witness.r` — **not** `pending.agreement`; a witness quorum and a source threshold are different quorums |
| E8 | Out-of-order events, predecessor missing | `e.state.pending.escrow.r` |
| E9 | Evidence is about a different AID than asked about | `e.state.missing.kel.r` |
| E10 | Superseding recovery rotation — a `rot` superseding an `ixn` at one sn (valid, and forks the log) | verdict on the recovered trunk, **whichever source answered first**: keripy reconciles this only when the `ixn` is seen first, so heti re-tests a conflict with the segments reversed (`@d6gxvs`) |
| E11 | **Historical key state**: signature valid at sn 3, evidence advanced past a rotation to sn 7 | `as_of=None` fails; `as_of=3` verifies |
| E11b | E10 crossed with E11: an attacker signs at sn 3, the controller's superseding rotation recovers at sn 3, evidence advances to sn 7 | `as_of=3` resolves to the **authoritative** event, so the attacker's signature fails |
| E12 | `as_of` past what the evidence reaches | `e.state.missing.kel.r` |
| E13 | `as_of` given a wall-clock `datetime` | `e.feature.unsupported.addressing.time.f` |
| E13b | `as_of` given a `str` that is not a qb64 SAID but parses as a datetime | `e.feature.unsupported.addressing.time.f`, **not** `e.state.missing.kel.r` |
| E14 | Empty evidence | `e.input.missing.evidence.f` |
| E15 | A **relayed** segment carries no endorsement | the bytes verify; the segment counts toward no threshold |
| E15b | A **first-hand** segment carries no endorsement | it counts: heti observed the delivery, so nothing is being asserted to it (`@hba6o7`) |
| E16 | A segment's endorsement signature does not verify | `e.proof.endorsement.sig.f` — owed, and blocked on pinning the attachment form (tick `6mov`) |
| E17 | **Forged quorum**: three relayed segments, one branch, endorsements all from one AID (or absent) | one source, not three — a `threshold=3` call refuses |
| E18 | A segment carries no genus code, or one this build does not speak | `e.feature.unsupported.genus.f` — never a silent mis-frame |
| E19 | The AID is delegated (`di` present) | ~~refused~~ — superseded by `@8zy2zrh3`; the chain verifies, and group `D` in `delegation-tdd.md` owns these rows |
| E20 | The AID was abandoned — a rotation to an empty next-key list | a verdict, with `key_state.abandoned` true and no error raised |

E11 is the case the ephemeral bundle cannot express at all, and it earns its place at the head of the
suite — but it demonstrates **historical key-state resolution**, not retrograde immunity, which is a
property of seal-anchored artifacts heti does not yet verify (`@vky5rj`, tick `2lpy`). E11b is what
keeps the `int` form of `as_of` honest, and E17 is what keeps `Agreement` from counting an adversary
three times.

### 4.2 Watcher behaviours (fake watcher)

| # | Scenario | Expected |
|---|---|---|
| W1 | A configured watcher never answers | reported in `Agreement.silent`; threshold judged on the rest |
| W2 | A watcher answers with an older sequence number | `Agreement.lagging` |
| W2b | **Rotation lag**: N−1 sources report sn 3, one supplies the valid rotation at sn 7 | the verdict is at sn 7, the rest are `lagging` — a majority never outvotes a valid rotation (`@3j4skx`) |
| W3 | Two watchers return conflicting versions at one sn | `Agreement.duplicitous` |
| W4 | **Omission**: a watcher withholds a rotation it holds | invisible from that source alone; detected once a second source supplies it |
| W5 | A watcher times out | `e.env.watcher.timeout.r` |
| W6 | Fewer agreeing sources than the requested threshold | `e.state.pending.agreement.r` |

W4 is the test that proves pooling earns its keep. It must be written so that the single-source case
*passes verification* — because the withheld rotation is undetectable there — and only the two-source
case catches it. A test suite that made omission detectable from one source would be encoding a
guarantee KERI does not offer.

### 4.3 Cache and freshness (injected clock)

| # | Scenario | Expected |
|---|---|---|
| C1 | An immutable item (past event, keyed by SAID) requested twice | fetched once |
| C2 | Key state older than `max_age` | refetched |
| C3 | A revocation-consulting call made with no `recency` | `TypeError` — a programmer contract violation, not a `BakoboError` (`@cohnne`) |

### 4.4 External oracles

The ephemeral bundle pinned RFC 9421's own Appendix B.2.6 vector rather than a self-made one
(`@s4v6kd`). The anchored equivalent: at least one KEL and receipt set from a producer that is **not**
our builder — keripy's own test fixtures, or a captured keria/signify-ts KEL — so a builder bug cannot
hide a verifier bug.

A deployed KERIA or signify-ts KEL is likely to be CESR **v1**, which is exactly what makes it the
right oracle for E18: the assertion is that an evidence stream whose genus the pinned parser does not
support **raises**, rather than silently verifying with fewer signatures. Get that assertion in
writing, not implied by the fixture passing.

## 5. Where property-based testing earns its place

Example-based for everything cryptographic: real signatures over real events, because a generator
cannot produce a valid signature without duplicating the signer.

Hypothesis for the **agreement function alone**, which is combinatorial arithmetic over (sources,
agreeing, lagging, diverging, silent, threshold) and is where an off-by-one hides. Properties worth
stating: a threshold above the number of sources always refuses; duplicity anywhere always dominates
any agreement count; and no combination ever produces a verdict when fewer than `threshold` sources
agree.
