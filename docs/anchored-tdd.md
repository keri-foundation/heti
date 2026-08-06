# Test strategy for the anchored bundle

*Working document, uncommitted. The test plan `dev/methodology.md` §5 step 6 requires be approved
before implementation. Coverage target is unchanged: 100% branch of new code, CI-enforced (`@g7t4mp`).*

## 1. The fact that shapes everything

`@lg5q7y` made verification **pure**: it takes evidence bytes and returns a verdict, with no I/O.
So almost every adversarial case is **data, not behaviour**. A malicious witness is a byte string. A
forked KEL is a byte string. A colluding witness set is a byte string. None of them need a mock, a
patch, or a fake collaborator — they need a *fixture*.

That inverts the usual answer to "what do we mock." The investment is a **scenario builder for
evidence**, and mocking is a thin afterthought confined to the two things that genuinely are
behaviour: a watcher (async I/O) and the clock (cache expiry).

## 2. The three test doubles, in order of cost

### 2.1 Evidence fixtures — the whole investment

A builder that produces `Evidence` (CESR stream plus provenance) exhibiting a named pathology.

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

Mutation operators the catalogue in §4 needs: `resign_event`, `break_prior_digest`, `fork_at`,
`receipt_over`, `receipt_from_stranger`, `drop_receipts`, `truncate`, `reorder`, `drop_event`,
`retarget_aid`.

### 2.2 A fake watcher — trivial, because the port is one method

`Watcher` is a protocol with a single async method, so the fake is a few lines returning scripted
`Evidence`. Its behaviours are silence, lag, fork, omission, and timeout (§4.2). No mocking library
needed; a hand-written class is clearer and typed.

### 2.3 An injected clock — small, and never patched

Cache-tier expiry and `max_age` need controllable time. Pass a `now()` callable into `Verifier` rather
than patching `datetime`, so tests stay parallel-safe and the dependency is visible in the signature.

## 3. Where the builder lives

A public `heti.testing` package from the first commit (`@4zqk7d`), because imbu and other consumers will both
consume it shortly — each needs to test its own verification paths against adversarial evidence, and
each would otherwise re-derive a KEL mutation kit. It sits above both bundles and may import either, so
the import-boundary tests must know it belongs to neither. Being public API, it gets the same
maintenance discipline as the rest of the surface, and it is not a place for test-only conveniences that
consumers would come to depend on.

## 4. Scenario catalogue

### 4.1 Evidence pathologies (pure, no doubles at all)

| # | Scenario | Expected |
|---|---|---|
| E1 | Event signed by a key that isn't in the current key state | `e.proof.event-sig.f` |
| E2 | Prior-event digest doesn't chain | `e.proof.event-sig.f` |
| E3 | Two valid conflicting events at one sequence number | `e.state.conflict.duplicity.f` |
| E4 | Receipt is over a different event digest | `e.proof.receipt-sig.f` |
| E5 | Receipt from an AID not in the designated witness set | `e.proof.receipt-sig.f` |
| E6 | Fewer valid receipts than the controller's declared tally | `e.state.pending.agreement.r` |
| E7 | Truncated or malformed CESR | `e.input.format.evidence.f` |
| E8 | Out-of-order events, predecessor missing | `e.state.pending.escrow.r` |
| E9 | Evidence is for a different AID than asked about | `e.input.format.evidence.f` |
| E10 | Superseding recovery rotation (valid, and forks the log) | verdict on the recovered trunk |
| E11 | **Retrograde**: signature valid at sn 3, evidence advanced past a rotation to sn 7 | `as_of=None` fails; `as_of=3` verifies |
| E12 | `as_of` past what the evidence reaches | `e.state.missing.kel.r` |
| E13 | `as_of` given a wall-clock instant | `e.feature.unsupported.time-addressing.f` |
| E14 | Empty evidence | `e.input.missing.evidence.f` |

E11 is the test that justifies the bundle's existence, and it is the one the ephemeral bundle cannot
express at all. It should read as the headline test of the suite.

### 4.2 Watcher behaviours (fake watcher)

| # | Scenario | Expected |
|---|---|---|
| W1 | A configured watcher never answers | reported in `Agreement.silent`; threshold judged on the rest |
| W2 | A watcher answers with an older sequence number | `Agreement.lagging` |
| W3 | Two watchers return conflicting versions at one sn | `Agreement.duplicitous` |
| W4 | **Omission**: a watcher withholds a rotation it holds | invisible from that source alone; detected once a second source supplies it |
| W5 | A watcher times out | `e.env.watcher-timeout.r` |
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
| C3 | A revocation-consulting call made with no `recency` | `TypeError` — a programmer contract violation, not a `HetiError` (`@cohnne`) |

### 4.4 External oracles

The ephemeral bundle pinned RFC 9421's own Appendix B.2.6 vector rather than a self-made one
(`@s4v6kd`). The anchored equivalent: at least one KEL and receipt set from a producer that is **not**
our builder — keripy's own test fixtures, or a captured keria/signify-ts KEL — so a builder bug cannot
hide a verifier bug.

## 5. Where property-based testing earns its place

Example-based for everything cryptographic: real signatures over real events, because a generator
cannot produce a valid signature without duplicating the signer.

Hypothesis for the **agreement function alone**, which is combinatorial arithmetic over (sources,
agreeing, lagging, diverging, silent, threshold) and is where an off-by-one hides. Properties worth
stating: a threshold above the number of sources always refuses; duplicity anywhere always dominates
any agreement count; and no combination ever produces a verdict when fewer than `threshold` sources
agree.
