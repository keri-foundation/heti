> This is a working paper from heti's development, kept for its history. It is not maintained, it may describe things that have since changed, and it cites the project's internal records freely. The current documentation starts at the [README](../../README.md).

# Test strategy for the anchored bundle's produce half

*Approval gate: `dev/methodology.md` §5 step 6 requires this be approved before implementation.
Coverage target is unchanged — 100% branch of new code, CI-enforced (`@g7t4mp`). Derived from
`this.i`: `@3qsuwul8` (heti owns the lockbox), `@6gd83l6k` (locking), `@0wrjurj0` (witnesses and
toad), `@3v6pr7st` (facets), `@9ezdh7cn` (the surface), over `@86gf883t` and `@9c4etmmp`.*

## 1. The fact that shapes everything

The consume half is pure, so its adversarial cases are byte strings and its investment is a fixture
builder. **Produce is the opposite in every respect.** It is stateful, it holds secrets, it waits on
the network, and its worst failures are invisible to any signature check:

- A keystore that has drifted from its KEL still signs correctly. It just can never rotate again.
- Two facets that share key material still verify correctly. They have merely destroyed the
  isolation that is the whole point of having two.

So the investment here is a **live witness harness** plus **adversarial concurrency**, and the
catalogue is organised around state and races rather than around malformed input.

## 2. The three test doubles, in order of cost

### 2.1 Real witnesses, in process — the whole investment

Not a mock. keripy's `indirecting.setupWitness` stands up a genuine witness (real HTTP, real
receipts) as hio Doers, and keripy's own `test_agenting` drives three of them that way. Measured
2026-08-12 on this box: two witnesses on loopback ports, a controller designating both at toad 2,
inception receipted 2 of 2 and a rotation receipted 2 of 2, in **0.9 seconds with no daemon and no
container**.

Endpoint seeding is the one piece keripy keeps in its own `tests/conftest.py` rather than shipping,
so heti reimplements it from the public methods it uses — `hab.makeEndRole` and `hab.makeLocScheme`
parsed into the controller's database.

The harness must express four postures: **all witnesses up**, **one down** (started, then not, so
toad is unreachable), **slow** (a witness that answers after a delay, for the timeout path), and
**none designated** (toad 0, which completes trivially).

Docker stays available and unused. A container earns its place only when a witness must outlive a
test process, which nothing here requires.

### 2.2 An injected clock — for timeouts only

Receipting is bounded by a timeout, so the timeout needs to be reachable without a real wait. Pass
`now()` in, as the consume half's `Verifier` already does; never patch `datetime`.

### 2.3 No mocking of keripy, at all

The rule `@4zqk7d` set for the consume half holds here for the same reason: a mock of keripy is a
second implementation of keripy, and a bug shared between the mock and heti's expectations hides in
both. Where a keripy behaviour is under test, drive the real thing.

## 3. Scenario catalogue

**The target is 100% branch coverage of new code, not a representative sample.** The catalogue below
is two kinds of thing, and mixing them up is how a coverage gate ends up satisfied by tests written
after the code. A row marked **[D]** is *load-bearing*: it encodes a decision from `this.i`, and if
it is deleted the design is no longer specified. Every other row is a **branch** row — one per
guard, early return, optional-parameter arm, and error path in heti's own code. Branch rows are dull
by construction and there are many more of them; that is the point.

Where a method takes an optional parameter, the table has an arm for supplied and an arm for
omitted. Where a method guards, it has an arm for each side. If implementation reveals a branch with
no row here, the row is added before the branch is written.

### 3.1 Lockbox lifecycle (`P`)

| # | Scenario | Expected |
|---|---|---|
| P1 | **[D]** Create, close, reopen with the same passcode | Same facets, same AIDs, still able to sign and rotate |
| P2 | **[D]** Reopen with the wrong passcode | Refuses; nothing is readable |
| P3 | Reopen with no passcode | Refuses as malformed, since the passcode format is public (`@58jdqk6c`) |
| P4 | **[D]** Create where a lockbox already exists | Refuses — key material is never clobbered |
| P5 | **[D]** Use a facet after `close()` | Raises; no silent reopen |
| P6 | **[D]** On-disk shape | Private keys nowhere in plaintext; public keys and AIDs are. Docs say *secrets* are encrypted, not the container |
| P7 | `open` on a path that does not exist | Refuses; distinguishable from a wrong passcode |
| P8 | `open` on a path that exists but holds no lockbox | Refuses, naming what was found |
| P9 | `create` on a path whose parent does not exist | Refuses rather than creating parents |
| P10 | `create` on an unwritable path | Refuses, surfacing the OS cause |
| P11 | Passcode not in the format heti generates (21 base64 characters) | Raises before any file is touched |
| P12 | Passcode of the wrong type (`bytes`, `None`) | `TypeError` — programmer contract violation |
| P13 | Context-manager entry and normal exit | Closed on exit; `closed` reports true |
| P14 | Context-manager exit on an exception | Still closed; the original exception propagates unchanged |
| P15 | `close()` twice | Second call is a no-op, not an error |
| P16 | `facets()` on a lockbox with no facets | Empty tuple, not `None`, not an error |
| P17 | `facets()` with own and other facets present | Both kinds, correctly typed |
| P18 | `facet(aid=...)` for a known AID | The facet |
| P19 | `facet(aid=...)` for an unknown AID | Raises, naming the AID |
| P20 | `facet(alias=...)` unique match | The facet |
| P21 | **[D]** `facet(alias=...)` ambiguous match | Raises rather than choosing (`@9ezdh7cn`) |
| P22 | `facet(alias=...)` no match | Raises |
| P23 | `facet()` with neither `aid` nor `alias` | `TypeError` |
| P24 | `facet()` with both | `TypeError` — one addressing mode per call |
| P25 | Two lockboxes open on one path in one process | Refused; the second must not corrupt the first |
| P26 | Reopen after an unclean close | Opens; LMDB is crash-consistent and no repair step is invented |

### 3.2 Minting a facet (`M`)

| # | Scenario | Expected |
|---|---|---|
| M1 | **[D]** Mint with two witnesses, toad 2 | Returns when receipts meet toad; `key_state` reports witnesses and threshold |
| M2 | **[D]** Mint with no witnesses, toad 0 | Completes; toad satisfied trivially |
| M3 | **[D]** Mint with toad 2, one witness down | `e.state.pending.witness.r`, **and the AID exists locally** |
| M4 | **[D]** Retry after M3 with the witness up | Completes the **same** AID; never mints a second |
| M5 | `toad` greater than the witness count | Refused before any event is created |
| M6 | **[D]** Two facets in one lockbox | Distinct AIDs, no shared key material, no shared salt path |
| M7 | **[D]** Mint non-transferable | Refused — a facet must be able to extend its KEL (`@86gf883t`) |
| M8 | **[D]** `witnesses` omitted | `TypeError` — heti has no default (`@0wrjurj0`) |
| M9 | `toad` omitted with a non-empty witness list | `TypeError`; heti does not compute a threshold for the caller |
| M10 | `toad` 0 with a non-empty witness list | Refused — keripy's own bound, surfaced as heti's error |
| M11 | `toad` negative, or not an integer | `TypeError` |
| M12 | Witness list containing a duplicate | Refused, naming the duplicate |
| M13 | Witness list containing a transferable AID | Refused — witnesses must be non-transferable |
| M14 | Witness list containing a malformed AID | Refused before any network call |
| M15 | Witness designated with no known endpoint | Refused or reported unreachable; never a silent zero-receipt success |
| M16 | Alias omitted | Minted without one; alias is a convenience, not a requirement |
| M17 | Alias colliding with an existing facet | Allowed but reported — uniqueness is not enforced (`@9ezdh7cn`) |
| M18 | Alias of the wrong type | `TypeError` |
| M19 | Mint on a closed lockbox | Raises |
| M20 | Mint returns an `OwnFacet` | Typed as own, with mutators present |
| M21 | Minted facet appears in `facets()` and `facet(aid=)` immediately | Registered before return |
| M22 | Mint survives close and reopen | The AID and its KEL persist |
| M23 | Receipts arriving above toad | Accepted; the extra receipt is kept, not discarded |
| M24 | A witness receipting the wrong event digest | Not counted toward toad |
| M25 | A receipt from an AID outside the designated set | Not counted — standing is not transferable |
| M26 | Duplicate receipts from one witness | Counted once |
| M27 | A witness answering after the timeout | `e.state.pending.witness.r`; the late receipt is not silently a success |
| M28 | All witnesses slow, toad met before the last answers | Returns at toad without waiting for the straggler (`@0wrjurj0`) |

### 3.3 Rotation (`R`)

| # | Scenario | Expected |
|---|---|---|
| R1 | **[D]** Rotate a witnessed facet | sn advances, keys change, receipts meet toad |
| R2 | **[D]** Rotate adding a witness | The new witness is caught up and receipts |
| R3 | **[D]** Rotation rejected by validation | Keystore stays in sync with the KEL; a later rotation succeeds |
| R4 | **[D]** Rotation rejected on a digest-code mismatch | The error names the digest cause, not the threshold (`~6lzy`) |
| R5 | **[D]** Abandon — rotate to an empty next-key list | `key_state.abandoned` true; further mutation refused |
| R6 | Rotate with every optional argument omitted | Witness set and thresholds carried forward unchanged |
| R7 | Rotate cutting a witness | Removed from key state; toad recomputed or required |
| R8 | Rotate cutting a witness not in the set | Refused |
| R9 | Rotate cutting and adding the same witness | Refused — cuts and adds must be disjoint |
| R10 | Rotate cutting every witness with toad > 0 | Refused |
| R11 | Rotate to an empty witness set with toad 0 | Allowed; the facet becomes witnessless |
| R12 | Rotate raising toad above the new witness count | Refused |
| R13 | Rotate on an abandoned facet | Refused, naming abandonment |
| R14 | Rotate while a prior event is still short of toad | Refused or queued — never a KEL that outruns its receipts silently |
| R15 | Rotate with toad unreachable | `e.state.pending.witness.r`; the rotation is in the local KEL |
| R16 | Retry after R15 | Completes the same rotation; sn does not advance twice |
| R17 | Rotate twice in sequence | sn advances by exactly two; old private keys erased after validation |
| R18 | Rotate on a closed lockbox | Raises |
| R19 | Rotate an `OtherFacet` | Not present at the type level |
| R20 | Key state after rotation | Reports the new keys and the new next-key commitment, both differing from the prior |
| R21 | The prior keys no longer sign | The erased key material is gone, not merely unused |

### 3.4 Anchoring (`A`)

| # | Scenario | Expected |
|---|---|---|
| A1 | **[D]** Anchor a seal | Interaction event at sn+1 carrying the seal, receipted to toad |
| A2 | **[D]** Anchor on an establishment-only facet | Refused, naming the trait |
| A3 | **[D]** The anchored seal round-trips | Recoverable from the exported KEL |
| A4 | Anchor several seals in one event | All present, in the order given — ordering of seals is meaningful |
| A5 | Anchor an empty seal list | `TypeError`; an interaction anchoring nothing is a caller mistake |
| A6 | Anchor a malformed seal | Refused before any event is created |
| A7 | Anchor on an abandoned facet | Refused |
| A8 | Anchor with toad unreachable | `e.state.pending.witness.r`; event is in the local KEL |
| A9 | Anchor does not change key state | Keys, thresholds and witnesses identical before and after |
| A10 | Anchor on a witnessless facet | Completes immediately |
| A11 | Anchor on a closed lockbox | Raises |

### 3.5 Signing (`S`)

| # | Scenario | Expected |
|---|---|---|
| S1 | **[D]** `sign` | Returns qb64 `bytes`; no keripy type crosses the boundary |
| S2 | **[D]** **The loop closes** | A signature from `OwnFacet.sign`, with that facet's own `kel()` as evidence, verifies through the *consume* half's `verify` |
| S3 | **[D]** Sign after abandonment | Still signs; `key_state.abandoned` is true — heti reports, it does not act (`@tynop7`) |
| S4 | Sign the same bytes twice | Both verify |
| S5 | Sign empty bytes | Succeeds and verifies |
| S6 | Sign a `str` | `TypeError` |
| S7 | Sign on a closed lockbox | Raises |
| S8 | Sign after rotation | Verifies under the new key state, not the old |
| S9 | A signature made before a rotation | Still verifies against the KEL at the earlier sn — the consume half's `as_of` |
| S10 | Sign is available on `OwnFacet` only | Absent from `OtherFacet` at the type level |

S2 is the head of the suite. It is the first test in this repo where the two halves meet, and it is
what proves the produce half emits something the ecosystem can actually consume.

### 3.6 Other people's facets (`O`)

| # | Scenario | Expected |
|---|---|---|
| O1 | **[D]** Add by OOBI | An `OtherFacet` with an AID and key state |
| O2 | **[D]** `OtherFacet` has no mutators | Absent at the type level (`@9ezdh7cn`) |
| O3 | **[D]** `confirmed` on a fresh contact | False — proved is not guessed (`papers/oia.md`) |
| O4 | **[D]** Refresh after the other party rotates | Picks up the new key state |
| O5 | OOBI that never answers | Retryable error naming the timeout |
| O6 | **[D]** Ambiguous alias lookup | Raises rather than choosing |
| O7 | OOBI that is not a URL | `TypeError` before any network call |
| O8 | OOBI that resolves but yields no KEL | Refused, distinguishable from a timeout |
| O9 | OOBI whose KEL is for a different AID than the OOBI names | Refused |
| O10 | Adding an AID already present as an `OtherFacet` | Updates rather than duplicating |
| O11 | Adding an AID that is one of my own facets | Refused — a facet is mine or theirs, never both |
| O12 | Refresh when nothing has changed | Same key state, no error |
| O13 | Refresh on a duplicitous KEL | The consume half's duplicity refusal, surfaced here |
| O14 | Refresh on an abandoned contact | `key_state.abandoned` true, no error |
| O15 | `oobis` after the KEL names further witnesses | Widened from the KEL, not just the bootstrap URL |
| O16 | `confirmed` set by the owner | Persists across close and reopen |
| O17 | `alias` change on a contact | Persists; the AID is untouched |
| O18 | Refresh on a closed lockbox | Raises |

### 3.7 Concurrency (`L`) — the regression that has teeth

| # | Scenario | Expected |
|---|---|---|
| L1 | **[D]** Four threads × five rotations on one facet | sn exactly 20; keystore and KEL agree; the facet can still rotate. Repeated enough to beat the measured 57% failure rate |
| L2 | **[D]** Concurrent mints in one lockbox | Distinct AIDs, no prefix-index collision |
| L3 | **[D]** Concurrent rotations of *different* facets | All succeed; locks are distinct objects, so granularity is asserted structurally rather than by timing |
| L4 | **[D]** No lock spans an `await` | Structural test (`@vpttan`) |
| L5 | Concurrent signs on one facet | All verify; signing takes no write lock |
| L6 | Concurrent anchor and rotate on one facet | Serialized; the KEL is well-formed either way |
| L7 | A mutator raising inside the critical section | The lock is released; a later call succeeds |
| L8 | Concurrent `close()` and a mutator | Either the mutator completes or it raises cleanly; never a partial write |
| L9 | Concurrent reads while a mutator holds the lock | Stale-but-consistent is acceptable; torn is not |

L1 must be written so it **fails without the lock**. Confirm that by removing the lock and watching
it go red, not by assuming it would.

### 3.8 Isolation and boundaries (`X`)

| # | Scenario | Expected |
|---|---|---|
| X1 | **[D]** `heti.anchored.consume` must not import `heti.anchored.produce` | Structural test — the second one `@r5w4np` has always owed |
| X2 | **[D]** No keripy or hio type on the public surface | Structural test (`@y3f6nk`) |
| X3 | **[D]** A facet's exported KEL names no other facet | The correlation invariant (`@3v6pr7st`) |
| X4 | **[D]** No public call enumerates a party's facets except through its own lockbox | Same invariant, from the other side |
| X5 | Two facets designating the same witness set | Allowed when the owner chooses it, never defaulted into |
| X6 | `heti.ephemeral` still imports nothing inside heti but `heti.errors` | Existing boundary stays green |
| X7 | `heti.testing` may import either bundle | Existing rule stays green with produce added |
| X8 | Every public method is keyword-only | Structural test over the signature set |
| X9 | Public return types are `str`, `bytes`, tuples and frozen dataclasses | Structural test |

X3 and X4 test a property no cryptographic check can catch: an accidental correlation leak passes
every signature verification there is.

### 3.9 The witnessing driver (`W`)

heti writes its own, because neither of keripy's honours toad or bounds itself in time.

| # | Scenario | Expected |
|---|---|---|
| W1 | **[D]** Receipts reach toad before every witness answers | Returns at toad (`@0wrjurj0`) |
| W2 | Zero receipts within the timeout | `e.state.pending.witness.r` |
| W3 | Receipts below toad within the timeout | Same code; the partial receipts are kept |
| W4 | Exactly toad | Returns |
| W5 | One witness returning a non-200 | Ignored for the tally; the rest still count |
| W6 | One witness returning garbage | Ignored for the tally; no exception escapes the driver |
| W7 | Empty witness list | Returns immediately without any request |
| W8 | Timeout is caller-visible and injectable | The clock is a parameter, never patched |
| W9 | Receipts already present before the driver runs | No redundant round trip |
| W10 | The driver is cancelled mid-flight | No partial state that a retry cannot resume |

### 3.10 Errors (`E`)

| # | Scenario | Expected |
|---|---|---|
| E1 | Every produce code is raised by a real code path | One test per code |
| E2 | No code sits in the registry unraised | The discipline `~5rx5` exists to enforce |
| E3 | Prefix matching over the new codes | `e.state.` and `e.state.pending.` gather what they should |
| E4 | Disposition is right per code | `.r` where another attempt is the remedy, `.f` otherwise |
| E5 | Programmer contract violations are `TypeError` | Never a wire-facing code (`@cohnne`) |
| E6 | Message args are length-capped before interpolation | An untrusted alias or URL cannot be echoed unbounded |

## 4. Where property-based testing earns its place

Example-based for everything cryptographic, for the reason the consume half already gives: a
generator cannot produce a valid signature without duplicating the signer.

Hypothesis earns its place on **witness-set arithmetic** — the relation between the witness list,
toad, cuts and adds, where an off-by-one hides. Properties worth stating: toad is always between 1
and the witness count for a non-empty list and exactly 0 for an empty one; cuts are always a subset
of the current set; cuts and adds never intersect; and receipting never reports success below toad.

## 5. What this tranche does not test

Multisig, delegation, and credential issuance including dossier-style joint issuance. All three are
cooperative ceremonies requiring a counterparty to act, so none can be driven to completion by one
process, and a test that fakes the counterparty would be testing heti's imagination. They get their
own tranche and their own plan.

## 6. Carried debts

The three commitments the consume half recorded and never built land with this tranche
(`docs/anchored-tdd.md` §4.3, §4.4, §5): the external-oracle KEL, Hypothesis over the agreement
function, and the immutable cache tier. **S2 is not the external oracle** — produce and the verifier
are both heti, so a shared bug still hides in both. The oracle has to be keripy's own fixtures or a
captured keria/signify-ts KEL.

If the tranche runs short, these three are the first thing to drop, because they are separable from
everything above.

## 7. Gates

- Failing test first, and the **red run observed as its own artifact** before any implementation.
- 100% branch coverage of new code, CI-enforced. Any gap needs an approved `deviation:` node.
- Each consequential decision recorded in `this.i` in its own commit, before the code it justifies.
