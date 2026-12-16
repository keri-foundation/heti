> This is a working paper from heti's development, kept for its history. It is not maintained, it may describe things that have since changed, and it cites the project's internal records freely. The current documentation starts at the [README](../../README.md).

# Test plan: heti-parallel

*Approved by Daniel Hardman 2026-10-15 in keri-adoption's concurrency-design interview. Derived from `this.i` @69ln7vtw, @887nwptd and @5y3q6g25. Approval gate: `../dev/methodology.md` §5 step 6. Coverage target unchanged: 100% branch coverage of new code, CI-enforced. Derived from the concurrency-design interview of 2026-10-15 (`../keri-adoption/design/concurrency-design/interview.md`) and the measurements in `probe/RESULTS.md` beside it, in the keri-adoption repo. It extends heti's existing groups in `../heti/docs/produce-tdd.md` (L for locking, W for witnessing) rather than starting new ones. All tests use the real in-process witness harness (`tests/produce/witnesses.py`), never a mock.*

## What it covers

Four heti changes, none needing keripy's pin to move:

1. **Coalesced anchoring.** Concurrent anchor requests on one AID queue while an event is being receipted, and the next event carries every queued seal in arrival order. Fixes heti `6ajo` and, through imbu, imbu `2btw`.
2. **Return at toad.** A witnessed verb returns when toad is met, whatever the slowest witness does. Fixes heti `2ia4`.
3. **Long-lived per-witness lanes.** One connection per witness per lockbox, shared by every AID. Late receipts and propagation are delivered in the background until each witness holds the full tally. Fixes heti `5h3j` (the doer leak).
4. **Idle is free.** With nothing in flight, nothing polls.

## Why the existing suite missed two of these

Row W1 ("receipts reach toad before every witness answers → returns at toad") exists and passes. Its witness is unreachable rather than slow, so the propagation queue never waits behind an unanswered request. `2ia4` only shows up with a witness that accepts the connection and answers late (keri-adoption `design/concurrency-design/probe/slow.py`). Row L6 races anchor against rotate, never anchor against anchor, so `6ajo` had nothing to race.

## Scenario catalogue

**[D]** marks a row that was demonstrated red against today's code before the fix, as L1 was.

### Coalescing (new rows in L)

| Row | Scenario | Asserts |
|---|---|---|
| L10 | **[D]** 8 callers × 5 anchors on one witnessed facet, distinct seals | All 40 seals appear in the KEL exactly once; every call returns only after the event carrying its seal reached toad. Red today: 5–6 events, silent success |
| L11 | Seals queued during one event's receipting | The next event carries them in arrival order; a single caller's own seals stay contiguous and in the order given (A4's guarantee holds per call) |
| L12 | A coalesced event falls short of toad | Every caller whose seals rode it gets `e.state.pending.witness.r`; a retry by any of them resumes that event and doesn't write a second |
| L13 | A caller is cancelled while queued | Its seals are not written; the others' are |
| L14 | A caller is cancelled after its seals were written | The event stands; other callers' results are unaffected |
| L15 | Size bound | A queue that would exceed a stated per-event seal or byte cap splits across consecutive events rather than producing one unbounded event |
| L16 | Anchor and rotate queued together on one facet | The rotation is never coalesced with seals and is never reordered ahead of seals queued before it; the KEL is well-formed |
| L17 | Concurrent `issue` on one facet (the registries path) | Every credential's TEL events are sealed and accepted; no `PRIOR_SETTLED` or not-sealed refusal from a peer's event |
| L18 | Coalescing doesn't group on purpose | Seals from interleaved callers land in whatever event is next, with no grouping by caller beyond arrival order (privacy: the interview's Q1 note) |

### Receipting (new rows in W)

| Row | Scenario | Asserts |
|---|---|---|
| W11 | **[D]** Three witnesses, toad 2, the third answers after 5 s | The verb returns at toad, within 1 s on loopback. Red today: 5.19 s |
| W12 | The slow witness answers later | Its receipt is recorded in the lockbox in the background, with no caller waiting |
| W13 | Propagation to a slow witness | It eventually holds every other witness's receipt for the event (asserted at the witness, via `Pool.receipts_seen_by`) |
| W14 | A witness down for several events, then back | It catches up to the latest state; its backlog is capped at the latest state rather than replaying every intermediate message |
| W15 | Lockbox close with background work pending | Closes promptly; nothing written after close; a reopen resumes outstanding propagation |

### Lifetime and idle (new group P)

| Row | Scenario | Asserts |
|---|---|---|
| P1 | **[D]** 400 sequential witnessed anchors on one facet | The number of live scheduler doers and open connections is bounded by the number of witnesses, not by events. Red today: 3 per event |
| P2 | CPU per anchor stays flat | Over 400 events, the last 50 cost no more than 1.5× the first 50 in process CPU. A coarse guard, not a benchmark |
| P3 | Idle lockbox with witnesses designated and no work in flight | Under 50 ms of CPU in 10 s, which proves nothing polls |
| P4 | N concurrent waiters | Scheduler turns per tock don't scale with the number of waiters |

### Kept green

All existing L and W rows, especially L1 (threads × rotations), L4 (no lock spans an await, structural), and W1–W10.

## Not tested here

Throughput numbers belong to the KERI-006 bench, not to unit tests; P2 only guards against regression. External signers are heti-signer's job. The DID trait is a tick, not this item. Witness-side repair is bakobo/witness tick `4qot`.

## Gates

TDD as usual: the **[D]** rows go in red first, in their own commit, before any fix. Then the full suite plus 100% branch coverage of new code, and the land gate for heti `utah/next`.
