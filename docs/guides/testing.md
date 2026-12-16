# Test your verification code

<!-- runs: tests/docs/test_runnable_pages.py -->

Code that verifies signatures and credentials is easy to test when everything is valid and hard to test when it is not, because a realistic bad key history is hard to make by hand. `heti.testing` makes them for you. It builds valid key histories with keripy, the KERI library heti uses, then breaks them one named step at a time: a forged receipt, a withheld rotation, a fork. It also provides scripted sources to feed them through, and the in-process witnesses the other guides use. This guide shows each.

The code blocks are one script, in order, and the test suite runs it. A real test suite would put each case in its own test function.

## A valid history to start from

`Baseline` is a recipe for a key history. Chain events onto it, and it builds the history the first time you ask for it, deterministically, so the same recipe produces the same bytes every run:

```python
import asyncio

from heti.anchored.consume import Verifier, gather, resolve_key_state, verify
from heti.errors import BakoboError
from heti.testing import (Baseline, FakeWatcher, drop_event, drop_receipts, receipt_from_stranger,
                          reorder, truncate)

history = Baseline.inception(witnesses=3, tally=2).interact()
message = b"pay 10 to bob"
signature = history.sign(message)

verdict = verify(aid=history.aid, data=message, signature=signature,
                 evidence=history.evidence())
print("the baseline verifies at sequence number", verdict.key_state.sn)
```

```text
the baseline verifies at sequence number 1
```

`inception(witnesses=3, tally=2)` starts an identifier with three witnesses and a receipt threshold of two. `interact()`, `rotate()` and `abandon()` append events. `sign` signs as the identifier's controller, with the keys that are authoritative at that point in the recipe, and `evidence()` wraps the finished history as `heti.anchored.consume` expects to receive it.

## Break it one step at a time

`mutate` returns a copy of the history with named deviations applied. The original is untouched, so one baseline serves many tests. Here each copy goes to `resolve_key_state`, which reports the key state the evidence establishes without checking a signature:

```python
cases = {
    "receipts withheld from event 1": drop_receipts(sn=1),
    "every receipt withheld": drop_receipts(),
    "an extra receipt from a stranger": receipt_from_stranger(sn=1),
    "events delivered out of order": reorder(order=(1, 0)),
    "the inception left out": drop_event(index=0),
    "the stream cut in half": truncate(),
}
for case, deviation in cases.items():
    try:
        state = resolve_key_state(aid=history.aid, evidence=history.mutate(deviation).evidence())
        print(f"{case}: established up to {state.key_state.sn}")
    except BakoboError as refusal:
        print(f"{case}: refused, {refusal.code}")
```

```text
receipts withheld from event 1: established up to 0
every receipt withheld: refused, e.state.pending.witness.r
an extra receipt from a stranger: established up to 1
events delivered out of order: established up to 1
the inception left out: refused, e.state.pending.escrow.r
the stream cut in half: refused, e.state.missing.kel.r
```

Each result says something a verifier should expect. An event without enough receipts is not established, so the history stops before it, and with no receipted events at all there is nothing to report yet. A receipt from someone who is not a witness is ignored, because two genuine receipts still meet the threshold. Events out of order are put back in order. An event whose predecessor is missing is held until it arrives. Codes that end in `r` say that more evidence might change the answer.

The first case is the one to test your own code against. A history that stops early is still a valid history, and a signature made with keys from before the missing event still verifies against it. Only asking several sources, and comparing, shows that something is missing.

The deviations come in two kinds. These change how the history is built:

| Deviation | What it does |
|---|---|
| `drop_receipts(sn=...)` | withholds the witnesses' receipts for one event, or for all of them |
| `receipt_from_stranger(sn=...)` | adds a receipt from an identifier that is not one of the witnesses |
| `receipt_over(sn=...)` | has a witness sign something other than the event its receipt names |
| `resign_event(sn=...)` | signs an event with a key the history does not authorize |
| `drop_event(index=...)` | leaves one event out |
| `reorder(order=...)` | delivers the events out of order |
| `break_prior_digest()` | appends an event that does not chain from the one before it |

These damage the finished bytes instead: `truncate()`, `desync()`, `strip_genus()`, `regenus(...)` and `unknown_genus()`.

## A fork

Two recipes that share a beginning share an identifier and its keys, so they make a fork: two different validly signed histories for one identifier. `forked_with` puts both branches into one source's answer:

```python
trunk = Baseline.inception(witnesses=3, tally=2)
fork = trunk.interact(data=[{"pay": "bob"}]).forked_with(trunk.interact(data=[{"pay": "eve"}]))
try:
    verify(aid=trunk.aid, data=message, signature=trunk.sign(message), evidence=fork.evidence())
except BakoboError as refusal:
    print("a fork:", refusal.code)
```

```text
a fork: e.state.conflict.duplicity.f
```

An identifier caught with two histories has no key state heti will report, and the refusal is final.

## Sources that lag, lie or say nothing

`FakeWatcher` stands in for a witness or any other source. It answers with the material you give it, says nothing if `silent=True`, or waits `delay` seconds first. A source withholding a rotation is just one whose material stops early:

```python
rotated = history.rotate()


async def main():
    watchers = [
        FakeWatcher(aid="BUpToDate", material=rotated),
        FakeWatcher(aid="BBehind", material=history),
        FakeWatcher(aid="BQuiet", silent=True),
    ]
    evidence = await gather(aid=history.aid, watchers=watchers)
    verdict = Verifier(watchers=watchers).judge(aid=history.aid, evidence=evidence)
    print("current state:", verdict.key_state.sn)
    print("agreed:", verdict.agreement.agreed)
    print("lagging:", verdict.agreement.lagging)
    print("silent:", verdict.agreement.silent)


asyncio.run(main())
```

```text
current state: 2
agreed: ('BUpToDate',)
lagging: ('BBehind',)
silent: ('BQuiet',)
```

This is the omission case described in [Verify a signature from an identifier that rotates](verify-rotating-identifiers.md#what-the-threshold-means): one source shows the rotation, so the rotation is the current state, and the source that withheld it is named as lagging.

## Real witnesses in a test

`TemporaryWitnesses(count=...)` starts real keripy witnesses inside the test process, on free ports, and `stop()` shuts them down. Every runnable guide uses them. They are slower than `FakeWatcher` and exercise the whole path, including the network, so use them for tests of your producing code and `Baseline` with `FakeWatcher` for tests of your verifying code.

```py
witnesses = await TemporaryWitnesses(count=3).start()
try:
    known = [await box.learn_witness(oobi=oobi) for oobi in witnesses.oobis]
    ...
finally:
    await witnesses.stop()
```
