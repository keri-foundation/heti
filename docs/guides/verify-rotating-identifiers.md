# Verify a signature from an identifier that rotates

<!-- runs: tests/docs/test_runnable_pages.py -->

This guide checks a signature made by an identifier whose keys can change. When you have finished it you will know how heti fetches the signer's key history, what it checks, how to ask whether a signature was good at an earlier point in that history, and what heti's count of agreeing sources does and does not tell you.

You need this whenever the signer is anything more than a bare key. [How heti works](../how-heti-works.md#two-strengths-of-proof) explains why: a signature from an identifier with a [key event log](../concepts.md#key-event-log-kel) can only be checked against that log, because the key that signed may since have been replaced. The verifying side on this page uses `heti.anchored.consume`, which holds no keys of its own and needs no lockbox.

One limitation to know before you start: checking a signature against an earlier point in the history currently works only without a `threshold`, because of a bug described [below](#ask-about-an-earlier-point-in-the-history). The code blocks are one script, in order, and the test suite runs them. The script plays both sides, so it first needs a signer.

## A signer to verify

The signer gets a [lockbox](../concepts.md#lockbox) and an identifier backed by three [witnesses](../concepts.md#witness-and-receipt). `TemporaryWitnesses` runs real witnesses inside this process, for experiments and tests; [Choose witnesses](witnesses.md) covers the real thing.

```python
import asyncio
import tempfile

from heti.anchored.consume import Verifier, WitnessWatcher, gather, resolve_key_state, verify
from heti.anchored.produce import Lockbox, new_passcode, new_recovery_code
from heti.errors import BakoboError
from heti.testing import TemporaryWitnesses


async def gathered(*, aid, watchers, threshold, attempts=40):
    """Gather the history of `aid` until `threshold` sources agree on it."""
    for _ in range(attempts):
        evidence = await gather(aid=aid, watchers=watchers)
        try:
            resolve_key_state(aid=aid, evidence=evidence, threshold=threshold)
            return evidence
        except BakoboError as refusal:
            if not refusal.retryable:
                raise
            last = refusal
        await asyncio.sleep(0.25)
    raise last


async def main():
    witnesses = await TemporaryWitnesses(count=3).start()
    box = Lockbox.create(path=f"{tempfile.mkdtemp()}/signer", passcode=new_passcode(),
                         recovery=new_recovery_code())
    known = [await box.learn_witness(oobi=oobi) for oobi in witnesses.oobis]
    signer = await box.mint(witnesses=known, toad=2, alias="signer")

    message = b"pay 10 to bob"
    signature = signer.sign(data=message)
```

`signer.sign` returns the signature as text in KERI's own encoding, with an index saying which of the identifier's keys made it. The signer would send `message`, `signature` and its identifier, `signer.aid`, to the verifier.

## Fetch the signer's history, then judge it

The verifier needs the signer's key history, and it gets it from the signer's witnesses rather than from the signer. A `WitnessWatcher` asks one witness for one identifier's history over plain HTTP. `gather` asks all of them at once and keeps what each one said, and who said nothing.

```python
    watchers = [WitnessWatcher(aid=aid, url=witnesses.urls[aid]) for aid in witnesses.aids]
    evidence = await gathered(aid=signer.aid, watchers=watchers, threshold=2)
    verdict = verify(aid=signer.aid, data=message, signature=signature,
                     evidence=evidence, threshold=2)
    print("verified at sequence number", verdict.key_state.sn,
          "with", len(verdict.agreement.agreed), "witnesses agreeing")
```

```text
verified at sequence number 0 with 3 witnesses agreeing
```

`gathered` is a few lines of this script's own, shown below; it calls heti's `gather` until enough witnesses agree. Fetching and judging are separate on purpose. `gather` is the only part that touches the network, so it is the only part that is `async`. `verify` is an ordinary function over the bytes `gather` collected: it replays the history locally, works out which keys were authoritative, and checks the signature against them. Anyone holding the same evidence can repeat that replay and reach the same result.

As everywhere in heti, a returned verdict means the check passed, and a failure raises. `verdict.key_state` is the signer's key state the check ran against, and `verdict.agreement` says which sources agreed on it.

In a real deployment you need each witness's identifier and its base URL, such as `http://witness.example:5631`, and a verifier with no lockbox is configured with them directly, because `heti.anchored.consume` does not resolve OOBIs. The signer's identifier names its witnesses in its key history, and their addresses usually come from the signer out of band, as [OOBIs](../concepts.md#oobi). If the verifying side keeps a lockbox, `Lockbox.add_other` resolves an OOBI and does the fetching for you, which is how the [tutorial](../tutorial.md#step-5-introduce-the-parties) does it.

## What the threshold means

`threshold=2` says that at least two sources must independently arrive at the same key state, or heti refuses with `e.state.pending.agreement.r`. A source counts only if heti knows who supplied its part of the evidence, which it always does for a `WitnessWatcher`, because it made the request itself.

The threshold does not decide which history is current. If one witness has seen a rotation and the others have not yet, the highest state the evidence validly establishes wins, and the witnesses that lag behind it are reported in `verdict.agreement.lagging` rather than outvoting it. What the threshold guards against is omission. A witness that withholds a rotation hands over a history that is perfectly consistent, just short, and the only way to notice is to ask several sources and see that one of them has seen more.

That protection is only as good as your sources' independence, and heti cannot see independence. Three witnesses run by one operator count as three sources and amount to one observation. Choosing sources that are really independent is a judgment heti leaves to you.

This is why the script gathers in a loop. A witness counts as agreeing only when its own copy of the history carries enough receipts to establish the latest event, and the witnesses receive one another's receipts a moment after the event is published. Gathered at once, fewer may agree than will a second later. `e.state.pending.agreement.r` ends in `r`, which in heti's error codes means the failure can clear with time or with more evidence, so gathering again is the right response. A code ending in `f` will not clear, and `gathered` raises it at once.

A source that fails, times out (after 10 seconds by default; pass `timeout=` to `gather` to change it) or sends an implausibly large history is recorded as silent instead of failing the whole gather, and `evidence.silent` and `verdict.agreement.silent` name it. `gather` raises `e.env.watcher.timeout.r` only when nobody answers at all.

## Ask about an earlier point in the history

Now the signer rotates its keys. The signature it made before the rotation was made by a key that is no longer current:

```python
    await signer.rotate()
    evidence = await gathered(aid=signer.aid, watchers=watchers, threshold=2)
    try:
        verify(aid=signer.aid, data=message, signature=signature, evidence=evidence, threshold=2)
    except BakoboError as refusal:
        print("against today's keys:", refusal.code)
    verdict = verify(aid=signer.aid, data=message, signature=signature, evidence=evidence,
                     as_of=0)
    print("against the keys at sequence number 0: verified at", verdict.key_state.sn)
```

```text
against today's keys: e.proof.sig.f
against the keys at sequence number 0: verified at 0
```

The second check passes no `threshold`, because `gathered` has already established that two witnesses agree on the history, and today heti compares the sources with the state at `as_of` rather than with the latest one, so a threshold with an earlier `as_of` is never met. That is a known bug, and once it is fixed the threshold can go back in.

`as_of` names a point in the identifier's own history: an `int` is a sequence number and a `str` is the digest of an event. Without it, heti checks against the latest state the evidence establishes, which is not quite the same as now: it is the latest state the witnesses had reported when you gathered.

A verdict with `as_of` says that the signature is valid under the keys that were authoritative at that point. It does not say the signature was made then. A thief who stole the old key after the rotation could still produce a signature that verifies `as_of=0`. Whether to accept a signature at an older point depends on what you know about when it was made, which is why heti asks you to name the point rather than choosing one.

heti refuses to address a history by date or time and raises `e.feature.unsupported.addressing.time.f` if you try, because a key event log has no trustworthy way to map a wall-clock time to a position in it.

## Let a session do the gathering

If you would rather not gather by hand, a `Verifier` holds your watchers and gathers before each check. Its methods are `async` because they fetch:

```python
    session = Verifier(watchers=watchers)
    signature = signer.sign(data=message)
    verdict = await session.verify(aid=signer.aid, data=message, signature=signature, threshold=2)
    print("the session verified at sequence number", verdict.key_state.sn)

    box.close()
    await witnesses.stop()


asyncio.run(main())
```

```text
the session verified at sequence number 1
```

By default a `Verifier` gathers afresh for every check. `max_age=` (in seconds) lets it reuse a recent gather for the same identifier, which saves round trips at the cost of seeing a rotation a little later. A `Verifier` is safe to share between threads.

`Verifier` also has `verify_request`, for HTTP requests signed by a transferable identifier, and `resolve_key_state`, which returns the key state without checking a signature. The module-level `verify_request` and `resolve_key_state` are the same checks over evidence you gathered yourself.

## Signatures from delegated identifiers

A [delegated identifier](../concepts.md#delegation) is valid only with its delegator's approval, so checking it needs the delegator's key history too. `gather` and `Verifier` fetch it from the same sources, and the verdict's `delegation` lists each delegator's key state, nearest first. If the evidence establishes the identifier's own history but not its delegator's, the check refuses with `e.state.missing.kel.r`, naming the delegator.

## Where to go next

- [Sign and verify HTTP requests](http-signatures.md) is the simpler check for bare keys.
- [Test your verification code](testing.md) shows how to feed this code a forked history, a forged receipt or a withheld rotation.
- The [API reference](../reference/api.md#hetianchoredconsume) lists every argument and every field of `AnchoredVerdict`.
