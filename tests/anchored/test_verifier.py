"""The session a normal caller touches: it holds the watcher set and the cache.

The pure functions stay what a third party re-verifying from bytes alone needs; this is what a
caller who wants heti to *fetch* uses instead (`this.i` @wklziv). Same verbs, same answers, one
difference: these gather first.
"""

import threading

import pytest

from heti.anchored import errors
from heti.anchored.consume import Verifier
from heti.testing import Baseline, FakeWatcher


@pytest.fixture(scope="module")
def kel():
    return Baseline.inception(witnesses=3, tally=2).interact()


class Clock:
    """A hand-wound clock, passed in rather than patched, so tests stay parallel-safe."""

    def __init__(self):
        self.now = 0.0

    def __call__(self):
        return self.now

    def advance(self, seconds):
        self.now += seconds


class CountingWatcher(FakeWatcher):
    """A watcher that remembers how often it was actually asked."""

    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        self.asked = 0

    async def key_state(self, *, aid):
        self.asked += 1
        return await super().key_state(aid=aid)


# --- the same verbs, gathering first ---

async def test_the_session_resolves_key_state_without_being_handed_evidence(kel):
    verifier = Verifier(watchers=[FakeWatcher(aid="BOne", material=kel)])
    verdict = await verifier.resolve_key_state(aid=kel.aid)
    assert verdict.key_state.sn == 1
    assert verdict.agreement.agreed == ("BOne",)


async def test_the_session_verifies_a_signature(kel):
    verifier = Verifier(watchers=[FakeWatcher(aid="BOne", material=kel)])
    data = b"a thing worth signing"
    verdict = await verifier.verify(aid=kel.aid, data=data, signature=kel.sign(data))
    assert verdict.aid == kel.aid


async def test_the_session_verifies_a_request(kel):
    verifier = Verifier(watchers=[FakeWatcher(aid="BOne", material=kel)])
    headers = kel.sign_request(method="POST", path="/things")
    verdict = await verifier.verify_request(method="POST", path="/things", headers=headers)
    assert verdict.covered[:2] == ("signify-resource", "@method")


async def test_the_session_answers_exactly_as_the_pure_call_does(kel):
    """Two entry shapes, one behaviour — the drift @wklziv names as the real risk."""
    from heti.anchored.consume import resolve_key_state

    verifier = Verifier(watchers=[FakeWatcher(aid="BOne", material=kel)])
    session = await verifier.resolve_key_state(aid=kel.aid)
    pure = resolve_key_state(aid=kel.aid, evidence=session.evidence)
    assert session.key_state == pure.key_state
    assert session.agreement == pure.agreement


async def test_a_failure_reaches_the_caller_the_same_way_it_does_on_the_pure_path(kel):
    verifier = Verifier(watchers=[FakeWatcher(aid="BOne", material=kel)])
    with pytest.raises(Exception) as caught:
        await verifier.verify(aid=kel.aid, data=b"one thing", signature=kel.sign(b"another"))
    assert caught.value.code == errors.DATA_SIG_MISMATCH.code


# --- the cache, with a clock passed in rather than patched (@j5r4mt) ---

async def test_key_state_within_max_age_is_not_refetched(kel):
    watcher = CountingWatcher(aid="BOne", material=kel)
    verifier = Verifier(watchers=[watcher], max_age=60, now=Clock())
    await verifier.resolve_key_state(aid=kel.aid)
    await verifier.resolve_key_state(aid=kel.aid)
    assert watcher.asked == 1, "the second answer came from the cache"


async def test_key_state_older_than_max_age_is_refetched(kel):
    clock = Clock()
    watcher = CountingWatcher(aid="BOne", material=kel)
    verifier = Verifier(watchers=[watcher], max_age=60, now=clock)
    await verifier.resolve_key_state(aid=kel.aid)
    clock.advance(61)
    await verifier.resolve_key_state(aid=kel.aid)
    assert watcher.asked == 2


async def test_a_session_with_no_max_age_never_reuses_an_answer(kel):
    # The freshness a caller did not ask for is not one heti should assume (@j5r4mt).
    watcher = CountingWatcher(aid="BOne", material=kel)
    verifier = Verifier(watchers=[watcher])
    await verifier.resolve_key_state(aid=kel.aid)
    await verifier.resolve_key_state(aid=kel.aid)
    assert watcher.asked == 2


async def test_different_identifiers_do_not_share_a_cache_entry(kel):
    other = Baseline.inception(salt=b"a-second-party!!")
    watcher = CountingWatcher(aid="BOne", material=kel)
    second = CountingWatcher(aid="BTwo", material=other)
    verifier = Verifier(watchers=[watcher, second], max_age=60, now=Clock())
    await verifier.resolve_key_state(aid=kel.aid)
    await verifier.resolve_key_state(aid=other.aid)
    assert watcher.asked == 2 and second.asked == 2, "each identifier is gathered on its own"


async def test_gathering_is_reachable_on_its_own(kel):
    verifier = Verifier(watchers=[FakeWatcher(aid="BOne", material=kel)])
    evidence = await verifier.gather(aid=kel.aid)
    assert len(evidence.parts) == 1


# --- the concurrency contract (@vpttan) ---

async def test_a_session_serializes_verification_across_threads(kel):
    """The lock is what makes the contract true, and this is what it is defending.

    A shared keripy database is a shared key-state map, so unserialized replays observe each
    other's half-built state and return *stale* sequence numbers with no error at all. A slower
    right answer beats a fast wrong one.
    """
    # Same identifier, two truthful-but-different views of it: one stops at inception.
    behind = Baseline.inception(witnesses=3, tally=2)
    assert behind.aid == kel.aid
    verifier = Verifier(watchers=[FakeWatcher(aid="BOne", material=kel)])

    results = [None] * 8

    def replay(index):
        material = kel if index % 2 else behind
        results[index] = verifier.judge(aid=kel.aid, evidence=material.evidence()).key_state.sn

    threads = [threading.Thread(target=replay, args=(i,)) for i in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    assert results == [0, 1] * 4, "every replay saw only what its own evidence established"
