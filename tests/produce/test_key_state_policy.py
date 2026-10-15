"""The key-state policy and its plan, as objects (@58m9nwx0).

A policy says what a verify consults; heti does the consulting and the measuring. These rows hold
the shape of that seam: the plan is data, the default is today's gather, and anything that is not
a plan heti knows how to walk is refused rather than guessed at.
"""

import dataclasses
import time
from types import SimpleNamespace

import fiki
import pytest

from heti.anchored import consume, produce
from heti.anchored.produce import AskWatcher, AskWitnesses, Consult, KeyStatePolicy, UseHeld


def _remote():
    return consume.RemoteWatcher(url="http://127.0.0.1:1", aid=fiki.Key.generate().aid,
                                 key=fiki.Key.generate())


def test_consult_plans_the_same_steps_for_every_aid():
    steps = (AskWatcher(_remote()), UseHeld())
    policy = Consult(*steps)
    assert policy.plan(aid="Eone") == steps == policy.plan(aid="Etwo")


def test_consult_is_a_key_state_policy():
    assert isinstance(Consult(UseHeld()), KeyStatePolicy)


def test_the_default_policy_is_todays_gather():
    assert produce.DEFAULT_KEY_STATE.plan(aid="Eany") == (AskWitnesses(), UseHeld())


def test_a_plan_is_frozen():
    policy = Consult(UseHeld())
    with pytest.raises(dataclasses.FrozenInstanceError):
        policy.steps = ()


def test_an_empty_consult_is_refused_at_construction():
    """A plan with nowhere to look can only ever refuse, which is a policy nobody means to write."""
    with pytest.raises(ValueError):
        Consult()


def test_a_step_heti_cannot_walk_is_refused_at_construction():
    with pytest.raises(TypeError):
        Consult("witnesses")


def test_ask_watcher_takes_only_a_watcher():
    with pytest.raises(TypeError):
        AskWatcher("http://watcher.example")


def test_a_lockbox_refuses_a_key_state_that_is_not_a_policy(home, passcode, recovery):
    with pytest.raises(TypeError):
        produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery,
                               key_state=_remote())


async def test_a_plan_returned_at_verify_time_that_heti_cannot_walk_refuses(
        home, passcode, recovery):
    """A custom policy is consulted per AID, so its answer is checked when it is given."""

    class Wrong:
        def plan(self, *, aid):
            return ("ask the witnesses",)

    with produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery,
                                key_state=Wrong()) as box:
        with pytest.raises(TypeError):
            await produce.verifying._observe(box, "E" + "A" * 43, 60, 1.0)


def test_a_watcher_answer_that_does_not_establish_the_aid_is_unavailable(
        home, passcode, recovery, raises_code):
    """Signed by the watcher, but about something else: the watcher is failing, not forging."""
    from types import SimpleNamespace

    from heti.anchored.consume import Segment, Source
    from heti.anchored.consume.resolve import genusify
    from heti.testing import Baseline

    other = Baseline.inception(witnesses=0, tally=0)
    segment = Segment(stream=genusify(other.stream()),
                      source=Source(aid="Bwatcher", first_hand=True, fn=0, observed_at=""))
    with produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery) as box:
        with raises_code(SimpleNamespace(code="e.env.watcher.unavailable.r")):
            box._take_watched("E" + "A" * 43, segment, received=box._now())


class _Scripted:
    """A watcher that answers after ``delay`` seconds with ``segment``, counting reads."""

    aid = "Bscripted"

    def __init__(self, segment, delay=0.0):
        self.segment, self.delay, self.reads = segment, delay, 0

    async def key_state(self, *, aid):
        import asyncio

        self.reads += 1
        await asyncio.sleep(self.delay)
        return self.segment


def _contact(box, aid):
    from heti.anchored.produce.lockbox import OOBI_FIELD

    box._contacts.set(pre=aid, field=OOBI_FIELD, val="http://127.0.0.1:1/oobi")


def _unestablishing(age):
    from heti.anchored.consume import Segment, Source

    return Segment(stream=b"", source=Source(aid="Bscripted", first_hand=True, fn=0,
                                             observed_at=""), age=age, attempt_age=age)


class _Sequence(_Scripted):
    """A watcher whose answers are the given segments, one per read."""

    def __init__(self, *segments):
        super().__init__(None)
        self.segments = list(segments)

    async def key_state(self, *, aid):
        self.reads += 1
        return self.segments.pop(0)


def _answer(material, age):
    from heti.anchored.consume import Segment, Source

    return Segment(stream=material.stream(), age=age, attempt_age=age,
                   source=Source(aid="Bscripted", first_hand=True, fn=0, observed_at=""))


@pytest.fixture(scope="module")
def trunk():
    from heti.testing import Baseline

    return Baseline.inception(witnesses=1, tally=1).interact()


async def test_a_stale_watcher_answer_is_not_absorbed(
        home, passcode, recovery, raises_code, trunk):
    """Refused, so it changes nothing held: absorbed, a later UseHeld would date its events by
    another observation's instant (hostile passes on heti#57)."""
    from heti.anchored.produce import errors

    ahead = trunk.rotate()
    watcher = _Sequence(_answer(trunk, 1.0), _answer(ahead, 120.0))
    with produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery,
                                key_state=Consult(AskWatcher(watcher))) as box:
        _contact(box, trunk.aid)
        await produce.verifying._observe(box, trunk.aid, 60, 1.0)
        held, instant = box._head(trunk.aid), box._observed[trunk.aid]
        with raises_code(errors.STALE_OBSERVATION):
            await produce.verifying._observe(box, trunk.aid, 60, 1.0)
        assert box._head(trunk.aid) == held
        assert box._observed[trunk.aid] == instant


async def test_a_stale_watcher_answer_that_forks_what_is_held_is_duplicity(
        home, passcode, recovery, raises_code, trunk):
    """Not absorbed, but a fork it proves is still a fork: no held evidence covers for it."""
    from heti.anchored.produce import errors

    one, other = trunk.rotate(), trunk.rotate(data=[{"fork": "elsewhere"}])
    watcher = _Sequence(_answer(one, 1.0), _answer(other, 120.0))
    with produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery,
                                key_state=Consult(AskWatcher(watcher), UseHeld())) as box:
        _contact(box, trunk.aid)
        await produce.verifying._observe(box, trunk.aid, 60, 1.0)
        with raises_code(errors.DUPLICITY) as caught:
            await produce.verifying._observe(box, trunk.aid, 60, 1.0)
    assert caught.value.retryable is False


async def test_an_answer_that_moves_the_head_is_dated_by_its_own_poll(
        home, passcode, recovery, trunk):
    """Its events were seen only then, however recently something older was confirmed."""
    ahead = trunk.rotate()
    watcher = _Sequence(_answer(trunk, 1.0), _answer(ahead, 30.0))
    with produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery,
                                key_state=Consult(AskWatcher(watcher))) as box:
        _contact(box, trunk.aid)
        await produce.verifying._observe(box, trunk.aid, 60, 1.0)
        seen = await produce.verifying._observe(box, trunk.aid, 60, 1.0)
        assert box._head(trunk.aid)[0] == 2
        assert 30.0 <= box._now() - box._observed[trunk.aid] < 31.0
    assert 30.0 <= seen.age < 31.0


async def test_an_answer_that_confirms_what_is_held_keeps_the_later_instant(
        home, passcode, recovery, trunk):
    watcher = _Sequence(_answer(trunk, 1.0), _answer(trunk, 30.0))
    with produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery,
                                key_state=Consult(AskWatcher(watcher))) as box:
        _contact(box, trunk.aid)
        await produce.verifying._observe(box, trunk.aid, 60, 1.0)
        instant = box._observed[trunk.aid]
        await produce.verifying._observe(box, trunk.aid, 60, 1.0)
        assert box._observed[trunk.aid] == instant


async def test_replay_time_counts_against_recency(
        home, passcode, recovery, raises_code, trunk, monkeypatch):
    """The age is judged after replay, so a slow replay cannot carry an answer past the bound."""
    from heti.anchored.produce import errors, lockbox

    absorb = lockbox._absorb_replies

    def slow(*args, **kwargs):
        time.sleep(0.08)
        return absorb(*args, **kwargs)

    monkeypatch.setattr(lockbox, "_absorb_replies", slow)
    watcher = _Sequence(_answer(trunk, 0.05))
    with produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery,
                                key_state=Consult(AskWatcher(watcher))) as box:
        _contact(box, trunk.aid)
        with raises_code(errors.STALE_OBSERVATION):
            await produce.verifying._observe(box, trunk.aid, 0.1, 1.0)


async def test_a_watcher_that_swallows_its_cancellation_cannot_hold_the_verify(
        home, passcode, recovery, raises_code):
    """The deadline is kept, not merely relabelled after a watcher that kept running finishes."""
    import asyncio

    class Stubborn(_Scripted):
        async def key_state(self, *, aid):
            try:
                await asyncio.sleep(0.2)
            except asyncio.CancelledError:
                await asyncio.sleep(2.0)
            return self.segment

    aid = "E" + "A" * 43
    with produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery,
                                key_state=Consult(AskWatcher(Stubborn(
                                    _unestablishing(age=0.0))))) as box:
        _contact(box, aid)
        started = time.monotonic()
        with raises_code(SimpleNamespace(code="e.env.watcher.timeout.r")):
            await produce.verifying._observe(box, aid, 60, 0.01)
        assert time.monotonic() - started < 1.0


async def test_a_watcher_slower_than_the_verify_timeout_is_a_timeout(
        home, passcode, recovery, raises_code):
    from types import SimpleNamespace

    aid = "E" + "A" * 43
    watcher = _Scripted(_unestablishing(age=0.0), delay=5.0)
    with produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery,
                                key_state=Consult(AskWatcher(watcher))) as box:
        _contact(box, aid)
        with raises_code(SimpleNamespace(code="e.env.watcher.timeout.r")) as caught:
            await produce.verifying._observe(box, aid, 60, 0.05)
    assert caught.value.retryable is True


async def test_a_stale_answer_that_resolves_to_nothing_is_only_stale(
        home, passcode, recovery, raises_code):
    """The fork check reports forks and nothing else: an answer it cannot resolve at all, over a
    lockbox holding nothing, is refused for its age as any stale answer is."""
    from heti.anchored.produce import errors

    aid = "E" + "A" * 43
    with produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery,
                                key_state=Consult(AskWatcher(_Scripted(
                                    _unestablishing(age=120.0))))) as box:
        _contact(box, aid)
        with raises_code(errors.STALE_OBSERVATION):
            await produce.verifying._observe(box, aid, 60, 1.0)
        assert aid not in box._observed


async def test_an_answer_that_ends_before_the_held_head_dates_nothing(
        home, passcode, recovery, trunk):
    """It saw nothing of the newer head, so that head keeps its own instant and is not fresh."""
    ahead = trunk.rotate()
    watcher = _Sequence(_answer(ahead, 50.0), _answer(trunk, 1.0))
    with produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery,
                                key_state=Consult(AskWatcher(watcher))) as box:
        _contact(box, trunk.aid)
        await produce.verifying._observe(box, trunk.aid, 60, 1.0)
        seen = await produce.verifying._observe(box, trunk.aid, 60, 1.0)
        assert box._head(trunk.aid)[0] == 2
    assert seen.age >= 50.0 and seen.fresh is False


async def test_a_head_held_from_before_this_process_is_not_dated_by_an_older_answer(
        home, passcode, recovery, raises_code, trunk):
    from heti.anchored.produce import errors

    ahead = trunk.rotate()
    watcher = _Sequence(_answer(ahead, 1.0), _answer(trunk, 1.0))
    with produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery,
                                key_state=Consult(AskWatcher(watcher))) as box:
        _contact(box, trunk.aid)
        await produce.verifying._observe(box, trunk.aid, 60, 1.0)
    with produce.Lockbox.open(path=home, passcode=passcode,
                              key_state=Consult(AskWatcher(watcher))) as reopened:
        with raises_code(errors.STALE_OBSERVATION):
            await produce.verifying._observe(reopened, trunk.aid, 60, 1.0)


async def test_cancelling_the_verify_cancels_the_watcher_read(home, passcode, recovery):
    import asyncio

    started, stopped = asyncio.Event(), asyncio.Event()

    class Hanging(_Scripted):
        async def key_state(self, *, aid):
            started.set()
            try:
                await asyncio.sleep(30)
            finally:
                stopped.set()

    aid = "E" + "A" * 43
    with produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery,
                                key_state=Consult(AskWatcher(Hanging(None)))) as box:
        _contact(box, aid)
        verify = asyncio.ensure_future(produce.verifying._observe(box, aid, 60, 20.0))
        await started.wait()
        verify.cancel()
        with pytest.raises(asyncio.CancelledError):
            await verify
        await asyncio.wait_for(stopped.wait(), timeout=1.0)


async def test_a_read_that_failed_as_the_verify_was_cancelled_is_still_retrieved(
        home, passcode, recovery):
    """Its exception is read, so asyncio never reports it as one that went unread."""
    import asyncio

    class Failing(_Scripted):
        async def key_state(self, *, aid):
            raise RuntimeError("boom")

    reported = []
    loop = asyncio.get_running_loop()
    previous = loop.get_exception_handler()
    loop.set_exception_handler(lambda _, context: reported.append(context))
    try:
        verify = asyncio.ensure_future(
            produce.verifying._read_watcher(Failing(None), "E" + "A" * 43, 60))
        await asyncio.sleep(0)
        verify.cancel()
        with pytest.raises(asyncio.CancelledError):
            await verify
        import gc

        gc.collect()
        await asyncio.sleep(0)
    finally:
        loop.set_exception_handler(previous)
    assert not [context for context in reported
                if "never retrieved" in str(context.get("message", ""))]
