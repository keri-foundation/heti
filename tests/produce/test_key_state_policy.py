"""The key-state policy and its plan, as objects (@58m9nwx0).

A policy says what a verify consults; heti does the consulting and the measuring. These rows hold
the shape of that seam: the plan is data, the default is today's gather, and anything that is not
a plan heti knows how to walk is refused rather than guessed at.
"""

import dataclasses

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
            box._take_watched("E" + "A" * 43, segment)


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


async def test_a_watcher_answer_past_recency_is_not_absorbed(
        home, passcode, recovery, raises_code):
    """Checked before it is replayed, so a later UseHeld cannot date it by another instant
    (hostile pass on heti#57). The answer here would refuse as unavailable if it were replayed."""
    from heti.anchored.produce import errors

    aid = "E" + "A" * 43
    watcher = _Scripted(_unestablishing(age=120.0))
    with produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery,
                                key_state=Consult(AskWatcher(watcher))) as box:
        _contact(box, aid)
        with raises_code(errors.STALE_OBSERVATION):
            await produce.verifying._observe(box, aid, 60, 1.0)
        assert aid not in box._observed
    assert watcher.reads == 1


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
