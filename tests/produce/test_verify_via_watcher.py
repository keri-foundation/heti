"""A lockbox's key-state policy decides what a verify consults for an issuer's key state (@58m9nwx0).

why-acdc G8 follow-up, tick 5dja. Before this node every verify re-fetched the issuer's KEL from the
issuer's own witnesses, so whoever runs them learned when and from where its credentials were
verified. Now the lockbox's policy plans the steps (a watcher, the witnesses, what is held) and
heti walks them, recency measured from the watcher's signed age. Most rows use sedi's G8 plan,
watcher then held, with no witness step; the default plan is today's gather. The witnesses' own
relays count connections, so "no witness was asked" is observed from outside heti rather than
reported by it.
"""

import time
from types import SimpleNamespace

import fiki
import pytest

from heti.anchored import consume, produce
from heti.anchored.produce import errors

from heti.anchored.produce import AskWatcher, AskWitnesses, Consult, UseHeld

from .test_recheck_after_recovery import _recover, _stolen
from .test_registries import ATTRS, SCHEMA_RAW
from .test_verify_acdc import _issuing_party, _witness_oobi, pool  # noqa: F401
from watcher_double import WatcherDouble

PENDING_POLL = SimpleNamespace(code="e.state.pending.poll.r")
UNWATCHED = SimpleNamespace(code="e.state.missing.watch.f")
UNAUTHENTICATED = SimpleNamespace(code="e.id.invalid.watcher.f")


class Skew:
    """The verifier's clock, moved forward by hand so recency can lapse without a real wait."""

    def __init__(self):
        self.ahead = 0.0

    def __call__(self):
        return time.monotonic() + self.ahead


@pytest.fixture
def box(home, passcode, recovery):
    with produce.Lockbox.create(path=home, passcode=passcode, timeout=8.0,
                                recovery=recovery) as opened:
        yield opened


@pytest.fixture
def client_key():
    return fiki.Key.generate()


@pytest.fixture
def double(client_key):
    running = WatcherDouble(clients=(client_key.aid,)).start()
    yield running
    running.stop()


@pytest.fixture
def skew():
    return Skew()


def _verifier(tmp_path, passcode, recovery, skew, policy=None, name="verifier"):
    extra = {} if policy is None else {"key_state": policy}
    return produce.Lockbox.create(path=str(tmp_path / name), passcode=passcode, timeout=8.0,
                                  recovery=recovery, now=skew, **extra)


async def _scene(box, verifier, pool, double):
    """An issuer behind real witnesses, its watcher polled once, and a verifier provisioned."""
    facet, witnesses = await _issuing_party(box, pool)
    schema = box.learn_schema(raw=SCHEMA_RAW)
    issued = await facet.issue(schema=schema, attributes=ATTRS, timeout=8.0)
    verifier.learn_schema(raw=SCHEMA_RAW)
    await verifier.add_other(oobi=_witness_oobi(pool, facet.aid, witnesses[0]))
    double.enrol(facet.aid, [(witness, pool.relays[witness].url) for witness in witnesses])
    assert await double.poll(facet.aid)
    for relay in pool.relays.values():
        relay.served = 0
    double.asked.clear()
    return SimpleNamespace(facet=facet, schema=schema, witnesses=witnesses, issued=issued,
                           compromised_at=facet.key_state.sn + 1)


def _witnesses_asked(pool):
    return sum(relay.served for relay in pool.relays.values())


def _remote(double, client_key):
    return consume.RemoteWatcher(url=double.url, aid=double.aid, key=client_key)


def _g8(double, client_key):
    """sedi's G8 plan: the enterprise's watcher, then what is held, and never the witnesses."""
    return Consult(AskWatcher(_remote(double, client_key)), UseHeld())


# --- the closing row: a verify asks the watcher, and no witness hears of it ---

async def test_a_verify_asks_the_watcher_and_no_issuer_witness(
        box, pool, double, client_key, tmp_path, passcode, recovery, skew):
    with _verifier(tmp_path, passcode, recovery, skew, _g8(double, client_key)) as verifier:
        scene = await _scene(box, verifier, pool, double)
        verdict = await verifier.verify_acdc(acdc=scene.issued.acdc, tel=scene.issued.chain,
                                             blinders=scene.issued.blinder,
                                             recency=60)
    assert verdict.state == "issued"
    assert double.asked == [scene.facet.aid], "the watcher was asked, once"
    assert _witnesses_asked(pool) == 0, "no issuer witness heard of the verify"


async def test_the_verdicts_age_is_the_watchers_age(
        box, pool, double, client_key, tmp_path, passcode, recovery, skew):
    with _verifier(tmp_path, passcode, recovery, skew, _g8(double, client_key)) as verifier:
        scene = await _scene(box, verifier, pool, double)
        double.records[scene.facet.aid].polled -= 20
        double.records[scene.facet.aid].attempted -= 20
        # The verdict's age is that of what is held, dated by whoever saw it last: so the
        # provisioning gather has to be older than the watcher's poll for the poll to date it.
        skew.ahead = 30
        verdict = await verifier.verify_acdc(acdc=scene.issued.acdc, tel=scene.issued.chain,
                                             blinders=scene.issued.blinder,
                                             recency=60)
    (observed,) = [seen for seen in verdict.observed if seen.aid == scene.facet.aid]
    assert 20.0 <= observed.age < 25.0


async def test_a_watcher_answer_older_than_recency_refuses_stale(
        box, pool, double, client_key, tmp_path, passcode, recovery, skew, raises_code):
    with _verifier(tmp_path, passcode, recovery, skew, _g8(double, client_key)) as verifier:
        scene = await _scene(box, verifier, pool, double)
        double.records[scene.facet.aid].polled -= 120
        double.records[scene.facet.aid].attempted -= 120
        skew.ahead = 120  # what add_other left is past recency too, so the plan has nothing left
        with raises_code(errors.STALE_OBSERVATION) as caught:
            await verifier.verify_acdc(acdc=scene.issued.acdc, tel=scene.issued.chain,
                                             blinders=scene.issued.blinder,
                                       recency=60)
    assert caught.value.retryable is True
    assert _witnesses_asked(pool) == 0, "a stale watcher is not a reason to ask the witnesses"


async def test_a_watcher_never_polled_refuses_pending_when_the_plan_ends_there(
        box, pool, double, client_key, tmp_path, passcode, recovery, skew, raises_code):
    only = Consult(AskWatcher(_remote(double, client_key)))
    with _verifier(tmp_path, passcode, recovery, skew, only) as verifier:
        scene = await _scene(box, verifier, pool, double)
        double.records[scene.facet.aid].polled = None
        with raises_code(PENDING_POLL):
            await verifier.verify_acdc(acdc=scene.issued.acdc, tel=scene.issued.chain,
                                             blinders=scene.issued.blinder,
                                       recency=60)
    assert _witnesses_asked(pool) == 0


async def test_an_unreachable_watcher_falls_back_to_what_is_held_under_recency(
        box, pool, double, client_key, tmp_path, passcode, recovery, skew, raises_code):
    with _verifier(tmp_path, passcode, recovery, skew, _g8(double, client_key)) as verifier:
        scene = await _scene(box, verifier, pool, double)
        await verifier.verify_acdc(acdc=scene.issued.acdc, tel=scene.issued.chain,
                                             blinders=scene.issued.blinder,
                                   recency=60)
        double.stop()
        skew.ahead = 30
        held = await verifier.verify_acdc(acdc=scene.issued.acdc, tel=scene.issued.chain,
                                             blinders=scene.issued.blinder,
                                          recency=60)
        assert held.state == "issued"
        (observed,) = [seen for seen in held.observed if seen.aid == scene.facet.aid]
        assert observed.age >= 30
        skew.ahead = 120
        with raises_code(errors.STALE_OBSERVATION):
            await verifier.verify_acdc(acdc=scene.issued.acdc, tel=scene.issued.chain,
                                             blinders=scene.issued.blinder,
                                       recency=60)
        double.start()  # the fixture stops it again
    assert _witnesses_asked(pool) == 0


async def test_a_watcher_answer_signed_by_another_key_is_not_dressed_as_staleness(
        box, pool, double, client_key, tmp_path, passcode, recovery, skew, raises_code):
    with _verifier(tmp_path, passcode, recovery, skew, _g8(double, client_key)) as verifier:
        scene = await _scene(box, verifier, pool, double)
        double.tamper = "wrong-key"
        with raises_code(UNAUTHENTICATED):
            await verifier.verify_acdc(acdc=scene.issued.acdc, tel=scene.issued.chain,
                                             blinders=scene.issued.blinder,
                                       recency=60)


async def test_an_open_lockbox_takes_a_policy_too(
        box, pool, double, client_key, tmp_path, passcode, recovery, skew):
    with _verifier(tmp_path, passcode, recovery, skew) as verifier:
        scene = await _scene(box, verifier, pool, double)
    with produce.Lockbox.open(path=str(tmp_path / "verifier"), passcode=passcode, now=skew,
                              key_state=_g8(double, client_key)) as reopened:
        verdict = await reopened.verify_acdc(acdc=scene.issued.acdc, tel=scene.issued.chain,
                                             blinders=scene.issued.blinder,
                                             recency=60)
    assert verdict.state == "issued", "a reopened process has observed nothing until it asks"
    assert double.asked == [scene.facet.aid]
    assert _witnesses_asked(pool) == 0


# --- other plans: held alone, today's gather, and watchers out of scope ---

async def test_a_plan_of_what_is_held_alone_judges_it_and_asks_no_one(
        box, pool, double, tmp_path, passcode, recovery, skew, raises_code):
    with _verifier(tmp_path, passcode, recovery, skew, Consult(UseHeld())) as verifier:
        scene = await _scene(box, verifier, pool, double)
        verdict = await verifier.verify_acdc(acdc=scene.issued.acdc, tel=scene.issued.chain,
                                             blinders=scene.issued.blinder,
                                             recency=60)
        assert verdict.state == "issued"
        skew.ahead = 120
        with raises_code(errors.STALE_OBSERVATION):
            await verifier.verify_acdc(acdc=scene.issued.acdc, tel=scene.issued.chain,
                                             blinders=scene.issued.blinder,
                                       recency=60)
    assert _witnesses_asked(pool) == 0
    assert double.asked == []


async def test_the_default_plan_is_todays_gather_and_asks_no_watcher(
        box, pool, double, tmp_path, passcode, recovery, skew):
    with _verifier(tmp_path, passcode, recovery, skew) as verifier:
        scene = await _scene(box, verifier, pool, double)
        verdict = await verifier.verify_acdc(acdc=scene.issued.acdc, tel=scene.issued.chain,
                                             blinders=scene.issued.blinder, recency=60)
    assert verdict.state == "issued"
    assert _witnesses_asked(pool) > 0, "a lockbox nobody configured verifies as it did before"
    assert double.asked == []


async def test_an_aid_outside_the_watchers_scope_goes_to_the_next_step(
        box, pool, double, client_key, tmp_path, passcode, recovery, skew):
    """The watcher's signed missing.watch is how heti learns scope the policy did not declare."""
    plan = Consult(AskWatcher(_remote(double, client_key)), AskWitnesses())
    with _verifier(tmp_path, passcode, recovery, skew, plan) as verifier:
        scene = await _scene(box, verifier, pool, double)
        del double.records[scene.facet.aid]
        verdict = await verifier.verify_acdc(acdc=scene.issued.acdc, tel=scene.issued.chain,
                                             blinders=scene.issued.blinder, recency=60)
    assert verdict.state == "issued"
    assert double.asked == [scene.facet.aid]
    assert _witnesses_asked(pool) > 0


async def test_a_plan_that_ends_at_a_watcher_refuses_by_its_scope_code(
        box, pool, double, client_key, tmp_path, passcode, recovery, skew, raises_code):
    only = Consult(AskWatcher(_remote(double, client_key)))
    with _verifier(tmp_path, passcode, recovery, skew, only) as verifier:
        scene = await _scene(box, verifier, pool, double)
        del double.records[scene.facet.aid]
        with raises_code(UNWATCHED) as caught:
            await verifier.verify_acdc(acdc=scene.issued.acdc, tel=scene.issued.chain,
                                       blinders=scene.issued.blinder, recency=60)
    assert caught.value.retryable is False
    assert _witnesses_asked(pool) == 0


async def test_several_watchers_are_asked_in_order(
        box, pool, double, client_key, tmp_path, passcode, recovery, skew):
    second = WatcherDouble(clients=(client_key.aid,)).start()
    try:
        plan = Consult(AskWatcher(_remote(double, client_key)),
                       AskWatcher(_remote(second, client_key)))
        with _verifier(tmp_path, passcode, recovery, skew, plan) as verifier:
            scene = await _scene(box, verifier, pool, double)
            second.records[scene.facet.aid] = double.records.pop(scene.facet.aid)
            verdict = await verifier.verify_acdc(acdc=scene.issued.acdc, tel=scene.issued.chain,
                                                 blinders=scene.issued.blinder, recency=60)
    finally:
        second.stop()
    assert verdict.state == "issued"
    assert double.asked == [scene.facet.aid] and second.asked == [scene.facet.aid]
    assert _witnesses_asked(pool) == 0


async def test_a_stale_watcher_answer_goes_to_the_next_step(
        box, pool, double, client_key, tmp_path, passcode, recovery, skew):
    plan = Consult(AskWatcher(_remote(double, client_key)), AskWitnesses())
    with _verifier(tmp_path, passcode, recovery, skew, plan) as verifier:
        scene = await _scene(box, verifier, pool, double)
        double.records[scene.facet.aid].polled -= 120
        double.records[scene.facet.aid].attempted -= 120
        verdict = await verifier.verify_acdc(acdc=scene.issued.acdc, tel=scene.issued.chain,
                                             blinders=scene.issued.blinder, recency=60)
    assert verdict.state == "issued"
    assert _witnesses_asked(pool) > 0


async def test_a_permanent_watcher_refusal_stops_the_plan(
        box, pool, double, client_key, tmp_path, passcode, recovery, skew, raises_code):
    """A forged answer is not a reason to try the witnesses: moving on past it would fail open."""
    plan = Consult(AskWatcher(_remote(double, client_key)), AskWitnesses(), UseHeld())
    with _verifier(tmp_path, passcode, recovery, skew, plan) as verifier:
        scene = await _scene(box, verifier, pool, double)
        double.tamper = "wrong-key"
        with raises_code(UNAUTHENTICATED):
            await verifier.verify_acdc(acdc=scene.issued.acdc, tel=scene.issued.chain,
                                       blinders=scene.issued.blinder, recency=60)
    assert _witnesses_asked(pool) == 0


async def test_a_policy_can_route_each_issuer_its_own_way(
        box, pool, double, client_key, tmp_path, passcode, recovery, skew):
    """plan receives the AID, so a policy can declare a watcher's scope instead of learning it."""
    remote = _remote(double, client_key)

    class Routed:
        def __init__(self):
            self.planned = []

        def plan(self, *, aid):
            self.planned.append(aid)
            return (AskWitnesses(),) if aid == routed_to_witnesses else (AskWatcher(remote),)

    policy = Routed()
    with _verifier(tmp_path, passcode, recovery, skew, policy) as verifier:
        scene = await _scene(box, verifier, pool, double)
        routed_to_witnesses = scene.facet.aid
        verdict = await verifier.verify_acdc(acdc=scene.issued.acdc, tel=scene.issued.chain,
                                             blinders=scene.issued.blinder, recency=60)
    assert verdict.state == "issued"
    assert policy.planned == [scene.facet.aid]
    assert double.asked == [], "the policy kept this issuer away from the watcher"
    assert _witnesses_asked(pool) > 0


async def test_the_lockboxs_own_issuer_is_current_at_any_age_and_asks_no_one(
        box, pool, double, tmp_path, passcode, recovery, skew):
    """Its own KEL is its own store (imbu's management checks verify under its issuing AID)."""
    facet, _ = await _issuing_party(box, pool)
    schema = box.learn_schema(raw=SCHEMA_RAW)
    issued = await facet.issue(schema=schema, attributes=ATTRS, timeout=8.0)
    for relay in pool.relays.values():
        relay.served = 0
    box._now = lambda: time.monotonic() + 86400
    verdict = await box.verify_acdc(acdc=issued.acdc, tel=issued.chain, recency=60,
                                   blinders=issued.blinder)
    assert verdict.state == "issued"
    assert _witnesses_asked(pool) == 0


# --- G16 through the watcher: a recovery is seen at the watcher's first poll after it ---

async def test_a_recovery_refuses_the_stolen_credential_permanently_after_one_poll(
        box, pool, double, client_key, tmp_path, passcode, recovery, skew, raises_code):
    with _verifier(tmp_path, passcode, recovery, skew, _g8(double, client_key)) as verifier:
        scene = await _scene(box, verifier, pool, double)
        stolen = await _stolen(scene)
        assert await double.poll(scene.facet.aid)
        accepted = await verifier.verify_acdc(acdc=stolen.acdc, tel=stolen.chain,
                                              blinders=stolen.blinder, recency=60)
        assert accepted.state == "issued", "before the recovery the theft is indistinguishable"

        await _recover(box, scene.facet, at=scene.compromised_at)
        unseen = await verifier.verify_acdc(acdc=stolen.acdc, tel=stolen.chain,
                                            blinders=stolen.blinder, recency=60)
        assert unseen.state == "issued", "until the watcher polls, the recovery is not known"

        assert await double.poll(scene.facet.aid)
        with raises_code(errors.ANCHOR_SUPERSEDED) as caught:
            await verifier.verify_acdc(acdc=stolen.acdc, tel=stolen.chain, blinders=stolen.blinder,
                                       recency=60)
    assert caught.value.retryable is False


async def test_after_a_failed_poll_a_superseded_anchor_refuses_only_retryably(
        box, pool, double, client_key, tmp_path, passcode, recovery, skew, raises_code):
    """Fresh means the watcher's latest attempt succeeded (@58m9nwx0 redrawing @79mnwny6)."""
    with _verifier(tmp_path, passcode, recovery, skew, _g8(double, client_key)) as verifier:
        scene = await _scene(box, verifier, pool, double)
        stolen = await _stolen(scene)
        await _recover(box, scene.facet, at=scene.compromised_at)
        assert await double.poll(scene.facet.aid)
        double.fail(scene.facet.aid)
        with raises_code(errors.UNANCHORED) as caught:
            await verifier.verify_acdc(acdc=stolen.acdc, tel=stolen.chain, blinders=stolen.blinder,
                                       recency=60)
    assert caught.value.retryable is True


# --- the other verifies ask the watcher too ---

async def test_an_online_admit_asks_the_watcher_for_the_granters_kel(
        box, pool, double, client_key, tmp_path, passcode, recovery, skew):
    with _verifier(tmp_path, passcode, recovery, skew, _g8(double, client_key)) as holding:
        holder = await holding.mint(witnesses=tuple(
            [await holding.learn_witness(oobi=pool.oobi(aid)) for aid in pool.aids]), toad=2)
        scene = await _scene(box, holding, pool, double)
        await box.add_other(oobi=_witness_oobi(pool, holder.aid, pool.aids[0]))
        issued = await scene.facet.issue(schema=scene.schema, attributes=ATTRS,
                                         issuee=holder.aid, timeout=8.0)
        assert await double.poll(scene.facet.aid)
        for relay in pool.relays.values():
            relay.served = 0
        double.asked.clear()
        held = await holder.admit(grant=scene.facet.grant(issuance=issued, recipient=holder.aid),
                                  recency=60, timeout=8.0)
    assert held.acdc is not None
    assert double.asked and set(double.asked) == {scene.facet.aid}
    assert _witnesses_asked(pool) == 0, "admitting asked no issuer witness"
