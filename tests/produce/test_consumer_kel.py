"""Resolving a KEL heti already holds costs what is new, not the whole log (@557x8ypw).

Measured for heti-consumer-kel from keri-bench's bench-targets-2: holders, verifiers and the
Observer re-resolve an issuer on every refresh, and once its KEL passed roughly 700 events the
refresh missed ``_resolve_other``'s 10 s deadline. The cost was heti's own replay rather than the
fetch: keripy treats every event it already holds as a likely duplicate and walks back to the last
establishment event for each, so re-absorbing a held KEL of interaction events is quadratic, and
heti paid that once per corroborating witness on top of a scratch replay of every answer.

Two oracles. A clock row reproduces the miss with a KEL of thousands of events, because that is the
acceptance the bench needs. Count rows measure how many key events keripy is handed, which no busy
machine can make flaky and which is exactly the quantity that grew.
"""

import types
from dataclasses import replace

import pytest
from keri.core import eventing
from keri.core.counting import Counter
from keri.kering import Vrsn_1_0

from heti.anchored import produce
from heti.anchored.produce import errors
from heti.anchored.produce import lockbox as boxing
from heti.testing import Baseline

from .test_anchor import A_DIGEST
from .test_corroboration import introduce
from .witnesses import CANNED, Pool, settle

LONG = 3000
"""Events in the long KEL: inside the "few thousand" the bench's issuer passes in an office day,
and past where the quadratic replay missed the deadline by minutes rather than seconds."""


@pytest.fixture
def box(home, passcode, recovery):
    with produce.Lockbox.create(path=home, passcode=passcode, timeout=8.0,
                                recovery=recovery) as opened:
        yield opened


@pytest.fixture
def stranger(tmp_path, passcode, recovery):
    with produce.Lockbox.create(path=str(tmp_path / "stranger"), passcode=passcode,
                                timeout=8.0, recovery=recovery) as opened:
        yield opened


@pytest.fixture
async def canned():
    running = await Pool(count=1).start()
    try:
        yield running
    finally:
        await running.stop()


@pytest.fixture
async def pool():
    running = await Pool(count=2).start()
    try:
        yield running
    finally:
        await running.stop()


def _grown(base, count):
    for _ in range(count):
        base = base.interact()
    return base


def _serve(canned, material):
    witness = canned.aids[0]
    canned.set(witness, CANNED, body=material.stream())
    return f"{canned.relays[witness].url}oobi/{material.aid}/witness/{witness}"


class _Handed:
    """Counts the key events of one identifier keripy is asked to process, anywhere."""

    def __init__(self, monkeypatch):
        self.counts = {}
        original = eventing.Kevery.processEvent

        def counting(kevery, serder, *args, **kwargs):
            self.counts[serder.pre] = self.counts.get(serder.pre, 0) + 1
            return original(kevery, serder, *args, **kwargs)

        monkeypatch.setattr(eventing.Kevery, "processEvent", counting)

    async def during(self, aid, act):
        self.counts.clear()
        result = await act()
        return self.counts.get(aid, 0), result


# --- the acceptance: a held KEL of thousands of events refreshes inside the deadline ---


async def test_refreshing_a_held_kel_of_thousands_of_events_finishes_inside_its_deadline(
        box, canned):
    """THE MISS. A contact whose KEL is 3,000 events long and has grown by five refreshes under
    the 10 s deadline every consumer uses, and reaches the new head. Before @557x8ypw the same call
    spent minutes re-verifying the 3,000 events it already held."""
    held = _grown(Baseline.inception(witnesses=0), LONG)
    contact = await box.add_other(oobi=_serve(canned, held), alias="issuer", timeout=120.0)
    assert contact.key_state.sn == LONG

    _serve(canned, _grown(held, 5))
    clock = boxing.time.monotonic
    started = clock()
    state = await contact.refresh(timeout=10.0)
    took = clock() - started

    assert state.sn == LONG + 5
    assert took < 10.0, f"a refresh of a {LONG}-event KEL took {took:.1f} s"


# --- the bound: keripy is handed what is new, whatever the KEL already holds ---


async def test_a_refresh_hands_keripy_only_the_events_it_does_not_hold(box, canned, monkeypatch):
    handed = _Handed(monkeypatch)
    short = _grown(Baseline.inception(witnesses=0), 20)
    contact = await box.add_other(oobi=_serve(canned, short), alias="issuer")

    _serve(canned, _grown(short, 3))
    early, _ = await handed.during(short.aid, lambda: contact.refresh(timeout=8.0))
    longer = _grown(short, 60)
    _serve(canned, longer)
    await contact.refresh(timeout=8.0)
    _serve(canned, _grown(longer, 3))
    late, state = await handed.during(short.aid, lambda: contact.refresh(timeout=8.0))

    assert state.sn == 83
    assert early == late == 3, f"refreshing +3 handed keripy {early} events at 20 and {late} at 80"


async def test_corroborating_witnesses_are_not_replayed_what_the_lockbox_holds(
        box, stranger, pool, monkeypatch):
    """The same bound through real witnesses at toad 2, so the corroborating answer is skimmed
    too: the first witness brings the new events and the second brings nothing keripy must see."""
    handed = _Handed(monkeypatch)
    for aid in pool.aids:
        await box.learn_witness(oobi=pool.oobi(aid))
    theirs, oobi = await introduce(stranger, pool, witnesses=2, toad=2)
    contact = await box.add_other(oobi=oobi, alias="them")
    for _ in range(4):
        await theirs.anchor(seals=({"d": A_DIGEST},))
    await settle()
    for relay in pool.relays.values():
        relay.served = 0

    count, state = await handed.during(theirs.aid, lambda: contact.refresh(timeout=8.0))

    assert state.sn == 4
    assert count == 4, f"four new events, but keripy was handed {count}"
    assert all(relay.served for relay in pool.relays.values()), "both witnesses were asked"


async def test_the_lockbox_own_events_are_always_handed_to_keripy(box, monkeypatch):
    """Never skipped, because a witness replaying one of this lockbox's own events may be
    bringing the receipt it is missing, and keripy logs that only from a full processing."""
    handed = _Handed(monkeypatch)
    facet = await box.mint(witnesses=(), toad=0, alias="me")
    await facet.anchor(seals=({"d": A_DIGEST},))
    handed.counts.clear()

    with box._locks.environment:
        boxing._absorb_replies(box._hby.db, facet.kel())

    assert handed.counts.get(facet.aid) == 2


# --- first resolution: bounded by its deadline, and resumable ---


class _Clock:
    """A monotonic clock that moves only when a replay step runs."""

    def __init__(self, step):
        self.now, self.step = 0.0, step

    def monotonic(self):
        return self.now


def _paced(monkeypatch, clock):
    monkeypatch.setattr(boxing, "time", types.SimpleNamespace(monotonic=clock.monotonic))
    original = boxing._parse

    def stepping(*args, **kwargs):
        clock.now += clock.step
        return original(*args, **kwargs)

    monkeypatch.setattr(boxing, "_parse", stepping)


async def test_a_first_resolution_longer_than_its_deadline_stops_and_resumes(
        box, canned, monkeypatch, raises_code):
    """250 events replay in three steps of 100 messages. Each step costs 6 s on this clock, so a
    10 s deadline is spent after the second, and the call refuses retryably with no contact
    written and the 200 replayed events kept. The retry hands keripy only the last 51 messages."""
    handed = _Handed(monkeypatch)
    clock = _Clock(step=6.0)
    _paced(monkeypatch, clock)
    long = _grown(Baseline.inception(witnesses=0), 250)
    oobi = _serve(canned, long)

    with raises_code(errors.REPLAY_UNFINISHED) as caught:
        await box.add_other(oobi=oobi, alias="issuer", timeout=10.0)
    assert caught.value.retryable
    assert caught.value.code_args[2:] == (200, 251)
    with pytest.raises(errors.BakoboError):
        box.facet(aid=long.aid)
    assert box._hby.kevers[long.aid].sn == 199

    clock.step = 0.0
    count, contact = await handed.during(
        long.aid, lambda: box.add_other(oobi=oobi, alias="issuer", timeout=10.0))
    assert contact.key_state.sn == 250
    assert count == 51


async def test_a_refresh_that_runs_out_of_time_mid_replay_keeps_what_it_replayed(
        box, canned, monkeypatch, raises_code):
    short = _grown(Baseline.inception(witnesses=0), 5)
    contact = await box.add_other(oobi=_serve(canned, short), alias="issuer")
    clock = _Clock(step=6.0)
    _paced(monkeypatch, clock)
    _serve(canned, _grown(short, 250))

    with raises_code(errors.REPLAY_UNFINISHED):
        await contact.refresh(timeout=10.0)
    assert box._hby.kevers[short.aid].sn == 205

    clock.step = 0.0
    assert (await contact.refresh(timeout=10.0)).sn == 255


# --- what the skim must still let through ---


async def test_a_recovery_that_leaves_the_kel_shorter_than_the_held_head_is_taken_up(
        box, canned):
    """The case that rules out fetching only what follows the held head (@557x8ypw). A thief's two
    interactions are held; the controller recovers at the first of them, so the KEL it now stands
    on ends below the held head. Every event the lockbox holds is skimmed and the rotation is not,
    so keripy sees exactly the event that matters."""
    trunk = _grown(Baseline.inception(witnesses=0), 1)
    taken = trunk.interact(data=[{"d": "E" + "A" * 43}]).interact(data=[{"d": "E" + "B" * 43}])
    contact = await box.add_other(oobi=_serve(canned, taken), alias="issuer")
    assert contact.key_state.sn == 3

    _serve(canned, taken.forked_with(trunk.rotate()))
    state = await contact.refresh(timeout=8.0)

    assert (state.sn, state.latest_ilk) == (2, "rot")


async def test_an_answer_without_the_inception_does_not_count_for_a_held_identifier(
        box, canned, raises_code):
    short = _grown(Baseline.inception(witnesses=0), 3)
    contact = await box.add_other(oobi=_serve(canned, short), alias="issuer")

    _serve(canned, replace(_grown(short, 2), skip_events=frozenset({0})))
    with raises_code(errors.OOBI_UNANSWERED):
        await contact.refresh(timeout=8.0)


async def test_an_event_past_the_held_head_that_keripy_rejects_neither_credits_nor_contradicts(
        box, canned):
    """@6x6gfmql: the answer reaches the head heti held and agrees with it, so it is credited;
    the event keripy refused is past that head and is simply not taken up."""
    short = _grown(Baseline.inception(witnesses=0), 3)
    contact = await box.add_other(oobi=_serve(canned, short), alias="issuer")

    _serve(canned, replace(_grown(short, 2), resigned=frozenset({5})))
    state = await contact.refresh(timeout=8.0)

    assert state.sn == 4
    assert box._hby.kevers[short.aid].sn == 4


# --- the framing, at its edges ---


def _held(box, material):
    with box._locks.environment:
        boxing._absorb_replies(box._hby.db, material.stream())


def test_an_unstated_genus_is_framed_by_keripys_default_table(box):
    held = _grown(Baseline.inception(witnesses=0), 2)
    _held(box, held)
    bare = held.stream()[len(Counter.makeGVC(version=boxing.Version)):]

    skimmed = boxing._skim(box._hby.db, bare)

    assert skimmed.stream == b""
    assert [sn for _, sn, _ in skimmed.carried] == [0, 1, 2]


def test_a_stream_framed_by_another_table_is_passed_through_unread(box):
    held = _grown(Baseline.inception(witnesses=0), 2)
    _held(box, held)
    v1 = bytes(Counter.makeGVC(version=Vrsn_1_0))
    body = held.stream()[len(Counter.makeGVC(version=boxing.Version)):]

    assert boxing._skim(box._hby.db, v1 + body).stream == v1 + body


def test_bytes_that_are_not_a_message_end_the_skim_and_pass_through(box):
    held = _grown(Baseline.inception(witnesses=0), 1)
    _held(box, held)

    skimmed = boxing._skim(box._hby.db, held.stream() + b"this is not CESR")

    assert skimmed.rest == b"this is not CESR"
    assert len(skimmed.carried) == 2


def test_a_message_with_no_attachments_is_framed_by_its_body_alone(box):
    from keri.core import serdering

    held = _grown(Baseline.inception(witnesses=0), 1)
    _held(box, held)
    stream = held.stream()
    genus = len(Counter.makeGVC(version=boxing.Version))
    first = serdering.SerderKERI(raw=bytearray(stream[genus:]), verify=False)
    bare = stream[:genus] + bytes(first.raw)

    skimmed = boxing._skim(box._hby.db, bare + bare[genus:])

    assert skimmed.stream == stream[:genus]
    assert len(skimmed.carried) == 2


def test_a_sequence_number_that_is_not_a_number_ends_the_skim_rather_than_escaping(box):
    """Hostile pass 1 on the land: a body framed without verification still has to be read, and
    reading a malformed ``s`` raised keripy's own exception out of the skim."""
    held = _grown(Baseline.inception(witnesses=0), 1)
    _held(box, held)
    broken = held.stream().replace(b'"s":"1"', b'"s":"X"', 1)
    assert broken != held.stream()

    skimmed = boxing._skim(box._hby.db, broken)

    assert skimmed.rest.startswith(b'{"v"') and b'"s":"X"' in skimmed.rest
    assert len(skimmed.carried) == 1


async def test_corroboration_is_given_only_what_the_replay_left_of_the_deadline(
        box, stranger, pool, monkeypatch, raises_code):
    """Hostile pass 1 on the land: the time a replay takes comes out of the same deadline, so a
    replay that spent it leaves the corroborating witness nothing and the refresh fails closed."""
    for aid in pool.aids:
        await box.learn_witness(oobi=pool.oobi(aid))
    theirs, oobi = await introduce(stranger, pool, witnesses=2, toad=2)
    contact = await box.add_other(oobi=oobi, alias="them")
    await theirs.anchor(seals=({"d": A_DIGEST},))
    await settle()
    _paced(monkeypatch, _Clock(step=9.0))

    with raises_code(errors.PENDING_CORROBORATION):
        await contact.refresh(timeout=8.0)


@pytest.fixture
async def trio():
    running = await Pool(count=3).start()
    try:
        yield running
    finally:
        await running.stop()


async def test_witnesses_asked_one_after_another_share_one_deadline(
        box, stranger, trio, monkeypatch, raises_code):
    """Land hostile pass 2: corroboration gave every witness it asked in turn the whole time that
    was left, so two slow witnesses could each take nearly all of it and the refresh succeed well
    past its deadline. Each witness asked now gets its share of what the one before it left: half
    of 2.5 s while two remain to ask, then the 1.0 s the first did not use."""
    for aid in trio.aids:
        await box.learn_witness(oobi=trio.oobi(aid))
    _, oobi = await introduce(stranger, trio, witnesses=3, toad=3 - 1)
    contact = await box.add_other(oobi=oobi, alias="them")
    clock = _Clock(step=0.0)
    monkeypatch.setattr(boxing, "time", types.SimpleNamespace(monotonic=clock.monotonic))
    given = []

    async def slow(aid, witness, timeout):
        given.append(timeout)
        clock.now += 1.5
        return False

    monkeypatch.setattr(box, "_ask_witness", slow)

    with raises_code(errors.PENDING_CORROBORATION):
        await contact.refresh(timeout=2.5)
    assert given == [1.25, 1.0]
