"""Announcing an anchor's local write to in-process callbacks (@8zd6zygg).

imbu times the moment an anchor's interaction event is written and signed locally, apart from the
moment it reaches toad. Since @69ln7vtw a caller's seals may ride an event another caller's leader
wrote, so that moment is only visible from inside heti. ``Lockbox.on_anchor`` is how it is seen:
every interaction event an OwnFacet writes is announced once, after the write and before
witnessing, and nothing a callback does can change what heti does or returns.

The witnessed rows run against real keripy witnesses behind relays (`witnesses.py`), never a mock.
"""

import asyncio
import dataclasses
import datetime
import logging
import threading

import pytest

from heti.anchored import produce
from heti.anchored.produce import Anchored, errors, witnessing
from heti.anchored.produce.signers import SoftwareSigner

from .test_parallel import TOAD, digest, held_open, queued, witnessed
from .witnesses import Pool

NONE = dict(witnesses=(), toad=0)


@pytest.fixture
async def pool():
    """Three real witnesses, so toad 2 leaves one free to be slow (as in ``test_parallel``)."""
    running = await Pool(count=3).start()
    try:
        yield running
    finally:
        await running.stop()


@pytest.fixture
def box(home, passcode, recovery):
    with produce.Lockbox.create(path=home, passcode=passcode, timeout=8.0,
                                recovery=recovery) as opened:
        yield opened


def event_at(box, aid: str, sn: int):
    return next(box._hab(aid).db.getEvtLastPreIter(pre=aid, sn=sn))


class Heard:
    """A callback that keeps what it was handed, and what was true when it was handed it."""

    def __init__(self, box=None) -> None:
        self.box = box
        self.notices: list[Anchored] = []
        self.receipts: list[int] = []
        self.threads: list[int] = []

    def __call__(self, notice: Anchored) -> None:
        self.notices.append(notice)
        self.threads.append(threading.get_ident())
        if self.box is not None:
            hab = self.box._hab(notice.aid)
            self.receipts.append(witnessing.receipts(hab, event_at(self.box, notice.aid,
                                                                   notice.sn).saidb))


# --- the notice itself ---

async def test_a_witnessed_anchor_is_announced_once_after_the_write_and_before_witnessing(
        box, pool):
    facet = await witnessed(box, pool)
    heard = Heard(box)
    box.on_anchor(callback=heard)
    seals = ({"d": digest("one")}, {"d": digest("two")})

    before = datetime.datetime.now(datetime.timezone.utc)
    await facet.anchor(seals=seals)
    returned = datetime.datetime.now(datetime.timezone.utc)

    assert len(heard.notices) == 1
    notice = heard.notices[0]
    event = event_at(box, facet.aid, 1)
    assert notice.aid == facet.aid
    assert notice.sn == 1
    assert notice.said == event.said
    assert notice.seals == seals
    assert isinstance(notice.seals, tuple)
    assert notice.at.tzinfo is not None and notice.at.utcoffset() == datetime.timedelta(0)
    assert before <= notice.at <= returned
    assert heard.receipts == [0], "the callback ran after witnessing had begun"
    assert heard.threads == [threading.get_ident()], "the callback ran off the writer's thread"
    assert witnessing.receipts(box._hab(facet.aid), event.saidb) >= TOAD


async def test_coalesced_anchors_are_announced_once_per_event_with_every_seal_of_the_batch(
        box, pool):
    facet = await witnessed(box, pool)
    heard = Heard()
    box.on_anchor(callback=heard)
    first = await held_open(box, pool, facet)
    tasks = await queued(facet, ["b1", "b2"], ["c1"], ["d1", "d2"])
    await asyncio.gather(first, *tasks)

    assert [notice.sn for notice in heard.notices] == [1, 2]
    assert heard.notices[0].seals == ({"d": digest("first")},)
    assert heard.notices[1].seals == tuple({"d": digest(label)}
                                           for label in ("b1", "b2", "c1", "d1", "d2"))
    assert heard.notices[1].said == event_at(box, facet.aid, 2).said


async def test_an_unwitnessed_anchor_is_announced(box):
    facet = await box.mint(**NONE)
    heard = Heard()
    box.on_anchor(callback=heard)
    await facet.anchor(seals=({"d": digest("alone")},))
    await facet.anchor(seals=({"d": digest("again")},))

    assert [(notice.aid, notice.sn) for notice in heard.notices] == [(facet.aid, 1),
                                                                     (facet.aid, 2)]
    assert heard.notices[1].said == event_at(box, facet.aid, 2).said


async def test_an_external_signer_anchor_is_announced(box):
    """@0kzj6lfu's path: the event is built, signed outside every lock, then written."""
    facet = await box.mint(**NONE, signer=SoftwareSigner())
    heard = Heard()
    box.on_anchor(callback=heard)
    seals = ({"d": digest("hsm")},)
    await facet.anchor(seals=seals)

    assert [(notice.aid, notice.sn) for notice in heard.notices] == [(facet.aid, 1)]
    assert heard.notices[0].said == event_at(box, facet.aid, 1).said
    assert heard.notices[0].seals == seals


async def test_an_external_signer_that_fails_announces_nothing(box):
    """No event, no notice: the signature never came, so nothing was written."""

    signer = SoftwareSigner()
    facet = await box.mint(**NONE, signer=signer)
    heard = Heard()
    box.on_anchor(callback=heard)

    async def refuse(*, data):
        raise RuntimeError("the HSM said no")

    signer.sign = refuse
    with pytest.raises(Exception):
        await facet.anchor(seals=({"d": digest("never")},))
    assert heard.notices == []
    assert facet.key_state.sn == 0


async def test_an_external_signer_anchor_with_nobody_listening_writes_as_before(box):
    facet = await box.mint(**NONE, signer=SoftwareSigner())
    state = await facet.anchor(seals=({"d": digest("unheard")},))
    assert state.sn == 1


async def test_establishment_events_are_not_announced(box):
    """Out of scope by @8zd6zygg: inception and rotation write no anchor."""
    heard = Heard()
    box.on_anchor(callback=heard)
    facet = await box.mint(**NONE)
    await facet.rotate()
    assert heard.notices == []


def test_the_notice_is_frozen_and_exported():
    notice = Anchored(aid="E", sn=1, said="E", seals=({"d": "E"},),
                      at=datetime.datetime.now(datetime.timezone.utc))
    with pytest.raises(dataclasses.FrozenInstanceError):
        notice.sn = 2
    assert "Anchored" in produce.__all__
    assert produce.Anchored is Anchored


# --- subscribing and unsubscribing ---

async def test_unsubscribing_stops_notices_and_is_idempotent(box):
    facet = await box.mint(**NONE)
    heard = Heard()
    stop = box.on_anchor(callback=heard)
    await facet.anchor(seals=({"d": digest("heard")},))
    assert stop() is None
    stop()
    await facet.anchor(seals=({"d": digest("unheard")},))
    assert [notice.sn for notice in heard.notices] == [1]


async def test_each_registration_is_its_own_and_callbacks_run_in_registration_order(box):
    facet = await box.mint(**NONE)
    order = []
    box.on_anchor(callback=lambda notice: order.append("a"))
    stop_b = box.on_anchor(callback=lambda notice: order.append("b"))
    same = Heard()
    stop_first = box.on_anchor(callback=same)
    box.on_anchor(callback=same)
    await facet.anchor(seals=({"d": digest("one")},))
    assert order == ["a", "b"] and len(same.notices) == 2

    stop_b()
    stop_first()
    await facet.anchor(seals=({"d": digest("two")},))
    assert order == ["a", "b", "a"] and len(same.notices) == 3


def test_a_closed_lockbox_takes_no_callback(home, passcode, recovery, raises_code):
    box = produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery)
    stop = box.on_anchor(callback=Heard())
    box.close()
    stop()  # giving one back after close is harmless
    with raises_code(errors.LOCKBOX_CLOSED):
        box.on_anchor(callback=Heard())


def test_a_callback_must_be_callable(box):
    with pytest.raises(TypeError):
        box.on_anchor(callback="not a function")


# --- an observer can never change an outcome ---

async def test_a_raising_callback_is_logged_and_the_rest_still_run(box, caplog):
    facet = await box.mint(**NONE)
    heard = Heard()

    def broken(notice):
        raise RuntimeError("observer fell over")

    box.on_anchor(callback=broken)
    box.on_anchor(callback=heard)
    with caplog.at_level(logging.WARNING, logger="heti"):
        state = await facet.anchor(seals=({"d": digest("kept")},))

    assert state.sn == 1
    assert len(heard.notices) == 1
    failures = [record for record in caplog.records
                if record.name.startswith("heti") and record.exc_info]
    assert len(failures) == 1
    assert "observer fell over" in str(failures[0].exc_info[1])


async def test_callbacks_get_copies_of_the_seals(box):
    facet = await box.mint(**NONE)
    seal = {"d": digest("pristine")}

    def vandal(notice):
        notice.seals[0]["d"] = "tampered"
        notice.seals[0]["extra"] = "x"

    heard = Heard()
    box.on_anchor(callback=vandal)
    box.on_anchor(callback=heard)
    await facet.anchor(seals=(seal,))

    assert heard.notices[0].seals == ({"d": digest("pristine")},)
    assert seal == {"d": digest("pristine")}
    assert box._hab(facet.aid).kever.serder.ked["a"] == [{"d": digest("pristine")}]
    assert event_at(box, facet.aid, 1).sad["a"] == [{"d": digest("pristine")}]


async def test_a_callback_raising_cancelled_error_does_not_fail_the_written_anchor(box, caplog):
    """Land hostile pass 1, finding 2: the event is written, so the call must not fail."""
    facet = await box.mint(**NONE)
    heard = Heard()

    def cancelling(notice):
        raise asyncio.CancelledError()

    box.on_anchor(callback=cancelling)
    box.on_anchor(callback=heard)
    with caplog.at_level(logging.WARNING, logger="heti"):
        state = await facet.anchor(seals=({"d": digest("once")},))
    assert state.sn == 1
    assert len(heard.notices) == 1
    assert any(record.exc_info for record in caplog.records if record.name.startswith("heti"))


async def test_a_coroutine_function_is_refused_at_registration(box):
    """Land hostile pass 1, finding 3: heti has nowhere to await it."""

    async def eager(notice):
        pass  # pragma: no cover - refused before it could ever run

    with pytest.raises(TypeError):
        box.on_anchor(callback=eager)


async def test_a_coroutine_returned_by_a_plain_callback_is_closed_and_logged(box, caplog):
    facet = await box.mint(**NONE)
    ran = []

    async def body(notice):
        ran.append(notice)  # pragma: no cover - closed, never awaited

    returned = []

    def sneaky(notice):
        coroutine = body(notice)
        returned.append(coroutine)
        return coroutine

    heard = Heard()
    box.on_anchor(callback=sneaky)
    box.on_anchor(callback=heard)
    with caplog.at_level(logging.WARNING, logger="heti"):
        await facet.anchor(seals=({"d": digest("sneaky")},))
    assert ran == [] and len(heard.notices) == 1
    assert returned[0].cr_frame is None, "the coroutine was left open"
    assert any("coroutine" in record.getMessage() for record in caplog.records
               if record.name.startswith("heti"))


@pytest.mark.parametrize("failure", [GeneratorExit, asyncio.CancelledError, RuntimeError])
def test_no_callback_failure_short_of_the_process_stops_the_announcement(failure, caplog):
    """Land hostile pass 2, finding 2: only KeyboardInterrupt and SystemExit escape."""
    from heti.anchored.produce.notifying import Announcer

    announcer = Announcer()
    heard = Heard()

    def failing(notice):
        raise failure()

    announcer.add(failing)
    announcer.add(heard)
    with caplog.at_level(logging.WARNING, logger="heti"):
        announcer.announce(_captured())
    assert len(heard.notices) == 1


@pytest.mark.parametrize("failure", [KeyboardInterrupt, SystemExit])
def test_the_process_s_own_exits_still_propagate(failure):
    from heti.anchored.produce.notifying import Announcer

    announcer = Announcer()

    def failing(notice):
        raise failure()

    announcer.add(failing)
    with pytest.raises(failure):
        announcer.announce(_captured())


def test_a_coroutine_whose_close_raises_does_not_stop_the_announcement(caplog):
    """Land hostile pass 2, finding 1."""
    from heti.anchored.produce.notifying import Announcer

    async def stubborn():
        try:
            await asyncio.sleep(0)
        finally:
            raise RuntimeError("will not close")

    started = stubborn()
    started.send(None)  # suspended inside the try, so close() runs the raising finally
    announcer = Announcer()
    heard = Heard()
    announcer.add(lambda notice: started)
    announcer.add(heard)
    with caplog.at_level(logging.WARNING, logger="heti"):
        announcer.announce(_captured())
    assert len(heard.notices) == 1
    assert any("will not close" in str(record.exc_info[1]) for record in caplog.records
               if record.exc_info)


def test_an_object_with_an_async_call_is_refused(box):
    """Land hostile pass 2, finding 3."""

    class Eager:
        async def __call__(self, notice):
            pass  # pragma: no cover - refused before it could ever run

    with pytest.raises(TypeError):
        box.on_anchor(callback=Eager())


def _captured():
    """What capture() returns for a one-seal event, without writing one."""

    class Event:
        sn = 1
        said = "E" + "A" * 43
        ked = {"a": [{"d": "E" + "B" * 43}]}

    from heti.anchored.produce.notifying import Announcer

    announcer = Announcer()
    announcer.add(lambda notice: None)
    return announcer.capture(aid="E" + "C" * 43, serder=Event)
