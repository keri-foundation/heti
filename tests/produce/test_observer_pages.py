"""The Observer declares the page size it reads, and applies a paged batch only when all its pages
are in (@8n6c2cl4; bakobo/witness @9665wt3d).

Measured on keri-bench's 40k fill: a full batch runs about 900 bytes a head and the Observer read
at most 16 MiB, so past about 18,600 registries every full batch was closed unread and a gap never
closed.
"""

import json

import httpx
import pytest

from heti.anchored.produce import errors
from heti.observer import registrar as registering
from heti.observer import server as serving
from heti.observer import service as observing
from heti.observer.registrar import RegistrarClient
from heti.observer.service import MalformedBatch

from .test_observer import (_batch, _head, _post_batch, served, world)  # noqa: F401  fixtures
from .test_observer_registrar import CALLBACK, NONCE, REGISTRAR, _streamed
from .test_registries import ATTRS, SCHEMA_RAW


def _page(batch, page, pages, heads=None):
    paged = dict(batch, page=page, pages=pages)
    if heads is not None:
        paged["heads"] = list(heads)
    return paged


async def _two(world):
    """The world's issuance plus a second registry, as two heads of one full batch 1."""
    box, issuer, regid, issuance, store, registrar, observer = world
    second = await issuer.issue(schema=box.learn_schema(raw=SCHEMA_RAW), attributes=ATTRS,
                                issuee=issuer.aid)
    return (_head(regid, issuer.aid, issuance.chain),
            _head(second.regid, issuer.aid, second.chain), second.regid)


# --- the subscription declares it ---


def test_the_page_size_declared_is_the_largest_body_the_observer_reads():
    assert serving.MAX_BATCH == registering.PAGE_SIZE


async def test_subscribing_declares_the_page_size():
    seen = []

    def handler(request):
        seen.append(request)
        return _streamed(200, document={"subscriber": "x", "registrar": "BReg"})

    import fiki
    client = RegistrarClient(REGISTRAR, key=fiki.Key.generate(), callback=CALLBACK,
                             transport=httpx.MockTransport(handler))
    await client.subscribe(NONCE)
    assert json.loads(seen[0].content) == {"callback": CALLBACK, "nonce": NONCE,
                                           "pages": registering.PAGE_SIZE}


async def test_a_registrar_that_predates_pages_refuses_the_subscription_by_name():
    """DEPLOY ORDER. A Registrar from before @9665wt3d accepts exactly callback and nonce, so a
    paging Observer facing one is refused loudly and closed, never silently served whole."""

    def handler(request):
        document = json.loads(request.content)
        if set(document) != {"callback", "nonce"}:
            return _streamed(400, document={"code": "e.input.format.registrar.f"})
        return _streamed(200, document={"subscriber": "x", "registrar": "BReg"})

    import fiki
    client = RegistrarClient(REGISTRAR, key=fiki.Key.generate(), callback=CALLBACK,
                             transport=httpx.MockTransport(handler))
    with pytest.raises(errors.BakoboError) as refused:
        await client.subscribe(NONCE)
    assert refused.value.code == errors.REGISTRAR_REFUSED.code


# --- pages are held, then judged as one batch ---


async def test_a_paged_batch_is_judged_once_all_its_pages_are_in_and_not_before(world):
    """THE ASSEMBLY. Page 2 arrives first and nothing is applied; page 1 completes the batch, and
    both heads are judged and applied as one full batch 1."""
    box, issuer, regid, issuance, store, registrar, observer = world
    first, second, other = await _two(world)
    batch = _batch(observer, 1, full=True)

    assert await observer.enqueue(_page(batch, 2, 2, [second]), now=100.0, size=100) == \
        {"queued": 1, "page": 2}
    await observer.wait_idle()
    assert store.sequence()[0] == 0 and store.snapshot(other) is None, "nothing applied yet"

    assert await observer.enqueue(_page(batch, 1, 2, [first]), now=101.0, size=100) == \
        {"queued": 1}
    await observer.wait_idle()
    assert store.sequence()[0] == 1
    assert store.snapshot(regid) is not None and store.snapshot(other) is not None


async def test_a_batch_without_page_fields_is_one_page_of_one(world):
    box, issuer, regid, issuance, store, registrar, observer = world
    assert await observer.enqueue(_batch(observer, 1, [_head(regid, issuer.aid, issuance.chain)],
                                         full=True), now=100.0, size=100) == {"queued": 1}
    await observer.wait_idle()
    assert store.snapshot(regid) is not None


async def test_a_repeated_identical_page_is_acknowledged_and_ignored(world):
    box, issuer, regid, issuance, store, registrar, observer = world
    first, second, other = await _two(world)
    batch = _batch(observer, 1, full=True)
    await observer.enqueue(_page(batch, 1, 2, [first]), now=100.0, size=100)
    assert await observer.enqueue(_page(batch, 1, 2, [first]), now=100.5, size=100) == \
        {"queued": 1, "page": 1}
    assert await observer.enqueue(_page(batch, 2, 2, [second]), now=101.0, size=100) == \
        {"queued": 1}
    await observer.wait_idle()
    assert store.sequence()[0] == 1


@pytest.mark.parametrize("change", [
    {"full": False},          # disagrees on full
    {"pages": 3},             # disagrees on how many
    {"heads": "different"},   # the same page again, with other heads
])
async def test_a_page_that_disagrees_with_its_siblings_is_malformed(world, change):
    box, issuer, regid, issuance, store, registrar, observer = world
    first, second, other = await _two(world)
    batch = _batch(observer, 1, full=True)
    await observer.enqueue(_page(batch, 1, 2, [first]), now=100.0, size=100)
    if change == {"heads": "different"}:
        clash = _page(batch, 1, 2, [second])
    else:
        clash = dict(_page(batch, 2, 2, [second]), **change)
    with pytest.raises(MalformedBatch):
        await observer.enqueue(clash, now=101.0, size=100)


@pytest.mark.parametrize("fields", [
    {"page": 0, "pages": 2}, {"page": 3, "pages": 2}, {"page": 1}, {"pages": 2},
    {"page": True, "pages": 2}, {"page": 1, "pages": "2"}, {"page": 1, "pages": 0},
])
async def test_a_page_outside_its_own_count_is_malformed(world, fields):
    box, issuer, regid, issuance, store, registrar, observer = world
    with pytest.raises(MalformedBatch):
        await observer.enqueue(dict(_batch(observer, 1, full=True), **fields), now=100.0,
                               size=100)


async def test_held_pages_count_against_the_queue_bound(world, monkeypatch):
    box, issuer, regid, issuance, store, registrar, observer = world
    first, second, other = await _two(world)
    monkeypatch.setattr(observing, "MAX_QUEUED_BYTES", 150)
    batch = _batch(observer, 1, full=True)
    assert await observer.enqueue(_page(batch, 1, 2, [first]), now=100.0, size=100) == \
        {"queued": 1, "page": 1}
    assert await observer.enqueue(_page(batch, 2, 2, [second]), now=101.0, size=100) == \
        {"busy": True}


async def test_recovery_drops_held_pages(world):
    box, issuer, regid, issuance, store, registrar, observer = world
    first, second, other = await _two(world)
    old = _batch(observer, 1, full=True)
    await observer.enqueue(_page(old, 1, 2, [first]), now=100.0, size=100)
    await observer.recover()
    assert observer._pages == {}
    assert await observer.enqueue(_page(old, 2, 2, [second]), now=101.0, size=100) == \
        {"ignored": "foreign"}, "the earlier subscription's page completes nothing"


async def test_a_page_with_a_bad_signature_is_refused_alone_and_its_siblings_are_held(served):
    server, key, world = served
    box, issuer, regid, issuance, store, registrar, observer = world
    first, second, other = await _two(world)
    batch = _batch(observer, 1, full=True)
    good = await _post_batch(server, key, _page(batch, 1, 2, [first]), wait=False)
    assert good.status_code == 204
    import fiki
    forged = await _post_batch(server, fiki.Key.generate(), _page(batch, 2, 2, [second]),
                               wait=False)
    assert forged.status_code == 401
    assert observer._pages[1].received.keys() == {1}
    done = await _post_batch(server, key, _page(batch, 2, 2, [second]))
    assert done.status_code == 204
    assert store.snapshot(other) is not None


# --- codex's full pass on the land ---


async def test_a_held_page_marks_its_registries_pending_at_once(world):
    """p1.1. A page is acknowledged when held, so a revocation on it must stop the older head
    reading as current from that moment, not from the batch's last page."""
    box, issuer, regid, issuance, store, registrar, observer = world
    report = await observer.receive(_batch(observer, 1, [_head(regid, issuer.aid, issuance.chain)],
                                           full=True), now=100.0)
    assert store.snapshot(regid)[2] is False, "current before the paged batch"
    first, second, other = await _two(world)
    later = _batch(observer, 2, full=False)
    assert await observer.enqueue(_page(later, 1, 2, [first]), now=101.0, size=100) == \
        {"queued": 2, "page": 1}
    assert store.snapshot(regid)[2] is True, "pending while its batch is incomplete"
    assert report


async def test_a_whole_batch_under_a_held_paged_number_is_malformed(world):
    """p1.2. A page 1 of 1, or a batch with no page fields, under a number whose pages are held
    contradicts them, and is refused rather than displacing them."""
    box, issuer, regid, issuance, store, registrar, observer = world
    first, second, other = await _two(world)
    batch = _batch(observer, 1, full=True)
    await observer.enqueue(_page(batch, 1, 2, [first]), now=100.0, size=100)
    for clash in (_page(batch, 1, 1, [first]), dict(batch, heads=[first])):
        with pytest.raises(MalformedBatch):
            await observer.enqueue(clash, now=101.0, size=100)
    assert await observer.enqueue(_page(batch, 2, 2, [second]), now=102.0, size=100) == \
        {"queued": 1}


async def test_a_batch_whose_pages_stop_arriving_is_a_gap_after_the_grace(world, monkeypatch):
    """p1.3. Pages held for a number that never completes open a gap and resubscribe once
    the page grace passes with no further page, as a missing batch number does."""
    import asyncio

    box, issuer, regid, issuance, store, registrar, observer = world
    observer.page_grace = 0.05
    first, second, other = await _two(world)
    nonce = store.subscription()
    await observer.enqueue(_page(_batch(observer, 1, full=True), 1, 2, [first]), now=100.0,
                           size=100)
    await asyncio.sleep(0.2)
    assert store.subscription() != nonce, "resubscribed"
    assert observer._pages == {}


async def test_each_page_restarts_the_grace_so_a_slow_delivery_is_not_cut_off(
        world, monkeypatch):
    import asyncio

    box, issuer, regid, issuance, store, registrar, observer = world
    observer.page_grace = 0.15
    first, second, other = await _two(world)
    nonce = store.subscription()
    batch = _batch(observer, 1, full=True)
    await observer.enqueue(_page(batch, 1, 3, [first]), now=100.0, size=100)
    await asyncio.sleep(0.1)
    await observer.enqueue(_page(batch, 2, 3, []), now=100.1, size=100)
    await asyncio.sleep(0.1)
    assert await observer.enqueue(_page(batch, 3, 3, [second]), now=100.2, size=100) == \
        {"queued": 1}
    await observer.wait_idle()
    await asyncio.sleep(0.2)
    assert store.subscription() == nonce and store.sequence()[0] == 1


async def test_completing_a_held_batch_needs_no_new_slot(world, monkeypatch):
    """p1.4. The last page of a batch already holding a slot completes it at the slot limit."""
    box, issuer, regid, issuance, store, registrar, observer = world
    monkeypatch.setattr(observing, "MAX_QUEUED_BATCHES", 1)
    first, second, other = await _two(world)
    batch = _batch(observer, 1, full=True)
    await observer.enqueue(_page(batch, 1, 2, [first]), now=100.0, size=100)
    assert await observer.enqueue(_page(batch, 2, 2, [second]), now=101.0, size=100) == \
        {"queued": 1}


async def test_an_overdue_timer_for_a_finished_or_superseded_batch_does_nothing(
        world, monkeypatch):
    """The timer is cancelled when its batch completes or a recovery starts; should one still
    wake, it checks rather than opening a gap on a sequence that has moved on."""
    box, issuer, regid, issuance, store, registrar, observer = world
    observer.page_grace = 0.0
    nonce = store.subscription()
    await observer._pages_overdue(7, nonce)
    await observer._pages_overdue(7, "another subscription")
    assert store.subscription() == nonce and registrar.calls == []


# --- codex's first fix-diff pass on the land ---


async def test_completing_a_batch_leaves_a_registry_in_a_later_held_page_pending(world):
    """p2.1. Batch 2's held page names a registry batch 1 also carries; when batch 1 completes, that
    registry must stay pending, since batch 2's missing page may hold its revocation."""
    box, issuer, regid, issuance, store, registrar, observer = world
    first, second, other = await _two(world)
    await observer.enqueue(_page(_batch(observer, 2, full=False), 1, 2, [first]), now=100.0,
                           size=100)
    await observer.enqueue(_page(_batch(observer, 1, full=True), 1, 2, [first]), now=101.0,
                           size=100)
    await observer.enqueue(_page(_batch(observer, 1, full=True), 2, 2, [second]), now=102.0,
                           size=100)
    await observer.wait_idle()
    assert store.sequence()[0] == 1
    assert store.snapshot(regid)[2] is True, "still pending: batch 2 is not complete"
    assert store.snapshot(other)[2] is True, "batch 2's missing page could name any registry"
    await observer.enqueue(_page(_batch(observer, 2, full=False), 2, 2, []), now=103.0,
                           size=100)
    await observer.wait_idle()
    assert store.sequence()[0] == 2
    assert store.snapshot(regid)[2] is False and store.snapshot(other)[2] is False


async def test_each_held_batch_keeps_its_own_timer(world, monkeypatch):
    """p2.2. Completing batch 1 must not cancel batch 2's grace."""
    import asyncio

    box, issuer, regid, issuance, store, registrar, observer = world
    observer.page_grace = 0.1
    first, second, other = await _two(world)
    nonce = store.subscription()
    await observer.enqueue(_page(_batch(observer, 2, full=False), 1, 2, [first]), now=100.0,
                           size=100)
    await observer.enqueue(_page(_batch(observer, 1, full=True), 1, 2, [first]), now=101.0,
                           size=100)
    await observer.enqueue(_page(_batch(observer, 1, full=True), 2, 2, [second]), now=102.0,
                           size=100)
    await observer.wait_idle()
    await asyncio.sleep(0.3)
    assert store.subscription() != nonce, "batch 2's missing page still became a gap"


async def test_a_held_page_with_an_odd_registry_value_does_not_break_an_earlier_batch(world):
    """p3.1. Pages are read for later work as `_heads` read them, as strings, so a registry value
    of another type in a held page cannot fail the judgment of the batch before it."""
    box, issuer, regid, issuance, store, registrar, observer = world
    first, second, other = await _two(world)
    odd = dict(first, registry=[])
    await observer.enqueue(_page(_batch(observer, 2, full=False), 1, 2, [odd]), now=100.0,
                           size=100)
    nonce = store.subscription()
    await observer.enqueue(_batch(observer, 1, [first, second], full=True), now=101.0, size=100)
    await observer.wait_idle()
    assert store.subscription() == nonce, "batch 1 was judged, not given up"
    assert store.sequence()[0] == 1


# --- codex on imbu's land of the f8ed347 pin ---


def test_the_page_grace_outlasts_any_registrar_delivery_deadline_by_default():
    """The Registrar's own default deadline is 10 s, and it may be given up to half its window,
    so GAP_GRACE (5 s) could abandon a page still within its deadline."""
    assert observing.PAGE_GRACE >= 600 > observing.GAP_GRACE


async def test_a_held_batch_is_not_abandoned_when_only_the_gap_grace_has_passed(
        world, monkeypatch):
    import asyncio

    box, issuer, regid, issuance, store, registrar, observer = world
    monkeypatch.setattr(observing, "GAP_GRACE", 0.01)
    first, second, other = await _two(world)
    nonce = store.subscription()
    batch = _batch(observer, 1, full=True)
    await observer.enqueue(_page(batch, 1, 2, [first]), now=100.0, size=100)
    await asyncio.sleep(0.1)
    assert store.subscription() == nonce and 1 in observer._pages
    assert await observer.enqueue(_page(batch, 2, 2, [second]), now=101.0, size=100) == \
        {"queued": 1}


async def test_a_resync_leaves_a_full_batch_1_that_is_arriving_in_pages_alone(world):
    """p1.1 on the page-grace land. The subscription's own gap stays open until its full batch 1
    is applied, so the periodic resync must not throw that batch's held pages away, as it already
    leaves a queued full batch 1 alone."""
    box, issuer, regid, issuance, store, registrar, observer = world
    first, second, other = await _two(world)
    store.open_gap()
    nonce = store.subscription()
    await observer.enqueue(_page(_batch(observer, 1, full=True), 1, 2, [first]), now=100.0,
                           size=100)
    assert await observer.resync() is None
    assert store.subscription() == nonce and 1 in observer._pages


async def test_a_later_batch_does_not_cut_short_a_batch_still_arriving_in_pages(
        world, monkeypatch):
    """p2.1 on the page-grace land. Batch 2 arriving while batch 1 is held for pages starts the
    missing-number timer for batch 1; batch 1 is not missing, it is arriving, so its own page
    grace decides."""
    import asyncio

    box, issuer, regid, issuance, store, registrar, observer = world
    monkeypatch.setattr(observing, "GAP_GRACE", 0.02)
    first, second, other = await _two(world)
    nonce = store.subscription()
    one = _batch(observer, 1, full=True)
    await observer.enqueue(_page(one, 1, 2, [first]), now=100.0, size=100)
    await observer.enqueue(_batch(observer, 2, [], full=False), now=100.5, size=100)
    await asyncio.sleep(0.1)
    assert store.subscription() == nonce, "batch 1 was not given up as missing"
    assert await observer.enqueue(_page(one, 2, 2, [second]), now=101.0, size=100) == \
        {"queued": 1}
    await observer.wait_idle()
    assert store.sequence()[0] == 2
