"""A batch is judged within a floor plus a time for each head it carries (@8rsvyujq).

A fixed BATCH_JUDGE_TIMEOUT is outgrown by any batch whose heads each cost a fixed amount, so a
full batch past some size could never be judged and the Observer resubscribed forever; keri-bench's
fill on heti 1e6839bc did that from about 11,900 s on.
"""

import asyncio

from heti.observer import service as observing

from .test_observer import _batch, _head, world  # noqa: F401  world is a fixture


def test_the_deadline_is_the_floor_plus_a_time_for_each_head():
    assert observing._judge_deadline({"heads": []}) == observing.BATCH_JUDGE_TIMEOUT
    heads = [{}] * 1000
    assert observing._judge_deadline({"heads": heads}) == (
        observing.BATCH_JUDGE_TIMEOUT + 1000 * observing.BATCH_JUDGE_PER_HEAD)


async def test_a_queued_batch_past_the_floor_but_within_its_heads_time_is_judged(
        world, monkeypatch):  # noqa: F811
    box, issuer, regid, issuance, store, registrar, observer = world
    monkeypatch.setattr(observing, "BATCH_JUDGE_TIMEOUT", 0.01)
    monkeypatch.setattr(observing, "BATCH_JUDGE_PER_HEAD", 0.5)
    nonce = store.subscription()

    async def slow(chain):
        await asyncio.sleep(0.05)
        return regid, issuer.aid

    monkeypatch.setattr(observer, "judge", slow)
    assert await observer.enqueue(_batch(observer, 1, [_head(
        regid, issuer.aid, issuance.chain)], full=True), now=100.0,
        size=100) == {"queued": 1}
    await observer.wait_idle()

    assert store.subscription() == nonce, "judged, not given up and resubscribed"
    assert store.sequence()[:1] == (1,)
    assert store.snapshot(regid) is not None
