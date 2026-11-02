"""The Observer: judges every pushed chain itself, keeps order, takes only its own subscription's
batches, keeps freshness per registry, recovers from gaps, and serves a verifier over loopback with
signed answers (@4fgkgc3t, @0yw7j8jp, @9xdqkfzx)."""

import asyncio
import base64
import json

import fiki
import httpx
import pytest

from heti.anchored import produce
from heti.anchored.produce import errors
from heti.anchored.produce import verifying
from heti.anchored.produce.observed import RegistrySource
from heti.observer.server import ObserverServer
from heti.observer.service import Observer
from heti.observer import service as observing
from heti.observer.store import ObserverStore

from . import issuing
from .test_registries import ATTRS, SCHEMA_RAW

NONE = dict(witnesses=(), toad=0)


class FakeRegistrar:
    """Records what the Observer asks of its Registrar."""

    def __init__(self):
        self.calls = []

    async def subscribe(self, nonce):
        self.calls.append("subscribe")
        self.nonce = nonce

    async def unsubscribe(self):
        self.calls.append("unsubscribe")


class DownRegistrar(FakeRegistrar):
    async def unsubscribe(self):
        self.calls.append("unsubscribe")
        raise errors.REGISTRAR_UNAVAILABLE(url="http://127.0.0.1:1", cause="ConnectError")


def _head(regid, issuer, chain):
    return {"registry": regid, "issuer": issuer, "digest": chain.hex()[:64],
            "chain": base64.b64encode(chain).decode(), "kel": base64.b64encode(b"k").decode()}


def _batch(observer, number, heads=(), *, full=False, nonce=None):
    """A batch of the Observer's current subscription, unless ``nonce`` names another."""
    return {"registrar": "BRegistrar", "subscription": nonce or observer.store.subscription(),
            "number": number, "full": full, "window_end": "2026-11-17T10:00:00+00:00",
            "heads": list(heads)}


@pytest.fixture
async def world(home, passcode, tmp_path, recovery):
    """One lockbox plays issuer and Observer, so the issuer's KEL needs no gathering here. The
    Observer has subscribed once, as it does at every start."""
    with produce.Lockbox.create(path=home, passcode=passcode, timeout=8.0, recovery=recovery) as box:
        issuer = await box.mint(**NONE)
        schema = box.learn_schema(raw=SCHEMA_RAW)
        issuance = await issuer.issue(schema=schema, attributes=ATTRS, issuee=issuer.aid)
        store = ObserverStore(tmp_path / "observer" / "observer.sqlite3")
        registrar = FakeRegistrar()
        observer = Observer(store=store, lockbox=box, registrar=registrar, recency=60)
        await observer.recover()
        registrar.calls.clear()
        yield box, issuer, issuance.regid, issuance, store, registrar, observer
        store.close()


async def _issued(world):
    """The world after a full batch 1 delivered the issuance: current, and gap-free."""
    box, issuer, regid, issuance, store, _, observer = world
    report = await observer.receive(_batch(observer, 1, [_head(regid, issuer.aid,
                                                               issuance.chain)], full=True),
                                    now=100.0)
    assert report == {"kept": [regid], "refused": {}}
    return report


async def test_a_full_first_batch_is_judged_and_kept(world):
    *_, regid, issuance, store, _, observer = world
    await _issued(world)
    assert store.held(regid) == issuance.chain
    assert store.sequence() == (1, 100.0, False)
    assert store.snapshot(regid) == (issuance.chain, 100.0, False)
    assert store.snapshot("EUnknown") is None


async def test_a_twenty_head_full_batch_gathers_one_kel_per_issuer(world, monkeypatch):
    box, issuer, _, _, store, _, observer = world
    schema = box.learn_schema(raw=SCHEMA_RAW)
    issued = [await issuer.issue(schema=schema, attributes=ATTRS) for _ in range(20)]
    gathered = []
    observe = verifying._observe

    async def counted(lockbox, aid, recency, timeout):
        gathered.append(aid)
        return await observe(lockbox, aid, recency, timeout)

    monkeypatch.setattr(verifying, "_observe", counted)
    report = await observer.receive(_batch(observer, 1, [
        _head(one.regid, issuer.aid, one.chain) for one in issued],
        full=True), now=100.0)
    assert len(report["kept"]) == 20
    assert gathered == [issuer.aid]


async def test_a_failed_kel_gather_is_also_reused_across_a_twenty_head_batch(
        world, passcode, tmp_path, monkeypatch, recovery):
    box, issuer, _, _, store, _, observer = world
    schema = box.learn_schema(raw=SCHEMA_RAW)
    issued = [await issuer.issue(schema=schema, attributes=ATTRS) for _ in range(20)]
    gathered = []
    observe = verifying._observe

    async def counted(lockbox, aid, recency, timeout):
        gathered.append(aid)
        return await observe(lockbox, aid, recency, timeout)

    monkeypatch.setattr(verifying, "_observe", counted)
    with produce.Lockbox.create(path=str(tmp_path / "twenty-lagging"), passcode=passcode,
                                timeout=8.0, recovery=recovery) as lagging:
        observer.lockbox = lagging
        report = await observer.receive(_batch(observer, 1, [
            _head(one.regid, issuer.aid, one.chain) for one in issued],
            full=True), now=100.0)
    observer.lockbox = box
    assert len(report["refused"]) == 20
    assert gathered == [issuer.aid]


async def test_kel_gather_cache_ends_with_its_batch(world, monkeypatch):
    box, issuer, regid, issuance, store, _, observer = world
    gathered = []
    observe = verifying._observe

    async def counted(lockbox, aid, recency, timeout):
        gathered.append(aid)
        return await observe(lockbox, aid, recency, timeout)

    monkeypatch.setattr(verifying, "_observe", counted)
    head = _head(regid, issuer.aid, issuance.chain)
    await observer.receive(_batch(observer, 1, [head], full=True), now=100.0)
    await observer.receive(_batch(observer, 2, [head]), now=101.0)
    assert gathered == [issuer.aid, issuer.aid]


async def test_judge_called_on_its_own_gathers_afresh_every_time(world, monkeypatch,
                                                                  raises_code):
    """Outside a batch or a retry tick nothing is shared, a failed gather included."""
    box, issuer, regid, issuance, store, _, observer = world
    gathered = []
    observe = verifying._observe
    fail = False

    async def counted(lockbox, aid, recency, timeout):
        gathered.append(aid)
        if fail:
            raise errors.MISSING_KEL(aid=aid)
        return await observe(lockbox, aid, recency, timeout)

    monkeypatch.setattr(verifying, "_observe", counted)
    assert await observer.judge(issuance.chain) == (regid, issuer.aid)
    assert await observer.judge(issuance.chain) == (regid, issuer.aid)
    fail = True
    with raises_code(errors.MISSING_KEL):
        await observer.judge(issuance.chain)
    assert gathered == [issuer.aid] * 3


async def test_kel_gather_repeats_if_one_batch_outlives_recency(world, monkeypatch):
    box, issuer, regid, issuance, store, _, observer = world
    observer.recency = 5
    elapsed = [0.0]
    monkeypatch.setattr(observing, "_monotonic", lambda: elapsed[0])
    gathered = []
    observe = verifying._observe
    judge = observer.judge
    calls = 0

    async def counted(lockbox, aid, recency, timeout):
        gathered.append(aid)
        return await observe(lockbox, aid, recency, timeout)

    async def delayed_second(chain):
        nonlocal calls
        calls += 1
        if calls == 2:
            elapsed[0] = 6.0
        return await judge(chain)

    monkeypatch.setattr(verifying, "_observe", counted)
    monkeypatch.setattr(observer, "judge", delayed_second)
    head = _head(regid, issuer.aid, issuance.chain)
    await observer.receive(_batch(observer, 1, [head, head], full=True), now=100.0)
    assert gathered == [issuer.aid, issuer.aid]


async def test_cached_kel_uses_the_evidence_age_and_refuses_a_stale_second_head(
        world, monkeypatch):
    box, issuer, first, issuance, store, _, observer = world
    second = await issuer.issue(schema=box.learn_schema(raw=SCHEMA_RAW), attributes=ATTRS)
    observer.recency = 5
    elapsed = [100.0]
    monkeypatch.setattr(observing, "_monotonic", lambda: elapsed[0])
    gathered = []
    judge = observer.judge

    async def observed(lockbox, aid, recency, timeout):
        gathered.append(aid)
        if len(gathered) == 2:
            raise errors.STALE_OBSERVATION(aid=aid, age=6.0, recency=recency)
        return verifying.Observation(aid=aid, age=4.0, silent=())

    async def delayed_second(chain):
        if chain == second.chain:
            elapsed[0] = 102.0
        return await judge(chain)

    monkeypatch.setattr(verifying, "_observe", observed)
    monkeypatch.setattr(observer, "judge", delayed_second)
    report = await observer.receive(_batch(observer, 1, [
        _head(first, issuer.aid, issuance.chain),
        _head(second.regid, issuer.aid, second.chain)], full=True), now=100.0)
    assert report["kept"] == [first]
    assert report["refused"] == {second.regid: errors.STALE_OBSERVATION.code}
    assert gathered == [issuer.aid, issuer.aid]


async def test_a_revocation_extends_the_head_and_a_late_older_chain_is_refused(world):
    box, issuer, regid, issuance, store, _, observer = world
    await _issued(world)
    revoked = await issuer.revoke(said=issuance.said)
    await observer.receive(_batch(observer, 2, [_head(regid, issuer.aid,
                                                      revoked.chain)]), now=105.0)
    assert store.snapshot(regid) == (revoked.chain, 105.0, False)
    late = await observer.receive(_batch(observer, 3, [_head(regid, issuer.aid,
                                                             issuance.chain)]), now=110.0)
    assert late["refused"] == {regid: "stale"}, "truncation never replaces a head"
    assert store.snapshot(regid) == (revoked.chain, 110.0, True), \
        "a refused head leaves the registry gapped until a verified one arrives"


async def test_the_regression_is_refused_after_a_restart_too(world, tmp_path):
    box, issuer, regid, issuance, store, registrar, observer = world
    revoked = await issuer.revoke(said=issuance.said)
    await observer.receive(_batch(observer, 1, [_head(regid, issuer.aid,
                                                      revoked.chain)], full=True), now=100.0)
    store.close()
    reopened = ObserverStore(tmp_path / "observer" / "observer.sqlite3")
    try:
        again = Observer(store=reopened, lockbox=box, registrar=registrar, recency=60)
        await again.recover()
        report = await again.receive(_batch(again, 1, [_head(regid, issuer.aid,
                                                             issuance.chain)], full=True),
                                     now=105.0)
        assert report["refused"] == {regid: "stale"}
        assert reopened.snapshot(regid) == (revoked.chain, 105.0, True)
    finally:
        reopened.close()


async def test_a_chain_that_does_not_verify_is_refused_and_nothing_is_kept(world):
    box, issuer, regid, issuance, store, _, observer = world
    other = await issuing.raw_registry(issuer)
    mixed = issuance.chain + other.raw
    report = await observer.receive(_batch(observer, 1, [_head(regid, issuer.aid,
                                                               mixed)], full=True), now=100.0)
    assert regid in report["refused"]
    assert report["refused"][regid].startswith("e.")
    assert store.held(regid) is None


async def test_a_head_whose_issuer_kel_is_unknown_is_refused(world, passcode, tmp_path, recovery):
    box, issuer, regid, issuance, store, registrar, observer = world
    with produce.Lockbox.create(path=str(tmp_path / "stranger"), passcode=passcode,
                                timeout=8.0, recovery=recovery) as stranger_box:
        observer.lockbox = stranger_box
        report = await observer.receive(_batch(observer, 1, [_head(
            regid, issuer.aid, issuance.chain)], full=True), now=100.0)
    assert report["refused"] == {regid: errors.MISSING_KEL.code}


async def test_retryable_head_verifies_after_kel_catches_up_without_another_batch(
        world, passcode, tmp_path, recovery):
    box, issuer, regid, issuance, store, _, observer = world
    with produce.Lockbox.create(path=str(tmp_path / "stranger-retry"), passcode=passcode,
                                timeout=8.0, recovery=recovery) as stranger_box:
        observer.lockbox = stranger_box
        report = await observer.receive(_batch(observer, 1, [_head(
            regid, issuer.aid, issuance.chain)], full=True), now=100.0)
        assert report["refused"] == {regid: errors.MISSING_KEL.code}
        assert store.snapshot(regid) is None
        await observer.retry(now=100.5)
        assert store.snapshot(regid) is None, "backoff defers another KEL gather"
        await observer.retry(now=101.0)
        assert store.snapshot(regid) is None, "a second refusal keeps the gap"
    observer.lockbox = box
    await observer.retry(now=102.0)
    assert store.snapshot(regid) is None, "the second backoff has not elapsed"
    await observer.retry(now=103.0)
    assert store.snapshot(regid) == (issuance.chain, 100.0, False)
    assert store.sequence() == (1, 100.0, False), "no Registrar publication was needed"


async def test_permanent_refusal_is_not_retried_on_later_ticks(world, monkeypatch):
    box, issuer, regid, issuance, store, _, observer = world
    other = await issuing.raw_registry(issuer)
    mixed = issuance.chain + other.raw
    report = await observer.receive(_batch(observer, 1, [_head(
        regid, issuer.aid, mixed)], full=True), now=100.0)
    assert regid in report["refused"]

    async def forbidden(chain):
        raise AssertionError("a permanently refused head must not be retried")

    monkeypatch.setattr(observer, "judge", forbidden)
    await observer.retry(now=1000.0)
    assert store.snapshot(regid) is None


async def test_a_later_publication_supersedes_a_retryable_head(world, passcode, tmp_path,
                                                                monkeypatch, recovery):
    box, issuer, regid, issuance, store, _, observer = world
    with produce.Lockbox.create(path=str(tmp_path / "stranger-supersede"), passcode=passcode,
                                timeout=8.0, recovery=recovery) as stranger_box:
        observer.lockbox = stranger_box
        await observer.receive(_batch(observer, 1, [_head(
            regid, issuer.aid, issuance.chain)], full=True), now=100.0)
    observer.lockbox = box
    await observer.receive(_batch(observer, 2, [_head(
        regid, issuer.aid, issuance.chain)]), now=101.0)
    assert store.snapshot(regid) == (issuance.chain, 101.0, False)

    async def forbidden(chain):
        raise AssertionError("the older pending head was superseded")

    monkeypatch.setattr(observer, "judge", forbidden)
    await observer.retry(now=1000.0)


async def _lagging_heads(world, passcode, tmp_path, *, count=1, recovery):
    box, issuer, regid, issuance, store, _, observer = world
    heads = [(regid, issuance.chain)]
    if count == 2:
        second = await issuer.issue(schema=box.learn_schema(raw=SCHEMA_RAW),
                                    attributes=ATTRS, issuee=issuer.aid)
        heads.append((second.regid, second.chain))
    with produce.Lockbox.create(path=str(tmp_path / "retry-lagging"), passcode=passcode,
                                timeout=8.0, recovery=recovery) as lagging:
        observer.lockbox = lagging
        await observer.receive(_batch(observer, 1, [
            _head(regid, issuer.aid, chain) for regid, chain in heads], full=True), now=100.0)
    observer.lockbox = box
    return heads


async def test_a_retry_tick_judges_multiple_due_heads_but_only_its_work_limit(
        world, passcode, tmp_path, monkeypatch, recovery):
    *_, store, _, observer = world
    heads = await _lagging_heads(world, passcode, tmp_path, count=2, recovery=recovery)
    monkeypatch.setattr(observing, "RETRY_TICK_LIMIT", 1)
    await observer.retry(now=101.0)
    assert store.snapshot(heads[0][0])[2] is False
    assert store.snapshot(heads[1][0]) is None
    monkeypatch.setattr(observing, "RETRY_TICK_LIMIT", 8)
    await observer.retry(now=101.0)
    assert store.snapshot(heads[1][0])[2] is False


@pytest.mark.parametrize("name", ["E" + "x" * 128, "E/../x", ""])
async def test_a_head_under_a_name_no_registry_has_is_never_retained(
        world, monkeypatch, name):
    """codex's hostile pass on this land: such a name can never match its chain, so keeping it
    would only let the Registrar store names of any size."""
    box, issuer, regid, issuance, store, _, observer = world

    async def stale(chain):
        raise errors.MISSING_KEL(aid=issuer.aid)

    monkeypatch.setattr(observer, "judge", stale)
    report = await observer.receive(_batch(observer, 1, [
        _head(name, issuer.aid, issuance.chain)], full=True), now=100.0)
    assert name in report["refused"]
    assert store.retained() == {}
    assert store.sequence()[2] is False, "nothing was forgotten, so nothing resubscribes"


async def test_a_retry_tick_gathers_one_kel_per_issuer_for_all_its_heads(
        world, passcode, tmp_path, monkeypatch, recovery):
    """@3prxc795: a stale issuer with many refused heads costs one gather a tick, not one per
    head, and the next tick gathers afresh."""
    *_, store, _, observer = world
    heads = await _lagging_heads(world, passcode, tmp_path, count=2, recovery=recovery)
    gathered = []

    async def stale(lockbox, aid, recency, timeout):
        gathered.append(aid)
        raise errors.MISSING_KEL(aid=aid)

    monkeypatch.setattr(verifying, "_observe", stale)
    await observer.retry(now=101.0)
    assert len(gathered) == 1
    assert {regid for regid, _ in heads} == set(store.retained())
    await observer.retry(now=1000.0)
    assert len(gathered) == 2
    assert all(attempts == 2 for _, attempts in store.retained().values())


async def test_one_retry_tick_can_clear_two_independent_registry_gaps(
        world, passcode, tmp_path, recovery):
    *_, store, _, observer = world
    heads = await _lagging_heads(world, passcode, tmp_path, count=2, recovery=recovery)
    await observer.retry(now=101.0)
    assert all(store.snapshot(regid)[2] is False for regid, _ in heads)


async def test_a_head_past_the_retry_count_cap_resubscribes_rather_than_being_forgotten(
        world, passcode, tmp_path, monkeypatch, recovery):
    """@3prxc795: a refused head that cannot be kept would leave its registry gapped for good,
    so the Observer opens the subscription's gap and the next full batch 1 delivers it again."""
    *_, store, registrar, observer = world
    monkeypatch.setattr(observing, "MAX_PENDING_HEADS", 1)
    heads = await _lagging_heads(world, passcode, tmp_path, count=2, recovery=recovery)
    assert list(store.retained()) == [heads[0][0]]
    assert store.sequence()[2] is True
    assert await observer.resync() == "resubscribed"
    assert registrar.calls == ["unsubscribe", "subscribe"]
    assert store.retained() == {}, "the new subscription's batch 1 repeats every head"


async def test_a_head_past_the_retry_byte_cap_resubscribes_rather_than_being_forgotten(
        world, passcode, tmp_path, monkeypatch, recovery):
    *_, store, _, observer = world
    monkeypatch.setattr(observing, "MAX_PENDING_BYTES", 1)
    (head,) = await _lagging_heads(world, passcode, tmp_path, recovery=recovery)
    assert store.retained() == {}
    assert store.snapshot(head[0]) is None
    assert store.sequence()[2] is True


async def test_a_retry_that_turns_permanent_stays_gapped(world, passcode, tmp_path,
                                                         monkeypatch, recovery):
    *_, store, _, observer = world
    (head,) = await _lagging_heads(world, passcode, tmp_path, recovery=recovery)

    async def permanent(chain):
        raise errors.BATCH_MALFORMED()

    monkeypatch.setattr(observer, "judge", permanent)
    await observer.retry(now=101.0)
    assert store.retained() == {}
    assert store.snapshot(head[0]) is None


async def test_a_retry_that_reveals_a_wrong_registry_name_stays_gapped(
        world, passcode, tmp_path, recovery):
    box, issuer, regid, issuance, store, _, observer = world
    with produce.Lockbox.create(path=str(tmp_path / "wrong-name-lagging"), passcode=passcode,
                                timeout=8.0, recovery=recovery) as lagging:
        observer.lockbox = lagging
        await observer.receive(_batch(observer, 1, [_head(
            "EOther", issuer.aid, issuance.chain)], full=True), now=100.0)
    observer.lockbox = box
    await observer.retry(now=101.0)
    assert store.snapshot("EOther") is None
    assert store.snapshot(regid) is None


@pytest.mark.parametrize("refused", [False, True])
async def test_a_retry_in_flight_cannot_restore_a_head_superseded_by_a_new_batch(
        world, passcode, tmp_path, monkeypatch, refused, recovery):
    box, issuer, regid, issuance, store, _, observer = world
    await _lagging_heads(world, passcode, tmp_path, recovery=recovery)
    started, release = asyncio.Event(), asyncio.Event()
    calls = 0

    async def judged(chain):
        nonlocal calls
        calls += 1
        if calls == 1:
            started.set()
            await release.wait()
            if refused:
                raise errors.MISSING_KEL(aid=issuer.aid)
        return regid, issuer.aid

    monkeypatch.setattr(observer, "judge", judged)
    in_flight = asyncio.create_task(observer.retry(now=101.0))
    await started.wait()
    await observer.receive(_batch(observer, 2, [_head(
        regid, issuer.aid, issuance.chain)]), now=102.0)
    release.set()
    await in_flight
    assert store.snapshot(regid) == (issuance.chain, 102.0, False)
    assert store.retained() == {}


async def test_a_queued_head_prevents_a_retry_even_if_a_pending_entry_survived(
        world, passcode, tmp_path, monkeypatch, recovery):
    box, issuer, regid, issuance, store, _, observer = world
    await _lagging_heads(world, passcode, tmp_path, recovery=recovery)
    monkeypatch.setattr(observer, "_start_drain", lambda: None)
    await observer.enqueue(_batch(observer, 2, [_head(
        regid, issuer.aid, issuance.chain)]), now=102.0, size=100)
    assert store.retained() == {}, "a queued successor supersedes the retained head"
    assert store.retain({regid: issuance.chain}, due=101.0, max_heads=1, max_bytes=1 << 20)

    async def forbidden(chain):
        raise AssertionError("a queued successor must take precedence over a retry")

    monkeypatch.setattr(observer, "judge", forbidden)
    await observer.retry(now=101.0)
    assert store.retained() == {regid: (101.0, 0)}


async def test_retry_commit_aborts_if_the_subscription_gaps_during_judgment(
        world, passcode, tmp_path, monkeypatch, recovery):
    box, issuer, regid, issuance, store, _, observer = world
    await _lagging_heads(world, passcode, tmp_path, recovery=recovery)
    started, release = asyncio.Event(), asyncio.Event()
    judge = observer.judge

    async def slow(chain):
        started.set()
        await release.wait()
        return await judge(chain)

    monkeypatch.setattr(observer, "judge", slow)
    in_flight = asyncio.create_task(observer.retry(now=101.0))
    try:
        await started.wait()
        store.open_gap()
    finally:
        release.set()
    await in_flight
    assert store.snapshot(regid) is None
    assert store.retained()[regid][0] > 101.0


async def test_a_revocation_refused_once_behind_a_busy_retry_queue_still_reaches_the_verifier(
        served, monkeypatch, raises_code):
    """keri-bench tick 52qg (@3prxc795): a revocation head refused for a retryable reason, while
    sixty-four other refused heads already wait, and never followed by another head, must still
    be judged again and reach the verifier. It used to be dropped, and its registry stayed gapped
    for good."""
    server, key, world = served
    box, issuer, regid, issuance, store, _, observer = world
    await _issued(world)
    revoked = await issuer.revoke(said=issuance.said)
    judge = observer.judge
    kel_stale = True

    async def stale(chain):
        if chain.startswith(b"busy") or (kel_stale and chain == revoked.chain):
            raise errors.MISSING_KEL(aid=issuer.aid)
        return await judge(chain)

    monkeypatch.setattr(observer, "judge", stale)
    busy = [_head(f"EBusy{n:04d}", issuer.aid, b"busy%d" % n) for n in range(64)]
    report = await observer.receive(_batch(observer, 2, [
        *busy, _head(regid, issuer.aid, revoked.chain)]), now=105.0)
    assert regid in report["refused"]
    with raises_code(errors.OBSERVER_GAP):
        await box.verify_current_acdc(acdc=issuance.acdc, source=_source(server, store),
                                      freshness=3600, recency=60, now=lambda: 106.0)
    kel_stale = False
    for tick in range(1, 40):
        await observer.retry(now=105.0 + 60.0 * tick)
    assert store.snapshot(regid) == (revoked.chain, 105.0, False)
    with raises_code(errors.ACDC_REVOKED):
        await box.verify_current_acdc(acdc=issuance.acdc, source=_source(server, store),
                                      freshness=3600, recency=60, now=lambda: 106.0,
                                      blinders=issuing.disclosures(issuer, issuance.said))


async def test_a_chain_sent_under_another_registrys_name_is_refused(world):
    box, issuer, regid, issuance, store, _, observer = world
    report = await observer.receive(_batch(observer, 1, [_head("EOther", issuer.aid,
                                                               issuance.chain)], full=True),
                                    now=100.0)
    assert report == {"kept": [], "refused": {"EOther": errors.BATCH_MALFORMED.code}}
    assert store.held(regid) is None


# --- freshness is per registry (Codex on heti#21, finding 1) ----------------------------------

@pytest.mark.parametrize("failure", ["unknown KEL", "unanchored chain"])
async def test_a_revocation_head_that_fails_verification_never_leaves_the_issuance_current(
        world, served, passcode, tmp_path, raises_code, failure, recovery):
    """The batch still arrives in order and on time; what it says about this registry could not
    be verified, so the issuance it would have replaced is not reported as current."""
    box, issuer, regid, issuance, store, _, observer = world
    server, key, _ = served
    await _issued(world)
    revoked = await issuer.revoke(said=issuance.said)
    if failure == "unknown KEL":
        stranger = produce.Lockbox.create(path=str(tmp_path / "stranger"), passcode=passcode,
                                          timeout=8.0, recovery=recovery)
        observer.lockbox, chain = stranger, revoked.chain
    else:
        other = await issuing.raw_registry(issuer)
        stranger, chain = None, revoked.chain + other.raw
    try:
        report = await observer.receive(_batch(observer, 2, [_head(regid, issuer.aid,
                                                                   chain)]), now=105.0)
    finally:
        observer.lockbox = box
        if stranger is not None:
            stranger.close()
    assert regid in report["refused"]
    assert store.sequence()[2] is False, "the subscription itself is in order"
    with raises_code(errors.OBSERVER_GAP):
        await box.verify_current_acdc(acdc=issuance.acdc, source=_source(server, store),
                                      freshness=3600, recency=60, now=lambda: 106.0)


async def test_a_full_batch_that_omits_a_registry_leaves_it_gapped(world):
    box, issuer, regid, issuance, store, registrar, observer = world
    await _issued(world)
    await observer.recover()
    report = await observer.receive(_batch(observer, 1, full=True), now=120.0)
    assert report == {"kept": [], "refused": {}}
    assert store.sequence() == (1, 120.0, False), "the subscription's own gap closes"
    assert store.snapshot(regid) == (issuance.chain, 120.0, True), \
        "an empty full batch says nothing current about a registry it left out"


async def test_a_later_verified_head_ungaps_its_registry(world):
    box, issuer, regid, issuance, store, _, observer = world
    await _issued(world)
    await observer.receive(_batch(observer, 2, [_head(regid, issuer.aid,
                                                      issuance.chain[:-8])]), now=105.0)
    assert store.snapshot(regid)[2] is True
    revoked = await issuer.revoke(said=issuance.said)
    await observer.receive(_batch(observer, 3, [_head(regid, issuer.aid,
                                                      revoked.chain)]), now=110.0)
    assert store.snapshot(regid) == (revoked.chain, 110.0, False)


# --- order, gaps and recovery ------------------------------------------------------------------

async def test_a_gap_resubscribes_under_a_new_nonce_and_closes_on_its_full_batch(world):
    box, issuer, regid, issuance, store, registrar, observer = world
    await _issued(world)
    before = store.subscription()
    assert await observer.receive(_batch(observer, 3), now=110.0) == {"gap": True}
    assert registrar.calls == ["unsubscribe", "subscribe"]
    assert store.subscription() == registrar.nonce != before
    assert store.sequence()[0] == 0, "a new subscription starts again at 1"
    assert store.snapshot(regid)[2] is True
    await observer.receive(_batch(observer, 1, [_head(regid, issuer.aid,
                                                      issuance.chain)], full=True), now=120.0)
    assert store.snapshot(regid) == (issuance.chain, 120.0, False)


async def test_a_registrar_down_during_recovery_leaves_the_gap_open_and_says_so(world):
    *_, store, _, observer = world
    observer.registrar = DownRegistrar()
    report = await observer.receive(_batch(observer, 2), now=100.0)
    assert report == {"gap": True, "recovering": errors.REGISTRAR_UNAVAILABLE.code}
    assert store.sequence()[2] is True


async def test_resync_asks_again_only_while_a_gap_is_open(world):
    box, issuer, regid, issuance, store, registrar, observer = world
    assert await observer.resync() == "resubscribed"
    assert registrar.calls == ["unsubscribe", "subscribe"]
    await observer.receive(_batch(observer, 1, full=True), now=100.0)
    assert await observer.resync() is None
    assert registrar.calls == ["unsubscribe", "subscribe"]
    observer.registrar = DownRegistrar()
    store.open_gap()
    assert await observer.resync() == errors.REGISTRAR_UNAVAILABLE.code


async def test_a_first_batch_that_is_not_full_does_not_close_the_gap(world):
    *_, store, registrar, observer = world
    await observer.receive(_batch(observer, 1, full=False), now=100.0)
    assert store.sequence()[2] is True
    assert registrar.calls == ["unsubscribe", "subscribe"]


async def test_a_replayed_older_batch_is_ignored_without_opening_a_gap(world):
    *_, store, registrar, observer = world
    await observer.receive(_batch(observer, 1, full=True), now=100.0)
    await observer.receive(_batch(observer, 2), now=105.0)
    assert await observer.receive(_batch(observer, 2), now=106.0) == {"ignored": "old"}
    assert store.sequence() == (2, 105.0, False)
    assert registrar.calls == []


# --- batches are bound to one subscription (Codex on heti#21, finding 2) ----------------------

async def test_a_batch_of_another_subscription_is_ignored(world):
    *_, store, registrar, observer = world
    report = await observer.receive(_batch(observer, 1, full=True, nonce="someone-else-00000"),
                                    now=100.0)
    assert report == {"ignored": "foreign"}
    assert store.sequence() == (0, None, True)
    assert registrar.calls == [], "a stranger's batch does not make the Observer resubscribe"


async def test_a_captured_batch_1_replayed_across_a_restart_is_refused(world, tmp_path):
    """Before this, an earlier subscription's full batch 1, still inside its signature's age,
    closed the restart gap with the issuance head and hid the revocation that followed."""
    box, issuer, regid, issuance, store, registrar, observer = world
    captured = _batch(observer, 1, [_head(regid, issuer.aid, issuance.chain)],
                      full=True)
    await observer.receive(captured, now=100.0)
    await issuer.revoke(said=issuance.said)
    store.close()
    reopened = ObserverStore(tmp_path / "observer" / "observer.sqlite3")
    try:
        again = Observer(store=reopened, lockbox=box, registrar=registrar, recency=60)
        await again.recover()
        assert await again.receive(captured, now=105.0) == {"ignored": "foreign"}
        assert reopened.sequence()[2] is True
        assert reopened.snapshot(regid)[2] is True
    finally:
        reopened.close()


async def test_a_batch_whose_subscription_is_replaced_mid_judgment_is_discarded(world):
    """Codex on heti#21: the nonce was checked before the heads were judged and not again when
    the batch was applied, so a recovery during judgment let the old batch 1 close the new gap."""
    box, issuer, regid, issuance, store, registrar, observer = world
    old = _batch(observer, 1, [_head(regid, issuer.aid, issuance.chain)], full=True)
    judging, release = asyncio.Event(), asyncio.Event()
    judge = observer.judge

    async def held_open(chain):
        judging.set()
        await release.wait()
        return await judge(chain)

    observer.judge = held_open
    receiving = asyncio.create_task(observer.receive(old, now=100.0))
    await judging.wait()
    await observer.recover()
    release.set()
    assert await receiving == {"ignored": "superseded"}
    assert store.sequence() == (0, None, True), "the new subscription's gap stays open"
    assert store.held(regid) is None, "nothing from the discarded batch is kept"


async def test_a_batch_overtaken_by_its_successor_mid_judgment_is_discarded(world):
    box, issuer, regid, issuance, store, registrar, observer = world
    await observer.receive(_batch(observer, 1, full=True), now=100.0)
    judging, release = asyncio.Event(), asyncio.Event()
    judge = observer.judge

    async def held_open(chain):
        judging.set()
        await release.wait()
        return await judge(chain)

    observer.judge = held_open
    slow = asyncio.create_task(observer.receive(_batch(observer, 2, [_head(
        regid, issuer.aid, issuance.chain)]), now=105.0))
    await judging.wait()
    observer.judge = judge
    await observer.receive(_batch(observer, 2), now=106.0)
    release.set()
    assert await slow == {"ignored": "superseded"}
    assert store.sequence() == (2, 106.0, False)


async def test_the_observer_with_no_subscription_takes_no_batch(tmp_path, home, passcode, recovery):
    store = ObserverStore(tmp_path / "fresh.sqlite3")
    try:
        with produce.Lockbox.create(path=home, passcode=passcode, timeout=8.0, recovery=recovery) as box:
            observer = Observer(store=store, lockbox=box, registrar=FakeRegistrar(), recency=60)
            batch = _batch(observer, 1, full=True, nonce="guessed-nonce-0000")
            assert await observer.receive(batch, now=1.0) == {"ignored": "foreign"}
    finally:
        store.close()


async def test_the_store_holds_no_credential_body_and_no_holder(world, tmp_path):
    """What the Observer holds is the registry: an inception and blinded updates, each of which
    hides the credential's SAID and state behind a blinder the Observer is never shown. The
    credential's body, its attribute values, its SAID and the holder's AID are none of them in
    the store (@0yw7j8jp)."""
    box, issuer, _, _, store, _, observer = world
    holder = await box.mint(**NONE)
    schema = box.learn_schema(raw=SCHEMA_RAW)
    issuance = await issuer.issue(schema=schema, attributes=ATTRS, issuee=holder.aid)
    await observer.receive(_batch(observer, 1, [_head(issuance.regid, issuer.aid,
                                                      issuance.chain)], full=True), now=100.0)
    raw = b"".join(path.read_bytes() for path in (tmp_path / "observer").iterdir()
                   if path.is_file())
    assert store.held(issuance.regid) == issuance.chain
    assert holder.aid.encode() not in raw, "the holder's AID is not in the store"
    for value in ATTRS.values():
        assert str(value).encode() not in raw, "no attribute value is in the store"
    assert issuance.acdc not in raw, "the credential itself is not in the store"


# --- the HTTP surface: a signed batch in, a signed registry read out --------------------------

@pytest.fixture
async def served(world):
    box, issuer, regid, issuance, store, registrar, observer = world
    key = fiki.Key.generate()
    server = ObserverServer(observer=observer, registrar_aid=key.aid, host="127.0.0.1", port=0,
                            max_age=60)
    server.start()
    try:
        yield server, key, world
    finally:
        server.stop()


def _source(server, store):
    return RegistrySource(server.url, aid=store.key().aid)


async def _post_batch(server, key, batch, *, sign=True, raw=None, wait=True, created=None):
    body = raw if raw is not None else json.dumps(batch).encode()
    headers = fiki.sign_request(key=key, method="POST", url=server.callback, body=body,
                                created=created) if sign else {}
    async with httpx.AsyncClient(timeout=10) as client:
        answer = await client.post(server.callback, content=body,
                                   headers={**headers, "Content-Type": "application/json"})
    if wait and answer.status_code == 204:
        await server.observer.wait_idle()
    return answer


async def test_callback_queues_a_later_batch_while_its_predecessor_is_being_judged(
        served, monkeypatch):
    server, key, (box, issuer, regid, issuance, store, registrar, observer) = served
    started, release = asyncio.Event(), asyncio.Event()
    judge = observer.judge
    calls = 0

    async def slow(chain):
        nonlocal calls
        calls += 1
        if calls == 1:
            started.set()
            await release.wait()
        return await judge(chain)

    monkeypatch.setattr(observer, "judge", slow)
    first = _batch(observer, 1, [_head(regid, issuer.aid, issuance.chain)], full=True)
    second = _batch(observer, 2, [_head(regid, issuer.aid, issuance.chain)])
    try:
        assert (await asyncio.wait_for(_post_batch(server, key, first, wait=False), 1)).status_code == 204
        await started.wait()
        assert (await asyncio.wait_for(_post_batch(server, key, second, wait=False), 1)).status_code == 204
    finally:
        release.set()
    await observer.wait_idle()
    assert store.sequence() == (2, store.sequence()[1], False)
    assert store.snapshot(regid)[2] is False
    assert registrar.calls == []


async def test_an_acknowledged_but_unjudged_head_cannot_make_an_old_head_fresh(
        served, monkeypatch):
    server, key, (box, issuer, regid, issuance, store, _, observer) = served
    await _issued((box, issuer, regid, issuance, store, None, observer))
    revoked = await issuer.revoke(said=issuance.said)
    started, release = asyncio.Event(), asyncio.Event()
    judge = observer.judge

    async def slow(chain):
        started.set()
        await release.wait()
        return await judge(chain)

    monkeypatch.setattr(observer, "judge", slow)
    try:
        assert (await asyncio.wait_for(_post_batch(server, key, _batch(observer, 2, [
            _head(regid, issuer.aid, revoked.chain)]), wait=False), 1)).status_code == 204
        await started.wait()
        assert store.snapshot(regid)[2] is True
    finally:
        release.set()
    await observer.wait_idle()
    assert store.snapshot(regid)[0] == revoked.chain
    assert store.snapshot(regid)[2] is False


async def test_an_older_retry_cannot_ungap_a_newer_queued_head(
        served, passcode, tmp_path, monkeypatch, recovery):
    server, key, (box, issuer, regid, issuance, store, _, observer) = served
    await _lagging_heads((box, issuer, regid, issuance, store, None, observer),
                         passcode, tmp_path, recovery=recovery)
    started, release = asyncio.Event(), asyncio.Event()
    judge = observer.judge
    calls = 0

    async def slow_first(chain):
        nonlocal calls
        calls += 1
        if calls == 1:
            started.set()
            await release.wait()
        return await judge(chain)

    monkeypatch.setattr(observer, "judge", slow_first)
    try:
        assert (await _post_batch(server, key, _batch(observer, 2, [
            _head(regid, issuer.aid, issuance.chain)]), wait=False)).status_code == 204
        await started.wait()
        await observer.retry(now=101.0)
        assert store.snapshot(regid) is None
    finally:
        release.set()
    await observer.wait_idle()
    assert store.snapshot(regid)[2] is False


async def test_an_older_refusal_is_not_requeued_after_a_newer_head_was_accepted(
        world, monkeypatch):
    box, issuer, regid, issuance, store, _, observer = world
    second_started, release = asyncio.Event(), asyncio.Event()
    judge = observer.judge
    calls = 0

    async def first_lags(chain):
        nonlocal calls
        calls += 1
        if calls == 1:
            raise errors.MISSING_KEL(aid=issuer.aid)
        second_started.set()
        await release.wait()
        return await judge(chain)

    monkeypatch.setattr(observer, "judge", first_lags)
    head = _head(regid, issuer.aid, issuance.chain)
    try:
        await observer.enqueue(_batch(observer, 1, [head], full=True), now=100.0, size=100)
        await observer.enqueue(_batch(observer, 2, [head]), now=101.0, size=100)
        await second_started.wait()
        assert regid not in store.retained()
    finally:
        release.set()
    await observer.wait_idle()


async def test_an_in_flight_retry_cannot_clear_a_newer_revocation_gap(
        served, passcode, tmp_path, monkeypatch, raises_code, recovery):
    server, key, (box, issuer, regid, issuance, store, _, observer) = served
    await _issued((box, issuer, regid, issuance, store, None, observer))
    with produce.Lockbox.create(path=str(tmp_path / "retry-race-lagging"), passcode=passcode,
                                timeout=8.0, recovery=recovery) as lagging:
        observer.lockbox = lagging
        await observer.receive(_batch(observer, 2, [_head(
            regid, issuer.aid, issuance.chain)]), now=101.0)
    observer.lockbox = box
    revoked = await issuer.revoke(said=issuance.said)
    retry_started, queue_started = asyncio.Event(), asyncio.Event()
    release_retry, release_queue = asyncio.Event(), asyncio.Event()
    judge = observer.judge
    calls = 0

    async def held(chain):
        nonlocal calls
        calls += 1
        if calls == 1:
            retry_started.set()
            await release_retry.wait()
        elif calls == 2:
            queue_started.set()
            await release_queue.wait()
        return await judge(chain)

    monkeypatch.setattr(observer, "judge", held)
    retrying = asyncio.create_task(observer.retry(now=102.0))
    try:
        await retry_started.wait()
        answer = await _post_batch(server, key, _batch(observer, 3, [_head(
            regid, issuer.aid, revoked.chain)]), wait=False)
        assert answer.status_code == 204
        await queue_started.wait()
        release_retry.set()
        await retrying
        assert store.snapshot(regid)[2] is True
        with raises_code(errors.OBSERVER_GAP):
            await box.verify_current_acdc(acdc=issuance.acdc, source=_source(server, store),
                                          freshness=3600, recency=60, now=lambda: 103.0)
    finally:
        release_retry.set()
        release_queue.set()
    await observer.wait_idle()
    assert store.snapshot(regid)[0] == revoked.chain


async def test_the_first_queued_head_cannot_ungap_a_second_still_being_judged(
        served, monkeypatch):
    server, key, (box, issuer, regid, issuance, store, _, observer) = served
    first_started, second_started = asyncio.Event(), asyncio.Event()
    first_release, second_release = asyncio.Event(), asyncio.Event()
    judge = observer.judge
    calls = 0

    async def staged(chain):
        nonlocal calls
        calls += 1
        if calls == 1:
            first_started.set()
            await first_release.wait()
        if calls == 2:
            second_started.set()
            await second_release.wait()
        return await judge(chain)

    monkeypatch.setattr(observer, "judge", staged)
    try:
        assert (await _post_batch(server, key, _batch(observer, 1, [
            _head(regid, issuer.aid, issuance.chain)], full=True),
            wait=False)).status_code == 204
        await first_started.wait()
        assert (await _post_batch(server, key, _batch(observer, 2, [
            _head(regid, issuer.aid, issuance.chain)]),
            wait=False)).status_code == 204
        first_release.set()
        await second_started.wait()
        held, _, gap = store.snapshot(regid)
        assert (held, gap) == (issuance.chain, True)
    finally:
        first_release.set()
        second_release.set()
    await observer.wait_idle()
    assert store.snapshot(regid)[2] is False


async def test_an_out_of_order_batch_waits_for_its_predecessor_without_a_gap(
        world, monkeypatch):
    box, issuer, regid, issuance, store, registrar, observer = world
    monkeypatch.setattr(observing, "GAP_GRACE", 0.05)
    nonce = store.subscription()
    second = _batch(observer, 2, [_head(regid, issuer.aid, issuance.chain)])
    first = _batch(observer, 1, full=True)
    assert await observer.enqueue(second, now=102.0, size=100) == {"queued": 2}
    await observer.wait_idle()
    assert store.sequence() == (0, None, True)
    assert await observer.enqueue(first, now=101.0, size=100) == {"queued": 1}
    await observer.wait_idle()
    await asyncio.sleep(0.06)
    assert store.subscription() == nonce
    assert store.sequence() == (2, 102.0, False)
    assert store.snapshot(regid)[2] is False


async def test_missing_number_gaps_even_an_untouched_registry_during_grace(
        served, monkeypatch, raises_code):
    server, key, (box, issuer, regid, issuance, store, _, observer) = served
    await _issued((box, issuer, regid, issuance, store, None, observer))
    monkeypatch.setattr(observing, "GAP_GRACE", 1.0)
    nonce = store.subscription()
    assert await observer.enqueue(_batch(observer, 3), now=103.0, size=100) == {"queued": 3}
    await observer.wait_idle()
    assert store.snapshot(regid)[2] is True
    with raises_code(errors.OBSERVER_GAP):
        await box.verify_current_acdc(acdc=issuance.acdc, source=_source(server, store),
                                      freshness=3600, recency=60, now=lambda: 103.0)
    assert await observer.enqueue(_batch(observer, 2), now=102.0, size=100) == {"queued": 2}
    await observer.wait_idle()
    assert store.subscription() == nonce
    assert store.snapshot(regid)[2] is False


async def test_a_truly_missing_batch_number_resubscribes_after_a_short_wait(
        world, monkeypatch):
    box, issuer, regid, issuance, store, registrar, observer = world
    monkeypatch.setattr(observing, "GAP_GRACE", 0.02)
    nonce = store.subscription()
    assert await observer.enqueue(_batch(observer, 2), now=102.0, size=100) == {"queued": 2}
    await observer.wait_idle()
    await asyncio.sleep(0.06)
    assert store.subscription() != nonce
    assert store.sequence() == (0, None, True)
    assert observer._queued == {}
    assert registrar.calls == ["unsubscribe", "subscribe"]


async def test_one_missing_number_has_one_timer_even_if_more_later_batches_arrive(
        world, monkeypatch):
    box, issuer, regid, issuance, store, registrar, observer = world
    monkeypatch.setattr(observing, "GAP_GRACE", 0.05)
    await observer.enqueue(_batch(observer, 2), now=102.0, size=100)
    await observer.wait_idle()
    timer = observer._missing_task
    await observer.enqueue(_batch(observer, 3), now=103.0, size=100)
    await observer.wait_idle()
    assert observer._missing_task is timer
    await asyncio.sleep(0.06)
    assert store.sequence()[2] is True
    assert registrar.calls == ["unsubscribe", "subscribe"]


async def test_recovery_cancels_a_missing_number_timer(world, monkeypatch):
    box, issuer, regid, issuance, store, registrar, observer = world
    monkeypatch.setattr(observing, "GAP_GRACE", 1.0)
    await observer.enqueue(_batch(observer, 2), now=102.0, size=100)
    await observer.wait_idle()
    timer = observer._missing_task
    assert timer is not None and not timer.done()
    await observer.recover()
    await asyncio.sleep(0)
    assert timer.cancelled()
    assert observer._queued == {}


async def test_a_stale_missing_number_timer_cannot_recover_a_new_subscription(world,
                                                                              monkeypatch):
    box, issuer, regid, issuance, store, registrar, observer = world
    monkeypatch.setattr(observing, "GAP_GRACE", 0.0)
    old = store.subscription()
    await observer.recover()
    registrar.calls.clear()
    await observer._missing_after(1, old)
    assert registrar.calls == []
    assert store.sequence() == (0, None, True)


async def test_a_queued_full_first_batch_is_not_resubscribed_mid_judgment(
        world, monkeypatch):
    box, issuer, regid, issuance, store, registrar, observer = world
    started, release = asyncio.Event(), asyncio.Event()
    judge = observer.judge

    async def slow(chain):
        started.set()
        await release.wait()
        return await judge(chain)

    monkeypatch.setattr(observer, "judge", slow)
    try:
        assert await observer.enqueue(_batch(observer, 1, [_head(
            regid, issuer.aid, issuance.chain)], full=True),
            now=100.0, size=100) == {"queued": 1}
        await started.wait()
        assert await observer.resync() is None
        assert registrar.calls == []
        assert store.sequence()[2] is True
    finally:
        release.set()
    await observer.wait_idle()
    assert store.sequence()[2] is False


async def test_a_later_full_batch_keeps_all_prior_heads_gapped_until_it_is_judged(
        world, monkeypatch):
    box, issuer, regid, issuance, store, registrar, observer = world
    started, release = asyncio.Event(), asyncio.Event()
    receive = observer.receive

    async def staged(batch, *, now, queued=False):
        if batch["number"] == 2:
            started.set()
            await release.wait()
        return await receive(batch, now=now, queued=queued)

    monkeypatch.setattr(observer, "receive", staged)
    first = _batch(observer, 1, [_head(regid, issuer.aid, issuance.chain)], full=True)
    second = _batch(observer, 2, full=True)
    try:
        await observer.enqueue(first, now=100.0, size=100)
        await observer.enqueue(second, now=101.0, size=100)
        await started.wait()
        assert store.snapshot(regid) == (issuance.chain, 100.0, True)
    finally:
        release.set()
    await observer.wait_idle()
    assert store.snapshot(regid)[2] is True


async def test_a_queued_batch_judgment_timeout_resubscribes_and_stays_gapped(
        world, monkeypatch):
    box, issuer, regid, issuance, store, registrar, observer = world
    monkeypatch.setattr(observing, "BATCH_JUDGE_TIMEOUT", 0.01)
    nonce = store.subscription()

    async def never(chain):
        await asyncio.Event().wait()

    monkeypatch.setattr(observer, "judge", never)
    assert await observer.enqueue(_batch(observer, 1, [_head(
        regid, issuer.aid, issuance.chain)], full=True), now=100.0,
        size=100) == {"queued": 1}
    await observer.wait_idle()
    assert store.subscription() != nonce
    assert store.sequence()[2] is True
    assert store.snapshot(regid) is None


async def test_a_queue_overflow_is_refused_without_acknowledgment(served, monkeypatch):
    server, key, (box, issuer, regid, issuance, store, _, observer) = served
    monkeypatch.setattr(observing, "MAX_QUEUED_BYTES", 1)
    answer = await _post_batch(server, key, _batch(observer, 1, full=True), wait=False)
    assert (answer.status_code, answer.json()["code"]) == (503, errors.BATCH_BACKLOG.code)
    assert store.sequence() == (0, None, True)


async def test_overflow_without_redelivery_immediately_gaps_and_resubscribes(
        served, monkeypatch, raises_code):
    server, key, (box, issuer, regid, issuance, store, _, observer) = served
    await _issued((box, issuer, regid, issuance, store, None, observer))
    nonce = store.subscription()
    monkeypatch.setattr(observing, "MAX_QUEUED_BYTES", 1)
    answer = await _post_batch(server, key, _batch(observer, 2), wait=False)
    assert (answer.status_code, answer.json()["code"]) == (503, errors.BATCH_BACKLOG.code)
    assert store.snapshot(regid)[2] is True
    with raises_code(errors.OBSERVER_GAP):
        await box.verify_current_acdc(acdc=issuance.acdc, source=_source(server, store),
                                      freshness=3600, recency=60, now=lambda: 102.0)
    await observer.wait_recovery()
    assert store.subscription() != nonce
    assert store.sequence()[2] is True


async def test_overflow_recovery_failure_keeps_the_gap_and_reports_its_code(
        world, monkeypatch):
    box, issuer, regid, issuance, store, _, observer = world
    await observer.wait_recovery()
    await _issued(world)
    observer.registrar = DownRegistrar()
    monkeypatch.setattr(observing, "MAX_QUEUED_BYTES", 1)
    assert await observer.enqueue(_batch(observer, 2), now=102.0, size=100) == {"busy": True}
    await observer.wait_recovery()
    assert observer._recovery_task.result() == errors.REGISTRAR_UNAVAILABLE.code
    assert store.snapshot(regid)[2] is True


async def test_resync_waits_for_an_overflow_recovery_already_in_flight(world, monkeypatch):
    box, issuer, regid, issuance, store, registrar, observer = world
    await _issued(world)
    started, release = asyncio.Event(), asyncio.Event()

    async def slow_unsubscribe():
        registrar.calls.append("unsubscribe")
        started.set()
        await release.wait()

    monkeypatch.setattr(registrar, "unsubscribe", slow_unsubscribe)
    monkeypatch.setattr(observing, "MAX_QUEUED_BYTES", 1)
    try:
        assert await observer.enqueue(_batch(observer, 2), now=102.0, size=100) == {"busy": True}
        await started.wait()
        assert await observer.resync() is None
        assert registrar.calls == ["unsubscribe"]
    finally:
        release.set()
    await observer.wait_recovery()
    assert registrar.calls == ["unsubscribe", "subscribe"]


async def test_a_queue_head_count_cap_refuses_the_next_batch(served, monkeypatch):
    server, key, (box, issuer, regid, issuance, store, _, observer) = served
    monkeypatch.setattr(observing, "MAX_QUEUED_BATCHES", 1)
    old_nonce = store.subscription()
    started, release = asyncio.Event(), asyncio.Event()
    judge = observer.judge

    async def slow(chain):
        started.set()
        await release.wait()
        return await judge(chain)

    monkeypatch.setattr(observer, "judge", slow)
    try:
        assert (await _post_batch(server, key, _batch(observer, 1, [_head(
            regid, issuer.aid, issuance.chain)], full=True),
            wait=False)).status_code == 204
        await started.wait()
        answer = await _post_batch(server, key, _batch(observer, 2), wait=False)
        assert (answer.status_code, answer.json()["code"]) == (503, errors.BATCH_BACKLOG.code)
        assert store.subscription() != old_nonce
        assert store.sequence()[2] is True
    finally:
        release.set()
    await observer.wait_idle()
    await observer.wait_recovery()
    assert store.held(regid) is None, "the old in-flight full batch cannot close the new gap"


async def test_a_duplicate_number_is_refused_while_its_first_copy_is_in_flight(
        served, monkeypatch):
    server, key, (box, issuer, regid, issuance, store, _, observer) = served
    started, release = asyncio.Event(), asyncio.Event()
    judge = observer.judge

    async def slow(chain):
        started.set()
        await release.wait()
        return await judge(chain)

    monkeypatch.setattr(observer, "judge", slow)
    batch = _batch(observer, 1, [_head(regid, issuer.aid, issuance.chain)], full=True)
    try:
        assert (await _post_batch(server, key, batch, wait=False)).status_code == 204
        await started.wait()
        duplicate = await _post_batch(server, key, batch, wait=False)
        assert (duplicate.status_code, duplicate.json()["code"]) == (
            409, errors.BATCH_OLD.code)
    finally:
        release.set()
    await observer.wait_idle()


async def test_resubscription_discards_a_queued_batch_in_mid_judgment(
        world, monkeypatch):
    box, issuer, regid, issuance, store, registrar, observer = world
    started, release = asyncio.Event(), asyncio.Event()
    judge = observer.judge

    async def slow(chain):
        started.set()
        await release.wait()
        return await judge(chain)

    monkeypatch.setattr(observer, "judge", slow)
    old_nonce = store.subscription()
    try:
        assert await observer.enqueue(_batch(observer, 1, [_head(
            regid, issuer.aid, issuance.chain)], full=True),
            now=100.0, size=100) == {"queued": 1}
        await started.wait()
        await observer.recover()
    finally:
        release.set()
    await observer.wait_idle()
    assert store.subscription() != old_nonce
    assert store.sequence() == (0, None, True)
    assert store.snapshot(regid) is None


async def test_a_signed_batch_is_received_and_a_verifier_reads_it(served):
    """The Observer serves the blinded chain; the state is read with the disclosure the
    verifier was shown alongside the credential, never with anything the Observer holds."""
    server, key, (box, issuer, regid, issuance, store, _, observer) = served
    answer = await _post_batch(server, key, _batch(observer, 1, [_head(
        regid, issuer.aid, issuance.chain)], full=True))
    assert answer.status_code == 204
    verdict = await box.verify_current_acdc(acdc=issuance.acdc, source=_source(server, store),
                                            freshness=30, recency=60,
                                            blinders=issuance.blinder)
    assert verdict.state == "issued"


async def test_a_read_pinned_to_another_observer_is_refused(served, raises_code):
    server, key, (box, issuer, regid, issuance, store, _, observer) = served
    await _post_batch(server, key, _batch(observer, 1, [_head(regid, issuer.aid,
                                                              issuance.chain)], full=True))
    with raises_code(errors.OBSERVER_UNAUTHENTICATED):
        await box.verify_current_acdc(
            acdc=issuance.acdc, source=RegistrySource(server.url, aid=fiki.Key.generate().aid),
            freshness=30, recency=60)


async def test_the_read_takes_chain_and_freshness_in_one_snapshot(served, monkeypatch):
    """Codex on heti#21, finding 3: two separate reads could pair an old chain with a newer
    batch's freshness. The read path uses the one snapshot and nothing else."""
    server, key, (box, issuer, regid, issuance, store, _, observer) = served
    await _post_batch(server, key, _batch(observer, 1, [_head(regid, issuer.aid,
                                                              issuance.chain)], full=True))

    def separately(*args, **kwargs):
        raise AssertionError("the read must not assemble its answer from separate reads")

    monkeypatch.setattr(store, "held", separately)
    monkeypatch.setattr(store, "sequence", separately)
    observed = await _source(server, store).read(regid)
    assert (observed.chain, observed.gap) == (issuance.chain, False)


async def test_a_batch_not_signed_by_the_pinned_registrar_is_refused(served):
    server, _, (*_, store, _, observer) = served
    for signer, sign in ((fiki.Key.generate(), True), (fiki.Key.generate(), False)):
        answer = await _post_batch(server, signer, _batch(observer, 1, full=True), sign=sign)
        assert (answer.status_code, answer.json()["code"]) == \
            (401, errors.BATCH_UNAUTHENTICATED.code)
    assert store.sequence() == (0, None, True)


async def test_another_subscriptions_batch_is_answered_as_foreign(served):
    server, key, (*_, observer) = served
    answer = await _post_batch(server, key, _batch(observer, 1, full=True,
                                                   nonce="an-old-subscription"))
    assert (answer.status_code, answer.json()["code"]) == (409, errors.BATCH_FOREIGN.code)


async def test_a_superseded_batch_is_answered_as_foreign(served, monkeypatch):
    server, key, (*_, observer) = served

    async def superseded(batch, *, now, size):
        return {"ignored": "superseded"}

    monkeypatch.setattr(observer, "enqueue", superseded)
    answer = await _post_batch(server, key, _batch(observer, 1, full=True))
    assert (answer.status_code, answer.json()["code"]) == (409, errors.BATCH_FOREIGN.code)


@pytest.mark.parametrize("raw", [
    b"not json", b"[1]", b'{"number": "one"}',
    b'{"subscription": "s", "number": 1, "full": true, "heads": [{"chain": 5}]}',
    b'{"subscription": "s", "number": 1, "full": "yes", "heads": []}',
    b'{"number": 1, "full": true, "heads": []}',
])
async def test_a_malformed_batch_is_refused(served, raw):
    server, key, _ = served
    answer = await _post_batch(server, key, None, raw=raw)
    assert (answer.status_code, answer.json()["code"]) == (400, errors.BATCH_MALFORMED.code)


async def test_a_batch_signed_longer_ago_than_max_age_is_refused_as_unauthenticated(served):
    """A recorded batch replayed later is the attack max_age exists for. The wrong-signer row
    already reaches the 401 branch, so without this one ``max_age=None`` would pass the gate
    (health panel TST-F4). The same batch signed now is accepted, so the age is what refused it."""
    import time

    server, key, (*_, observer) = served
    stale = await _post_batch(server, key, _batch(observer, 1, full=True),
                              created=int(time.time()) - server.max_age - 30)
    assert (stale.status_code, stale.json()["code"]) == (401, errors.BATCH_UNAUTHENTICATED.code)
    fresh = await _post_batch(server, key, _batch(observer, 1, full=True))
    assert fresh.status_code == 204


async def test_an_old_batch_is_answered_as_already_seen(served):
    server, key, (*_, observer) = served
    await _post_batch(server, key, _batch(observer, 1, full=True))
    answer = await _post_batch(server, key, _batch(observer, 1, full=True))
    assert (answer.status_code, answer.json()["code"]) == (409, errors.BATCH_OLD.code)


async def test_reads_need_a_nonce_unknown_registries_are_404_and_only_get_and_post_exist(served):
    server, *_ = served
    read = f"{server.url}/v1/observer/registry/EUnknown"
    async with httpx.AsyncClient(timeout=10) as client:
        unknown = await client.get(read, params={"nonce": "a" * 32})
        assert (unknown.status_code, unknown.json()["code"]) == (
            404, errors.OBSERVED_REGISTRY_UNKNOWN.code)
        for params in ({}, {"nonce": "short"}, {"nonce": "a" * 65}, {"nonce": "a b" * 8},
                       [("nonce", "a" * 32), ("nonce", "b" * 32)]):
            refused = await client.get(read, params=params)
            assert (refused.status_code, refused.json()["code"]) == (
                400, errors.READ_MALFORMED.code), params
        for regid in ("E" * 129, "E%20x", "E.x", ""):
            refused = await client.get(f"{server.url}/v1/observer/registry/{regid}",
                                       params={"nonce": "a" * 32})
            assert (refused.status_code, refused.json()["code"]) == (
                400, errors.READ_MALFORMED.code), regid
        assert (await client.get(f"{server.url}/elsewhere")).status_code == 404
        assert (await client.post(f"{server.url}/elsewhere")).status_code == 404
        assert (await client.put(f"{server.url}/v1/observer/batch")).status_code == 405


async def test_an_oversized_batch_is_refused_unread(served, monkeypatch):
    from heti.observer import server as module
    monkeypatch.setattr(module, "MAX_BATCH", 10)
    server, key, (*_, observer) = served
    answer = await _post_batch(server, key, _batch(observer, 1, full=True))
    assert (answer.status_code, answer.json()["code"]) == (400, errors.BATCH_MALFORMED.code)


def test_the_observer_listens_on_loopback_only(world):
    *_, observer = world
    for host in ("0.0.0.0", "10.0.0.5", "observer.example"):
        with pytest.raises(ValueError, match="loopback"):
            ObserverServer(observer=observer, registrar_aid="B", host=host, port=0, max_age=60)


def produce_genus():
    from keri.core import Counter
    from keri.kering import Version
    return bytes(Counter.makeGVC(version=Version))


async def _raw(server, request: bytes) -> bytes:
    reader, writer = await asyncio.open_connection(server.host, server.port)
    writer.write(request)
    await writer.drain()
    answer = await reader.read()
    writer.close()
    return answer


async def test_an_unreadable_length_or_request_line_is_a_coded_refusal(served):
    server, *_ = served
    length = await _raw(server, b"POST /v1/observer/batch HTTP/1.1\r\nHost: x\r\n"
                                b"Content-Length: many\r\nConnection: close\r\n\r\n")
    assert length.startswith(b"HTTP/1.0 400") and errors.BATCH_MALFORMED.code.encode() in length
    garbage = await _raw(server, b"GET / HTTP/1.1 extra\r\n\r\n")
    # A request line http.server cannot parse gets an HTTP/0.9-style answer: the body alone.
    assert errors.BATCH_MALFORMED.code.encode() in garbage


# --- @6nwugfvw: an observation within recency is reused across batches ---


@pytest.fixture
async def remote(home, passcode, tmp_path, recovery):
    """An Observer whose issuer is somebody else's, behind a real witness, on a clock the test
    moves, so a gather is a fetch from that witness and its age is the test's to choose."""
    from .witnesses import Pool, settle

    pool = await Pool(count=1).start()
    clock = [1000.0]
    try:
        with produce.Lockbox.create(path=str(tmp_path / "issuer"), passcode=passcode,
                                    timeout=8.0, recovery=recovery) as theirs, \
                produce.Lockbox.create(path=home, passcode=passcode, timeout=8.0,
                                       recovery=recovery, now=lambda: clock[0]) as box:
            witness = await theirs.learn_witness(oobi=pool.oobi(pool.aids[0]))
            issuer = await theirs.mint(witnesses=(witness,), toad=1)
            schema = theirs.learn_schema(raw=SCHEMA_RAW)
            await box.learn_witness(oobi=pool.oobi(pool.aids[0]))
            issuance = await issuer.issue(schema=schema, attributes=ATTRS, issuee=issuer.aid)
            await settle()
            await box.add_other(
                oobi=f"{pool.relays[witness].url}oobi/{issuer.aid}/witness/{witness}")
            store = ObserverStore(tmp_path / "observer" / "observer.sqlite3")
            observer = Observer(store=store, lockbox=box, registrar=FakeRegistrar(),
                                recency=60)
            await observer.recover()
            yield box, issuer, schema, issuance, observer, clock
            store.close()
    finally:
        await pool.stop()


def _gathers(box, monkeypatch):
    """Every time the Observer's lockbox goes to the issuer's witnesses."""
    gathered = []
    original = box._resolve_other

    async def counted(**kwargs):
        gathered.append(kwargs["aid"])
        return await original(**kwargs)

    monkeypatch.setattr(box, "_resolve_other", counted)
    return gathered


async def test_batches_within_recency_reuse_the_issuer_kel_without_asking_its_witnesses(
        remote, monkeypatch):
    """THE BOUND. The Observer gathered once to meet the issuer; two batches inside recency are
    judged against that KEL, and nobody's witness is asked again."""
    box, issuer, _, issuance, observer, clock = remote
    gathered = _gathers(box, monkeypatch)
    head = _head(issuance.regid, issuer.aid, issuance.chain)

    clock[0] += 30
    first = await observer.receive(_batch(observer, 1, [head], full=True), now=100.0)
    second = await observer.receive(_batch(observer, 2, [head]), now=101.0)

    assert first["kept"] == [issuance.regid] and second["refused"] == {}
    assert gathered == []


async def test_a_head_anchored_after_the_held_kel_is_judged_after_a_gather(remote, monkeypatch):
    """The held KEL does not yet carry the new credential's anchor, so keripy says the anchor
    is missing, and the Observer gathers rather than refusing a head it simply has not seen."""
    box, issuer, schema, issuance, observer, clock = remote
    later = await issuer.issue(schema=schema, attributes=ATTRS, issuee=issuer.aid)
    from .witnesses import settle
    await settle()
    gathered = _gathers(box, monkeypatch)

    report = await observer.receive(_batch(observer, 1, [
        _head(issuance.regid, issuer.aid, issuance.chain),
        _head(later.regid, issuer.aid, later.chain)], full=True), now=100.0)

    assert sorted(report["kept"]) == sorted([issuance.regid, later.regid])
    assert gathered == [issuer.aid], "one gather, for the head the held KEL could not judge"


async def test_a_held_kel_older_than_recency_is_gathered_again(remote, monkeypatch):
    box, issuer, _, issuance, observer, clock = remote
    gathered = _gathers(box, monkeypatch)
    clock[0] += 61

    report = await observer.receive(_batch(observer, 1, [
        _head(issuance.regid, issuer.aid, issuance.chain)], full=True), now=100.0)

    assert report["kept"] == [issuance.regid]
    assert gathered == [issuer.aid]


async def test_a_chain_the_held_kel_refuses_is_judged_again_after_a_gather(remote, monkeypatch):
    """Only an acceptance is taken from the held KEL. A chain it refuses for any reason, not only
    a missing anchor, is gathered for and judged again, so a refusal always rests on a fresh
    observation."""
    from keri import kering

    box, issuer, _, issuance, observer, clock = remote
    gathered = _gathers(box, monkeypatch)
    original = observing.regeventing.vet
    judged = []

    def refused_once(rip, updates, *, db):
        judged.append(len(gathered))
        if len(judged) == 1:
            raise kering.ValidationError("refused on the held KEL")
        return original(rip, updates, db=db)

    monkeypatch.setattr(observing.regeventing, "vet", refused_once)
    report = await observer.receive(_batch(observer, 1, [
        _head(issuance.regid, issuer.aid, issuance.chain)], full=True), now=100.0)

    assert report["kept"] == [issuance.regid]
    assert judged == [0, 1], "judged on the held KEL, then again after one gather"


async def test_a_plan_that_never_uses_what_is_held_is_never_shortcut(remote, monkeypatch):
    """Land hostile pass 1 (codex): a held instant left by an earlier gather let a chain through
    under a plan that would never accept a held observation. Under AskWitnesses alone every batch
    gathers, as it did before @6nwugfvw."""
    from heti.anchored.produce import keystate

    box, issuer, _, issuance, observer, clock = remote
    box._key_state = keystate.Consult(keystate.AskWitnesses())
    gathered = _gathers(box, monkeypatch)
    head = _head(issuance.regid, issuer.aid, issuance.chain)

    await observer.receive(_batch(observer, 1, [head], full=True), now=100.0)
    await observer.receive(_batch(observer, 2, [head]), now=101.0)

    assert gathered == [issuer.aid, issuer.aid]


async def test_a_plan_that_asks_a_watcher_before_what_is_held_still_asks_it(remote, monkeypatch):
    """The fix pass on the land (codex): a watcher may report a fork the held KEL does not show,
    so the shortcut, which stands in for a witness gather, never skips one."""
    import fiki

    from heti.anchored import consume
    from heti.anchored.produce import keystate

    box, issuer, _, issuance, observer, clock = remote
    watcher = consume.RemoteWatcher(url="http://127.0.0.1:1", aid=fiki.Key.generate().aid,
                                    key=fiki.Key.generate())
    box._key_state = keystate.Consult(keystate.AskWatcher(watcher), keystate.UseHeld())
    asked = []

    async def unreachable(step_watcher, aid, limit):
        asked.append(aid)
        from heti.anchored import errors as anchored_errors
        raise anchored_errors.WATCHER_UNAVAILABLE(url=step_watcher.url, cause="ConnectError")

    monkeypatch.setattr(verifying, "_read_watcher", unreachable)
    report = await observer.receive(_batch(observer, 1, [
        _head(issuance.regid, issuer.aid, issuance.chain)], full=True), now=100.0)

    assert asked == [issuer.aid], "the watcher was asked before what is held was used"
    assert report["kept"] == [issuance.regid]
