"""Concurrent issue on one facet, and the in-flight markers that let a crash be recovered (@6x3jtpzh).

An issue marks itself in flight before it anchors and clears the mark once its update is ingested,
so a crash between the two leaves a marker the next act reconciles. Coalesced anchoring
(@69ln7vtw) makes several issues on one facet in flight at once the intended case, and each needs
a marker of its own (tick 7ssy).
"""

import asyncio

from keri.kering import Ilks

from heti.anchored import produce
from heti.anchored.produce import blinding, credentials, errors, registries
from heti.anchored.produce.facets import OwnFacet

from .test_blinded_issuance import NONE, _events
from .test_registries import ATTRS, SCHEMA_RAW


class Crashed(Exception):
    """What the patched anchor raises to stand for a process that died once its anchor settled."""


def _held(monkeypatch, *, crash=False):
    """Patch every anchor to wait on a gate of its own, before anchoring, so a test decides when
    each one goes ahead; with ``crash`` each raises once its anchor has settled instead of
    returning, so the issue never ingests its update or clears its marker."""
    original = OwnFacet._anchor
    gates = []

    async def held(self, seals, timeout):
        gate = asyncio.Event()
        gates.append(gate)
        await gate.wait()
        sn = await original(self, seals, timeout)
        if crash:
            raise Crashed()
        return sn

    monkeypatch.setattr(OwnFacet, "_anchor", held)
    return gates


async def _until(predicate, within: float = 10.0):
    """Bounded by time, not by loop turns: an issue reaches its anchor only once its blinder has
    come back from the pool (@8nxxzgxj), which no number of zero-length sleeps waits for."""
    deadline = asyncio.get_running_loop().time() + within
    while not predicate():
        if asyncio.get_running_loop().time() > deadline:
            raise AssertionError("the condition never came true")
        await asyncio.sleep(0.005)


def _ilks(lockbox, aid, said):
    """The events of ``said``'s registry as the registry store holds them, not as kept."""
    kept = credentials.retained(lockbox=lockbox, aid=aid, role=credentials.ISSUED, said=said)
    regid = credentials._read(kept).sad["rd"]
    chain = registries.Registry(lockbox=lockbox, aid=aid, regid=regid).chain()
    return [event.ilk for event in _events(chain)] if b"{" in chain else []


async def test_concurrent_issues_on_one_facet_each_hold_a_marker_and_clear_only_their_own(
        home, passcode, recovery, monkeypatch):
    with produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery) as box:
        issuer = await box.mint(alias="issuer", **NONE)
        schema = box.learn_schema(raw=SCHEMA_RAW)
        gates = _held(monkeypatch)
        tasks = [asyncio.create_task(issuer.issue(schema=schema, attributes=ATTRS))
                 for _ in range(4)]
        await _until(lambda: len(gates) == 4)
        marked = blinding.in_flight(lockbox=box, aid=issuer.aid)
        assert len(set(marked)) == 4, "every issue in flight holds a marker of its own"
        # Gates are in the order issues reached their anchors, which is not creation order once
        # blinders come back from a pool (@8nxxzgxj), so each gate is followed by whichever issue
        # it released.
        pending = set(tasks)
        for left, gate in zip((3, 2, 1, 0), list(gates)):
            gate.set()
            done, pending = await asyncio.wait(pending, timeout=30,
                                               return_when=asyncio.FIRST_COMPLETED)
            assert len(done) == 1, "opening one gate finishes exactly one issue"
            issuance = done.pop().result()
            assert issuance.said in marked
            remaining = blinding.in_flight(lockbox=box, aid=issuer.aid)
            assert issuance.said not in remaining and len(remaining) == left, \
                "an issue that finishes clears its own marker and nobody else's"


async def test_every_issue_a_crash_interrupts_is_reconciled_after_reopening(
        home, passcode, recovery, monkeypatch, raises_code):
    """The loss tick 7ssy measured: concurrent issues interrupted once their anchors settled each
    leave a kept update, and the next act after a restart ingests every one of them."""
    with produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery) as box:
        issuer = await box.mint(alias="issuer", **NONE)
        schema = box.learn_schema(raw=SCHEMA_RAW)
        aid = issuer.aid
        gates = _held(monkeypatch, crash=True)
        tasks = [asyncio.create_task(issuer.issue(schema=schema, attributes=ATTRS))
                 for _ in range(4)]
        await _until(lambda: len(gates) == 4)
        for gate in gates:
            gate.set()
        outcomes = await asyncio.gather(*tasks, return_exceptions=True)
        assert all(isinstance(outcome, Crashed) for outcome in outcomes)
        interrupted = blinding.in_flight(lockbox=box, aid=aid)
        assert len(set(interrupted)) == 4
    monkeypatch.undo()

    with produce.Lockbox.open(path=home, passcode=passcode) as reopened:
        for said in interrupted:
            assert Ilks.bup not in _ilks(reopened, aid, said), "the update was never ingested"
        with raises_code(errors.PRIOR_SETTLED):
            await reopened.facet(aid=aid).issue(schema=schema, attributes=ATTRS)
        assert blinding.in_flight(lockbox=reopened, aid=aid) == ()
        for said in interrupted:
            assert _ilks(reopened, aid, said) == [Ilks.rip, Ilks.bup]


async def test_an_issue_never_reconciles_a_running_peer_whose_anchor_has_settled(
        home, passcode, recovery, monkeypatch):
    """A peer still running owns its marker even once its anchor has settled. Reconciling it would
    record the peer's credential as an interrupted issue and refuse this one with PRIOR_SETTLED,
    reading a concurrent act as this caller's retry."""
    with produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery) as box:
        issuer = await box.mint(alias="issuer", **NONE)
        schema = box.learn_schema(raw=SCHEMA_RAW)
        original = OwnFacet._anchor
        settled, release = asyncio.Event(), asyncio.Event()

        async def first_waits_after_settling(self, seals, timeout):
            sn = await original(self, seals, timeout)
            if not settled.is_set():
                settled.set()
                await release.wait()
            return sn

        monkeypatch.setattr(OwnFacet, "_anchor", first_waits_after_settling)
        first = asyncio.create_task(issuer.issue(schema=schema, attributes=ATTRS))
        await settled.wait()
        second = await issuer.issue(schema=schema, attributes=ATTRS)
        release.set()
        issued = await first
        assert issued.said != second.said
        assert blinding.in_flight(lockbox=box, aid=issuer.aid) == ()
        assert _ilks(box, issuer.aid, issued.said) == [Ilks.rip, Ilks.bup]


async def test_a_marker_an_earlier_build_pinned_under_the_facet_alone_is_still_reconciled(
        home, passcode, recovery, monkeypatch, raises_code):
    with produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery) as box:
        issuer = await box.mint(alias="issuer", **NONE)
        schema = box.learn_schema(raw=SCHEMA_RAW)
        gates = _held(monkeypatch, crash=True)
        task = asyncio.create_task(issuer.issue(schema=schema, attributes=ATTRS))
        await _until(lambda: len(gates) == 1)
        gates[0].set()
        assert isinstance(*(await asyncio.gather(task, return_exceptions=True)), Crashed)
        monkeypatch.undo()
        (said,) = blinding.in_flight(lockbox=box, aid=issuer.aid)
        pending = blinding.store(reger=box._reger).pending
        pending.rem(keys=(issuer.aid, said))
        pending.pin(keys=(issuer.aid,), val=said.encode())  # the shape before @6x3jtpzh

        assert blinding.in_flight(lockbox=box, aid=issuer.aid) == (said,)
        assert pending.get(keys=(issuer.aid,)) is None, "re-keyed the first time it is read"
        with raises_code(errors.PRIOR_SETTLED):
            await issuer.issue(schema=schema, attributes=ATTRS)
        assert blinding.in_flight(lockbox=box, aid=issuer.aid) == ()
        assert _ilks(box, issuer.aid, said) == [Ilks.rip, Ilks.bup]


async def test_an_issue_into_an_incepted_registry_keeps_its_marker_until_its_own_update_settles(
        home, passcode, recovery, raises_code):
    """Codex on the land: a registry incepted earlier (@0w8jq8p5) is accepted before the issue's
    update is anchored, so an accepted inception does not mean the issue settled. Reconciling
    before the update's anchor reaches toad records nothing and keeps the marker."""
    import pytest

    from .test_registries import _witnessed
    from .witnesses import DROP, PASS, Pool

    pool = await Pool(count=2).start()
    try:
        with produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery) as box:
            issuer, witnesses = await _witnessed(box, pool)
            schema = box.learn_schema(raw=SCHEMA_RAW)
            registry = await issuer.incept_registry(timeout=8.0)
            pool.set(witnesses[1], DROP)
            with pytest.raises(errors.BakoboError):
                await issuer.issue(schema=schema, attributes=ATTRS, registry=registry.regid,
                                   timeout=4.0)
            (said,) = blinding.in_flight(lockbox=box, aid=issuer.aid)

            assert registries._reconcile(box, issuer.aid) is False
            assert blinding.in_flight(lockbox=box, aid=issuer.aid) == (said,)
            assert _ilks(box, issuer.aid, said) == [Ilks.rip]

            pool.set(witnesses[1], PASS)
            with raises_code(errors.PRIOR_SETTLED):
                await issuer.issue(schema=schema, attributes=ATTRS, timeout=8.0)
            assert blinding.in_flight(lockbox=box, aid=issuer.aid) == ()
            assert _ilks(box, issuer.aid, said) == [Ilks.rip, Ilks.bup]
            (entry,) = issuer.credentials(role="issued")
            assert [event.ilk for event in _events(entry.tel)] == [Ilks.rip, Ilks.bup]
    finally:
        await pool.stop()


async def test_a_kept_chain_cut_back_to_its_inception_keeps_the_marker(home, passcode, recovery):
    """Codex on the land: a kept chain with no update in it would pass a check that every kept
    update is accepted, vacuously. Nothing is recorded and the marker stays."""
    from heti.anchored.produce.registries import _pinned

    from .test_blinded_issuance import _events as events

    with produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery) as box:
        issuer = await box.mint(alias="issuer", **NONE)
        issued = await issuer.issue(schema=box.learn_schema(raw=SCHEMA_RAW), attributes=ATTRS)
        rip = events(issued.chain)[0]
        blinding.begin(lockbox=box, aid=issuer.aid, said=issued.said)
        box._kept.tels.pin(keys=(issuer.aid, credentials.ISSUED, issued.said),
                           val=_pinned(rip.raw))

        assert registries._reconcile(box, issuer.aid) is False
        assert blinding.in_flight(lockbox=box, aid=issuer.aid) == (issued.said,)
