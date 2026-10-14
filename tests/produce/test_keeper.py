"""A verify never gathers; a keeper keeps the issuer's key state fresh (`this.i` @58m9nwx0, tick 5dja).

The closing rows for why-acdc G8's follow-up. Before this node every verify re-fetched the issuer's
KEL from the issuer's own witnesses, so whoever runs them learned when and from where its
credentials were verified. Now a verify judges what the lockbox holds, and a keeper the verifier
runs refreshes every contact on a schedule of its own.

The guard refuses at ``connect`` rather than stopping the witnesses, for the reason the offline
suite gives: a stopped witness proves one server was down, while a refused and recorded connect
proves the verify asked nobody. It is switched on around verifies only, never around a keeper
round or the issuer's own acts, which are allowed to reach the witnesses.
"""

import asyncio
import socket
from contextlib import contextmanager
from urllib.parse import urlsplit

import pytest

from heti.anchored import produce
from heti.anchored.produce import errors

from .test_recheck_after_recovery import _recover, _scene, _stolen
from .test_registries import ATTRS, SCHEMA_RAW  # noqa: F401
from .test_verify_acdc import _issuing_party, _witness_oobi, pool  # noqa: F401
from .witnesses import DROP


class _Clock:
    """The verifier lockbox's clock, advanced by hand so a recency bound can lapse instantly."""

    def __init__(self) -> None:
        self.at = 1000.0

    def __call__(self) -> float:
        return self.at


@pytest.fixture
def box(home, passcode, recovery):
    with produce.Lockbox.create(path=home, passcode=passcode, timeout=8.0,
                                recovery=recovery) as opened:
        yield opened


@pytest.fixture
def clock():
    return _Clock()


@pytest.fixture
def verifier(tmp_path, passcode, recovery, clock):
    with produce.Lockbox.create(path=str(tmp_path / "verifier"), passcode=passcode,
                                timeout=8.0, recovery=recovery, now=clock) as opened:
        yield opened


@pytest.fixture
def witnesses_unreachable(monkeypatch, pool):  # noqa: F811
    """Inside the context, every connect to one of the pool's witnesses is refused and recorded."""
    addresses = {(urlsplit(relay.url).hostname, urlsplit(relay.url).port)
                 for relay in pool.relays.values()}
    attempts: list = []
    connect, connect_ex = socket.socket.connect, socket.socket.connect_ex

    def _named(address):
        return isinstance(address, tuple) and (address[0], address[1]) in addresses

    def guarded_connect(sock, address):
        if _named(address):
            attempts.append(address)
            raise ConnectionRefusedError(f"a verify reached an issuer witness: {address!r}")
        return connect(sock, address)

    def guarded_connect_ex(sock, address):
        if _named(address):
            attempts.append(address)
            return 111  # ECONNREFUSED
        return connect_ex(sock, address)

    @contextmanager
    def guarded():
        monkeypatch.setattr(socket.socket, "connect", guarded_connect)
        monkeypatch.setattr(socket.socket, "connect_ex", guarded_connect_ex)
        try:
            yield attempts
        finally:
            monkeypatch.setattr(socket.socket, "connect", connect)
            monkeypatch.setattr(socket.socket, "connect_ex", connect_ex)

    return guarded


# --- no verify gathers ---

async def test_no_verify_opens_a_connection_to_an_issuer_witness(
        box, verifier, pool, witnesses_unreachable):  # noqa: F811
    scene = await _scene(box, verifier, pool)
    direct = await scene.facet.issue_direct(schema=scene.schema, attributes=ATTRS, timeout=8.0)
    await verifier.refresh_contacts(timeout=8.0)

    with witnesses_unreachable() as attempts:
        registered = await verifier.verify_acdc(acdc=scene.honest.acdc, tel=scene.honest.chain,
                                                recency=60)
        anchored = await verifier.verify_acdc(acdc=direct.acdc, recency=60)

    assert (registered.state, anchored.state) == ("issued", "anchored")
    assert attempts == [], "a verify asked the issuer's witnesses"


async def test_a_lapsed_observation_refuses_as_stale_without_asking_anyone(
        box, verifier, pool, clock, witnesses_unreachable, raises_code):  # noqa: F811
    """Before this node the verify gathered, and on a refused gather fell back to the stored
    evidence. Now it does not try: the bound lapses, it refuses retryably, and nobody is asked."""
    scene = await _scene(box, verifier, pool)
    clock.at += 120

    with witnesses_unreachable() as attempts:
        with raises_code(errors.STALE_OBSERVATION) as caught:
            await verifier.verify_acdc(acdc=scene.honest.acdc, tel=scene.honest.chain,
                                       recency=60)

    assert caught.value.retryable is True
    assert attempts == []


async def test_a_keeper_round_renews_the_observation_a_verify_is_measured_against(
        box, verifier, pool, clock, witnesses_unreachable):  # noqa: F811
    scene = await _scene(box, verifier, pool)
    clock.at += 120
    keeper = produce.KeyStateKeeper(verifier, interval=30.0, jitter=0.0, timeout=8.0)
    await keeper.round()

    with witnesses_unreachable() as attempts:
        verdict = await verifier.verify_acdc(acdc=scene.honest.acdc, tel=scene.honest.chain,
                                             recency=60)

    assert verdict.state == "issued"
    assert attempts == []


# --- a recovery is still detected, within the keeper's bound ---

async def test_a_recovery_is_seen_by_the_first_keeper_round_after_it(
        box, verifier, pool, witnesses_unreachable, raises_code):  # noqa: F811
    """What the verifier gives up, and what it keeps (@58m9nwx0). Between the recovery and the
    next round the stolen credential still verifies, which is the window the node states; the
    first round after it refuses the credential permanently, and no verify asked anybody."""
    scene = await _scene(box, verifier, pool)
    stolen = await _stolen(scene)
    keeper = produce.KeyStateKeeper(verifier, interval=30.0, jitter=0.0, timeout=8.0)
    await keeper.round()
    with witnesses_unreachable() as attempts:
        accepted = await verifier.verify_acdc(acdc=stolen.acdc, tel=stolen.chain, recency=60)
    assert accepted.state == "issued"

    await _recover(box, scene.facet, at=scene.compromised_at)
    with witnesses_unreachable() as attempts:
        missed = await verifier.verify_acdc(acdc=stolen.acdc, tel=stolen.chain, recency=60)
    assert missed.state == "issued", "the window between a recovery and the next round"

    await keeper.round()
    with witnesses_unreachable() as attempts:
        with raises_code(errors.ANCHOR_SUPERSEDED) as caught:
            await verifier.verify_acdc(acdc=stolen.acdc, tel=stolen.chain, recency=60)
    assert caught.value.retryable is False, "the newest refresh succeeded, so it is permanent"
    assert attempts == []


async def test_a_failed_round_leaves_the_superseded_anchor_only_retryable(
        box, verifier, pool, witnesses_unreachable, raises_code):  # noqa: F811
    """@79mnwny6's "permanent needs a fresh gather", redrawn: permanent only while the newest
    refresh succeeded. After a failed round the older evidence serves, and says so."""
    scene = await _scene(box, verifier, pool)
    stolen = await _stolen(scene)
    await _recover(box, scene.facet, at=scene.compromised_at)
    keeper = produce.KeyStateKeeper(verifier, interval=30.0, jitter=0.0, timeout=2.0)
    await keeper.round()
    for witness in pool.aids:
        pool.set(witness, DROP)
    failures = await keeper.round()
    assert scene.facet.aid in failures, "a failed refresh is reported, not swallowed"

    with witnesses_unreachable():
        with raises_code(errors.UNANCHORED) as caught:
            await verifier.verify_acdc(acdc=stolen.acdc, tel=stolen.chain, recency=3600)
    assert caught.value.retryable is True


# --- the keeper's clock is its own ---

async def test_the_keeper_refreshes_every_contact_each_round_on_its_own_interval(
        box, verifier, pool, monkeypatch):  # noqa: F811
    """Rounds follow the configured interval and jitter, not presentations: three rounds, three
    waits, each inside [interval, interval + jitter]."""
    scene = await _scene(box, verifier, pool)
    refreshed: list[set[str]] = []
    waits: list[float] = []

    async def refresh_contacts(*, timeout):
        refreshed.append({scene.facet.aid})
        return {}

    async def sleep(seconds):
        waits.append(seconds)
        if len(waits) == 3:
            raise asyncio.CancelledError

    monkeypatch.setattr(verifier, "refresh_contacts", refresh_contacts)
    keeper = produce.KeyStateKeeper(verifier, interval=30.0, jitter=5.0, timeout=8.0,
                                    sleep=sleep)
    with pytest.raises(asyncio.CancelledError):
        await keeper.run()

    assert len(refreshed) == 3
    assert all(30.0 <= wait <= 35.0 for wait in waits), waits


async def test_a_round_refreshes_every_contact_not_only_the_one_last_presented(
        box, verifier, pool, clock, witnesses_unreachable):  # noqa: F811
    scene = await _scene(box, verifier, pool)
    second, witnesses = await _issuing_party(box, pool)
    await verifier.add_other(oobi=_witness_oobi(pool, second.aid, witnesses[0]))
    credentials = [await facet.issue_direct(schema=scene.schema, attributes=ATTRS, timeout=8.0)
                   for facet in (scene.facet, second)]
    clock.at += 120

    failures = await verifier.refresh_contacts(timeout=8.0)

    assert failures == {}
    with witnesses_unreachable() as attempts:
        states = [(await verifier.verify_acdc(acdc=credential.acdc, recency=60)).state
                  for credential in credentials]
    assert states == ["anchored", "anchored"]
    assert attempts == []
