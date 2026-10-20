"""Credentials a verifier accepted before the issuer's key-theft recovery (@79mnwny6, tick 5aiq).

A thief holding an issuer's current signing key anchors a credential with it; the controller, who
holds the pre-rotated next keys the thief does not, recovers with a rotation that supersedes the
thief's interaction events (spec-body.md, §Superseding Recovery). A verifier that accepted the
thief's credential must learn, by verifying it again, that its anchor is gone — and the issuer's
credentials anchored before the compromise point must keep standing.

The thief's events are made by the issuer's own habitat, because a stolen key signs exactly what
the controller's would: nothing in the bytes tells them apart. What does is the recovery, which
only the holder of the next keys can sign.

Measured before any change (tick 5aiq): after the recovery heti refused the thief's credential by
calling the issuer duplicitous, and refused the honest credentials with the same code.
"""

import fiki
import pytest
from keri.acdc import messaging
from keri.core import Blinder, Salter, eventing, serdering
from keri.help import nowIso8601
from keri.kering import Kinds

from heti.anchored import consume, produce
from heti.anchored.produce import AskWatcher, Consult, UseHeld, errors, sealing
from heti.testing import Baseline

from . import issuing
from .test_registries import ATTRS, SCHEMA_RAW
from .test_verify_acdc import _events, _issuing_party, _said, _witness_oobi, pool  # noqa: F401
from .witnesses import CANNED, Pool
from watcher_double import WatcherDouble


@pytest.fixture
def box(home, passcode, recovery):
    with produce.Lockbox.create(path=home, passcode=passcode, timeout=8.0,
                                recovery=recovery) as opened:
        yield opened


@pytest.fixture
def watcher():
    """The verifier's watcher, polling at every read: these rows judge fresh material, and when a
    recovery reaches a verifier through a real polling schedule is test_verify_via_watcher's
    question (@58m9nwx0)."""
    client = fiki.Key.generate()
    running = WatcherDouble(clients=(client.aid,), poll_on_read=True).start()
    running.client = client
    yield running
    running.stop()


@pytest.fixture(params=["gather", "watcher"])
def verifier(request, tmp_path, passcode, recovery, watcher):
    """Each row twice: under the default plan, today's gather, and under sedi's G8 plan, the
    watcher then what is held (@58m9nwx0). A recovery must be caught whichever one the lockbox
    was given."""
    extra = {}
    if request.param == "watcher":
        remote = consume.RemoteWatcher(url=watcher.url, aid=watcher.aid, key=watcher.client)
        extra["key_state"] = Consult(AskWatcher(remote), UseHeld())
    with produce.Lockbox.create(path=str(tmp_path / "verifier"), passcode=passcode,
                                timeout=8.0, recovery=recovery, **extra) as opened:
        opened.watcher_double = watcher
        yield opened


async def _recover(box, facet, *, at: int) -> None:
    """Rotate to the pre-committed next keys at ``at``, superseding every interaction from there.

    keripy's own primitives throughout — key replay, ``eventing.rotate``, the habitat's signer and
    its Kevery — with only the position changed: ``Hab.rotate`` always appends, and a recovery is
    the one rotation that does not.
    """
    hab = box._hab(facet.aid)
    kever = hab.kever
    assert kever.lastEst.s < at <= kever.sn, "a recovery supersedes interactions only"
    prior = hab.db.kels.getLast(keys=hab.pre, on=at - 1)
    # The committed next keys are sealed under the recovery code (tick 34is), so do by hand what a
    # rotation through heti does: unseal them, rotate, and seal the new ones.
    sealing.unseal_into_keystore(box, facet.aid)
    try:
        verfers, digers = hab.mgr.replay(pre=hab.pre, erase=False)
    except IndexError:  # no replayable salt path: the next keys are a fresh set, as Hab.rotate does
        verfers, digers = hab.mgr.rotate(pre=hab.pre, ncount=len(kever.ndigers),
                                         temp=hab.temp, erase=False)
    serder = eventing.rotate(pre=hab.pre, keys=[verfer.qb64 for verfer in verfers],
                             dig=prior, sn=at, isith=kever.ntholder.sith,
                             nsith=kever.ntholder.sith, ndigs=[diger.qb64 for diger in digers],
                             toad=kever.toader.num, wits=kever.wits, kind=Kinds.json)
    sigers = hab.sign(ser=serder.raw, verfers=verfers, rotated=True)
    hab.kvy.processEvent(serder=serder, sigers=sigers)
    sealing.repair(box, facet.aid, box._sealing_key)
    assert (hab.kever.sn, hab.kever.serder.said) == (at, serder.said), "the recovery took"
    assert await box._witness(facet.aid, timeout=8.0) >= kever.toader.num


class _Scene:
    """An issuer with one credential from before the theft, and the verifier that met it."""

    def __init__(self, facet, schema, honest, compromised_at):
        self.facet = facet
        self.schema = schema
        self.honest = honest
        self.compromised_at = compromised_at


async def _scene(box, verifier, pool):
    facet, witnesses = await _issuing_party(box, pool)
    schema = box.learn_schema(raw=SCHEMA_RAW)
    honest = await facet.issue(schema=schema, attributes=ATTRS, timeout=8.0)
    verifier.learn_schema(raw=SCHEMA_RAW)
    await verifier.add_other(oobi=_witness_oobi(pool, facet.aid, witnesses[0]))
    verifier.watcher_double.enrol(
        facet.aid, [(witness, pool.relays[witness].url) for witness in witnesses])
    return _Scene(facet, schema, honest, facet.key_state.sn + 1)


async def _stolen(scene):
    """What the thief anchors with the stolen key: one credential, in a registry of its own."""
    return await scene.facet.issue(schema=scene.schema, attributes=ATTRS, timeout=8.0)


# --- the acceptance pair: the stolen credential refuses by name, the honest one still stands ---

async def test_a_credential_accepted_before_the_recovery_refuses_by_name_after_it(
        box, verifier, pool, raises_code):
    scene = await _scene(box, verifier, pool)
    stolen = await _stolen(scene)
    accepted = await verifier.verify_acdc(acdc=stolen.acdc, tel=stolen.chain, recency=60,
                                          blinders=stolen.blinder)
    assert accepted.state == "issued", "before the recovery the theft is indistinguishable"

    await _recover(box, scene.facet, at=scene.compromised_at)

    with raises_code(errors.ANCHOR_SUPERSEDED) as caught:
        await verifier.verify_acdc(acdc=stolen.acdc, tel=stolen.chain, recency=60,
                                   blinders=stolen.blinder)
    assert caught.value.retryable is False, "KERI never reinstates a superseded event"
    assert stolen.said in str(caught.value)


async def test_the_recorded_positions_do_not_shelter_a_stolen_credential(
        box, verifier, pool, raises_code):
    """A revocation after the act leaves it standing as of its positions; a theft does not,
    because the act was never the issuer's (@79mnwny6, against @5lt7thzh)."""
    scene = await _scene(box, verifier, pool)
    stolen = await _stolen(scene)
    accepted = await verifier.verify_acdc(acdc=stolen.acdc, tel=stolen.chain, recency=60,
                                          blinders=stolen.blinder)

    await _recover(box, scene.facet, at=scene.compromised_at)

    with raises_code(errors.ANCHOR_SUPERSEDED):
        await verifier.verify_acdc(acdc=stolen.acdc, tel=stolen.chain, recency=60,
                                   blinders=stolen.blinder,
                                   as_of=accepted.as_of)


async def test_a_credential_anchored_before_the_compromise_still_verifies_after_recovery(
        box, verifier, pool):
    scene = await _scene(box, verifier, pool)
    before = await verifier.verify_acdc(acdc=scene.honest.acdc, tel=scene.honest.chain,
                                        recency=60, blinders=scene.honest.blinder)
    stolen = await _stolen(scene)
    await verifier.verify_acdc(acdc=stolen.acdc, tel=stolen.chain, recency=60,
                               blinders=stolen.blinder)

    await _recover(box, scene.facet, at=scene.compromised_at)

    after = await verifier.verify_acdc(acdc=scene.honest.acdc, tel=scene.honest.chain,
                                       recency=60, blinders=scene.honest.blinder)
    assert after.state == "issued"
    assert after.anchored_at == before.anchored_at, "the recovery chains from this anchor"
    again = await verifier.verify_acdc(acdc=scene.honest.acdc, tel=scene.honest.chain,
                                       recency=60, blinders=scene.honest.blinder,
                                       as_of=before.as_of)
    assert again.state == "issued"


async def test_the_recovered_issuer_issues_and_is_verified_again(box, verifier, pool):
    """The recovery is the controller's, so what it anchors next is as good as before."""
    scene = await _scene(box, verifier, pool)
    stolen = await _stolen(scene)
    await verifier.verify_acdc(acdc=stolen.acdc, tel=stolen.chain, recency=60,
                               blinders=stolen.blinder)
    await _recover(box, scene.facet, at=scene.compromised_at)

    fresh = await scene.facet.issue(schema=scene.schema, attributes=ATTRS, timeout=8.0)
    verdict = await verifier.verify_acdc(acdc=fresh.acdc, tel=fresh.chain, recency=60,
                                         blinders=fresh.blinder)
    assert verdict.state == "issued"
    assert verdict.anchored_at[0] > scene.compromised_at


async def test_a_direct_credential_the_thief_sealed_refuses_by_name(
        box, verifier, pool, raises_code):
    scene = await _scene(box, verifier, pool)
    schema = box.learn_schema(raw=issuing.direct(SCHEMA_RAW))
    verifier.learn_schema(raw=issuing.direct(SCHEMA_RAW))
    stolen = await scene.facet.issue_direct(schema=schema, attributes=ATTRS, timeout=8.0)
    assert (await verifier.verify_acdc(acdc=stolen.acdc, recency=60)).state == "anchored"

    await _recover(box, scene.facet, at=scene.compromised_at)

    with raises_code(errors.ANCHOR_SUPERSEDED) as caught:
        await verifier.verify_acdc(acdc=stolen.acdc, recency=60)
    assert caught.value.retryable is False


async def test_a_theft_in_an_honest_registry_spoils_its_later_history_not_its_earlier(
        box, verifier, pool, raises_code):
    """The thief appends to the honest credential's own registry, revoking it with the stolen
    key. A holder's chain as it stood at issuance still verifies; the chain carrying the thief's
    update refuses permanently (tick 6r44), whatever the disclosure says it revoked."""
    scene = await _scene(box, verifier, pool)
    stolen = await scene.facet.revoke(said=scene.honest.said, timeout=8.0)
    await _recover(box, scene.facet, at=scene.compromised_at)

    held = await verifier.verify_acdc(acdc=scene.honest.acdc, tel=scene.honest.chain,
                                      recency=60, blinders=scene.honest.blinder)
    assert held.state == "issued"
    with raises_code(errors.ANCHOR_SUPERSEDED):
        await verifier.verify_acdc(acdc=scene.honest.acdc, tel=stolen.chain, recency=60,
                                   blinders=issuing.disclosures(scene.facet, scene.honest.said))


async def test_an_anchor_that_was_never_written_is_still_only_pending(
        box, verifier, pool, raises_code):
    """The new refusal is for a superseded anchor only. A registry event no key event of the
    issuer ever sealed, superseded or not, still establishes nothing retryably."""
    scene = await _scene(box, verifier, pool)
    await _stolen(scene)
    await _recover(box, scene.facet, at=scene.compromised_at)
    head = serdering.SerderACDC(raw=_events(scene.honest.chain)[1])
    blinder = Blinder.blind(salt=Salter().qb64, sn=2, acdc=_said(scene.honest), state="revoked")
    unanchored = messaging.blindate(regid=scene.honest.regid, prior=head.said,
                                    blid=blinder.said, sn=2, stamp=nowIso8601())
    with raises_code(errors.UNANCHORED) as caught:
        await verifier.verify_acdc(acdc=scene.honest.acdc,
                                   tel=scene.honest.chain + unanchored.raw, recency=60,
                                   blinders=[scene.honest.blinder, blinder.qb64])
    assert caught.value.retryable is True


def _seal(raw):
    event = serdering.SerderACDC(raw=raw)
    return {"i": event.sad.get("rd") or event.said, "s": event.sad["n"], "d": event.said}


async def test_the_issuer_anchoring_the_stolen_events_again_restores_them(
        box, verifier, pool, raises_code):
    """What the decision says could restore a superseded anchor, and only that: the recovered
    issuer sealing the same registry events again. Half of them is not enough."""
    scene = await _scene(box, verifier, pool)
    stolen = await _stolen(scene)
    await _recover(box, scene.facet, at=scene.compromised_at)
    rip, issued = _events(stolen.chain)

    await scene.facet.anchor(seals=(_seal(rip),), timeout=8.0)
    with raises_code(errors.ANCHOR_SUPERSEDED) as caught:
        await verifier.verify_acdc(acdc=stolen.acdc, tel=stolen.chain, recency=60,
                                   blinders=stolen.blinder)
    assert serdering.SerderACDC(raw=issued).said in str(caught.value), "the one still missing"

    await scene.facet.anchor(seals=(_seal(issued),), timeout=8.0)
    verdict = await verifier.verify_acdc(acdc=stolen.acdc, tel=stolen.chain, recency=60,
                                         blinders=stolen.blinder)
    assert verdict.state == "issued"
    assert verdict.anchored_at[0] > scene.compromised_at


async def test_a_nonce_the_thief_sealed_past_the_recovered_head_no_longer_answers(
        box, verifier, pool, raises_code):
    """keripy keeps a superseded run's later interactions in its index above the recovered head,
    and a walk over every sequence number still meets them. A challenge answered there was
    answered by the thief (@79mnwny6)."""
    from keri.core import Noncer

    scene = await _scene(box, verifier, pool)
    nonce = Noncer().qb64
    await scene.facet.anchor(seals=({"nd": Noncer().qb64},), timeout=8.0)
    await scene.facet.anchor(seals=({"nd": nonce},), timeout=8.0)
    assert (await verifier.verify_nonce_seal(aid=scene.facet.aid, nonce=nonce,
                                             recency=60)).aid == scene.facet.aid

    await _recover(box, scene.facet, at=scene.compromised_at)

    with raises_code(errors.MISSING_NONCE_SEAL):
        await verifier.verify_nonce_seal(aid=scene.facet.aid, nonce=nonce, recency=60)


async def test_a_stale_view_of_the_recovery_refuses_only_retryably(
        box, verifier, pool, raises_code):
    """Permanent needs a fresh view: a gather that succeeded, or a watcher that answered with its
    latest poll succeeded. From stored evidence the issuer may since have anchored the event
    again, which the next gather or poll would find (hostile pass on @79mnwny6, redrawn by
    @58m9nwx0)."""
    from .witnesses import DROP

    scene = await _scene(box, verifier, pool)
    stolen = await _stolen(scene)
    await verifier.verify_acdc(acdc=stolen.acdc, tel=stolen.chain, recency=60,
                               blinders=stolen.blinder)
    await _recover(box, scene.facet, at=scene.compromised_at)
    with raises_code(errors.ANCHOR_SUPERSEDED):
        await verifier.verify_acdc(acdc=stolen.acdc, tel=stolen.chain, recency=60,
                                   blinders=stolen.blinder)

    for witness in pool.aids:
        pool.set(witness, DROP)
    with raises_code(errors.UNANCHORED) as caught:
        await verifier.verify_acdc(acdc=stolen.acdc, tel=stolen.chain, recency=3600,
                                   blinders=stolen.blinder,
                                   timeout=2.0)
    assert caught.value.retryable is True


# --- the duplicity readers: a re-delivered superseded event is a copy, not a fork ---

@pytest.fixture
async def canned():
    running = await Pool(count=1).start()
    try:
        yield running
    finally:
        await running.stop()


def _canned_oobi(pool, aid):
    witness = pool.aids[0]
    return f"{pool.relays[witness].url}oobi/{aid}/witness/{witness}"


async def test_a_recovery_re_delivered_on_every_refresh_is_not_duplicity(verifier, canned):
    trunk = Baseline.inception(witnesses=0).interact()
    taken = trunk.interact(data=[{"d": "E" + "A" * 43}])
    canned.set(canned.aids[0], CANNED, body=taken.stream())
    other = await verifier.add_other(oobi=_canned_oobi(canned, taken.aid), timeout=2.0)
    assert other.key_state.sn == 2

    recovered = taken.forked_with(trunk.rotate())
    canned.set(canned.aids[0], CANNED, body=recovered.stream())
    for _ in range(2):  # the second answer re-delivers the interaction the rotation superseded
        state = await other.refresh(timeout=2.0)
        assert (state.sn, state.latest_ilk) == (2, "rot")


async def test_a_genuine_fork_after_first_seen_is_still_duplicity(verifier, canned,
                                                                  raises_code):
    trunk = Baseline.inception(witnesses=0).interact()
    first = trunk.interact(data=[{"d": "E" + "A" * 43}])
    canned.set(canned.aids[0], CANNED, body=first.stream())
    other = await verifier.add_other(oobi=_canned_oobi(canned, first.aid), timeout=2.0)

    forked = first.forked_with(trunk.interact(data=[{"d": "E" + "B" * 43}]))
    canned.set(canned.aids[0], CANNED, body=forked.stream())
    with raises_code(errors.DUPLICITY) as caught:
        await other.refresh(timeout=2.0)
    assert caught.value.retryable is False


# --- the superseded-seal scan, at its edges ---

class _Kels:
    def __init__(self, entries):
        self.entries = entries

    def getAllItemIter(self, keys):
        return iter(self.entries)

    def getLast(self, keys, on):
        return [dig for _, sn, dig in self.entries if sn == on][-1]


class _Store:
    def __init__(self, *, kevers, kels, evts):
        self.kevers, self.kels, self.evts = kevers, _Kels(kels), evts


def test_an_issuer_with_no_key_history_has_nothing_superseded():
    from heti.anchored.produce import verifying

    store = _Store(kevers={}, kels=[], evts=None)
    assert verifying._seals(store, "EIssuer") == (frozenset(), {})


def test_a_superseded_entry_whose_event_is_gone_carries_no_seal():
    """An index entry without its event body seals nothing; the scan reads on rather than fail."""
    from types import SimpleNamespace

    from heti.anchored.produce import verifying

    store = _Store(kevers={"EIssuer": SimpleNamespace(sn=0)},
                   kels=[(("EIssuer",), 0, "EHead"), (("EIssuer",), 1, "EStale")],
                   evts=SimpleNamespace(get=lambda keys: None))
    assert verifying._seals(store, "EIssuer") == (frozenset(), {})


def test_a_seal_whose_digest_is_not_a_string_names_nothing():
    """KERI accepts a seal with a list for its ``d``; it names no event and must not crash the
    scan that a refusal runs (hostile pass on bakobo/heti#44)."""
    from types import SimpleNamespace

    from heti.anchored.produce import verifying

    stale = SimpleNamespace(said="EStale", sad={"a": [{"d": []}, {"d": "ESaid"}]})
    store = _Store(kevers={"EIssuer": SimpleNamespace(sn=0)},
                   kels=[(("EIssuer",), 0, "EHead"), (("EIssuer",), 1, "EStale")],
                   evts=SimpleNamespace(get=lambda keys: stale if keys[1] == "EStale" else None))
    assert verifying._seals(store, "EIssuer") == (frozenset(), {"ESaid": (1, "EStale")})
