"""An answer is credited only for events whose bytes are the ones keripy verified (@9h5punc5).

F-B3DT, found by a hostile pass on imbu's land of the heti pin and reproduced at heti 1e6839bc: the
skim dropped a key event by the prefix, sequence number and SAID it CLAIMED, and the credit rule
read those claims, so a body of about 90 bytes with no keys and no signatures, naming only the AID,
counted as a corroborating witness answer. A self-addressing inception's SAID is the AID, which is
in the URL being asked, so the forger needed to know nothing else.
"""

import json
from dataclasses import replace

import pytest

from heti.anchored import produce
from heti.anchored.produce import errors
from heti.anchored.produce import lockbox as boxing
from heti.testing import Baseline

from .test_anchor import A_DIGEST
from .witnesses import Pool, settle


@pytest.fixture
def box(home, passcode, recovery):
    with produce.Lockbox.create(path=home, passcode=passcode, timeout=8.0,
                                recovery=recovery) as opened:
        yield opened


def _hold(box, material):
    with box._locks.environment:
        boxing._absorb_replies(box._hby.db, material.stream())


def _absorb(box, stream):
    with box._locks.environment:
        return boxing._absorb_replies(box._hby.db, stream)


def _stub(aid: str, sn: int = 0, said: str | None = None, ilk: str = "icp") -> bytes:
    """A key event body naming what it claims and nothing else: no keys, no signatures."""
    body = json.dumps({"v": "KERI10JSON000000_", "t": ilk, "d": said or aid, "i": aid,
                       "s": f"{sn:x}"}, separators=(",", ":"))
    return body.replace("000000", f"{len(body):06x}").encode()


# --- the regression: repro_b ---


def test_an_unsigned_body_naming_only_the_aid_is_not_credited(box):
    """THE REGRESSION (F-B3DT). Held, then answered by a stub claiming the held inception.
    It is not skimmed, keripy does not take it, and neither credit rule counts it."""
    held = Baseline.inception(witnesses=0).interact().interact()
    _hold(box, held)
    db, stub = box._hby.db, _stub(held.aid)

    assert boxing._skim(db, stub).messages, "a body that is not the held one is not skimmed"
    carried = _absorb(box, stub)

    head = box._held_head(held.aid)
    assert not boxing._credits(db, held.aid, stub, carried, since=None, head=head)
    assert not boxing._credits(db, held.aid, stub, carried, since=5, head=head)
    assert boxing._accepted(db, held.aid, carried) == 0


def test_a_genuine_replay_still_corroborates_and_is_still_skimmed_whole(box):
    """The property @557x8ypw exists for is kept: re-delivering the genuine KEL hands keripy
    nothing, and it counts."""
    held = Baseline.inception(witnesses=0).interact().interact()
    _hold(box, held)
    db = box._hby.db

    assert boxing._skim(db, held.stream()).messages == ()
    carried = _absorb(box, held.stream())

    assert boxing._credits(db, held.aid, b"", carried, since=None,
                           head=box._held_head(held.aid))
    assert boxing._accepted(db, held.aid, carried) == 3


def test_a_body_claiming_a_held_said_with_other_bytes_is_handed_to_keripy(box):
    held = Baseline.inception(witnesses=0).interact().interact()
    _hold(box, held)
    db = box._hby.db
    stream = held.stream()
    at = stream.index(b'"p":"') + len(b'"p":"') + 43  # the last character of the first prior
    tampered = stream[:at] + (b"A" if stream[at:at + 1] != b"A" else b"B") + stream[at + 1:]
    assert tampered != stream and len(tampered) == len(stream)

    skimmed = boxing._skim(db, tampered)

    assert len(skimmed.messages) == 1, "only the event whose bytes differ goes to keripy"
    assert not boxing._credits(db, held.aid, b"", _absorb(box, tampered), since=None,
                               head=box._held_head(held.aid))


def test_a_forged_copy_of_an_event_another_witness_just_supplied_does_not_count(box):
    """The genuine new event arrives in one answer; a second answer claims its SAID with a
    stub. The claim is in the KEL by then, and the stub still counts for nothing."""
    trunk = Baseline.inception(witnesses=0).interact()
    grown = trunk.interact()
    _hold(box, trunk)
    db = box._hby.db
    assert boxing._credits(db, grown.aid, b"", _absorb(box, grown.stream()), since=None,
                           head=box._held_head(grown.aid))
    said = db.kels.getLast(keys=grown.aid, on=2)
    said = said.decode() if isinstance(said, bytes) else said

    forged = _stub(grown.aid, sn=2, said=said, ilk="ixn")
    carried = _absorb(box, forged)

    assert not boxing._credits(db, grown.aid, forged, carried, since=2,
                                head=box._held_head(grown.aid))


def test_a_new_event_keripy_refuses_is_not_accepted_however_its_said_reads(box):
    held = Baseline.inception(witnesses=0).interact()
    _hold(box, held)
    forged = _stub(held.aid, sn=2, said="E" + "f" * 43, ilk="ixn")

    carried = _absorb(box, forged)

    assert boxing._accepted(box._hby.db, held.aid, carried) == 0


# --- end to end: witnesses that answer with stubs do not corroborate a stale state ---


@pytest.fixture
def issuer(tmp_path, passcode, recovery):
    with produce.Lockbox.create(path=str(tmp_path / "issuer"), passcode=passcode,
                                timeout=8.0, recovery=recovery) as opened:
        yield opened


@pytest.fixture
async def pool():
    running = await Pool(count=2).start()
    try:
        yield running
    finally:
        await running.stop()


async def test_a_refresh_answered_only_by_stubs_fails_closed(
        box, issuer, pool, monkeypatch, raises_code):
    """Every designated witness URL answers with a stub naming the AID, while the real
    witnesses hold a newer event. Before the fix the refresh succeeded on the stale state."""
    witnesses = tuple([await issuer.learn_witness(oobi=pool.oobi(aid)) for aid in pool.aids])
    facet = await issuer.mint(witnesses=witnesses, toad=2, alias="issuer")
    for aid in pool.aids:
        await box.learn_witness(oobi=pool.oobi(aid))
    await settle()
    contact = await box.add_other(
        oobi=f"{pool.relays[witnesses[0]].url}oobi/{facet.aid}/witness/{witnesses[0]}")
    await facet.anchor(seals=({"d": A_DIGEST},))
    await settle()

    async def stubbed(url, timeout):
        return _stub(facet.aid)

    monkeypatch.setattr(boxing, "_fetch", stubbed)
    with raises_code(errors.OOBI_UNANSWERED):
        await contact.refresh(timeout=8.0)
    assert box._hby.kevers[facet.aid].sn == 0


async def test_genuine_witnesses_still_corroborate_a_refresh(box, issuer, pool):
    witnesses = tuple([await issuer.learn_witness(oobi=pool.oobi(aid)) for aid in pool.aids])
    facet = await issuer.mint(witnesses=witnesses, toad=2, alias="issuer")
    for aid in pool.aids:
        await box.learn_witness(oobi=pool.oobi(aid))
    await settle()
    contact = await box.add_other(
        oobi=f"{pool.relays[witnesses[0]].url}oobi/{facet.aid}/witness/{witnesses[0]}")
    for _ in range(2):
        await facet.anchor(seals=({"d": A_DIGEST},))
    await settle()

    assert (await contact.refresh(timeout=8.0)).sn == 2
    assert (await contact.refresh(timeout=8.0)).sn == 2, "and again, with nothing new"


def test_a_decoy_identifier_held_too_cannot_stand_in(box):
    """Unchanged from @6nwugfvw's rule, pinned here beside the new one."""
    held = Baseline.inception(witnesses=0).interact()
    decoy = replace(Baseline.inception(witnesses=0), salt=b"somebody else!!!")
    _hold(box, held)
    _hold(box, decoy)

    assert not boxing._credits(box._hby.db, held.aid, b"", _absorb(box, decoy.stream()),
                               since=None, head=box._held_head(held.aid))
