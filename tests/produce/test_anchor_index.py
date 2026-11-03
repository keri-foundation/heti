"""Vetting a registry event finds its anchor through the seal index, by digest (@8rsvyujq).

Measured for witness-kel-growth-2 offline from a keri-bench fill's stores: the fork's
``regeventing._scanKel`` read the issuer's KEL forward from sn 0 for every chain event the Observer
vetted, so one head cost about 0.1 ms times its anchor's sequence number (1.9 s at sn 13,774) and a
full batch of N heads cost N squared over 2 of them. The replacement answers exactly as the walk
does, which the equivalence tests hold it to, and reads what is new rather than the KEL.
"""

import pytest
from keri.acdc import regeventing
from keri.core import coring

from heti.anchored import produce
from heti.anchored.produce import keripatch

from .test_recheck_after_recovery import _recover

NONE = dict(witnesses=(), toad=0)


@pytest.fixture
def box(home, passcode, recovery):
    with produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery) as opened:
        yield opened


def _said(label: str) -> str:
    return coring.Diger(ser=label.encode()).qb64


def _named(keys) -> tuple:
    """A store key as strings, whichever of str or bytes the caller read it with."""
    return tuple(part.decode() if isinstance(part, bytes) else part for part in keys)


def _agree(db, pre, said):
    ours = keripatch.anchoring_scan(db, pre, said)
    theirs = keripatch.ORIGINAL_SCAN(db, pre, said)
    assert ours == theirs, f"the answers differ for {said}"
    return ours


class _Reads:
    """Counts one prefix's key events read out of the store."""

    def __init__(self, box, aid, monkeypatch):
        self.count = 0
        evts = box._hby.db.evts
        original = evts.get
        prefix = aid.encode()

        def counting(keys, *args, **kwargs):
            top = keys[0] if isinstance(keys, tuple) else keys
            if (top.encode() if isinstance(top, str) else bytes(top)) == prefix:
                self.count += 1
            return original(keys, *args, **kwargs)

        monkeypatch.setattr(evts, "get", counting)


def test_the_anchor_scan_replacement_is_installed():
    assert regeventing._scanKel is keripatch.anchoring_scan


async def test_the_index_agrees_with_keripys_walk_for_every_digest(box):
    """Every seal shape sealDigests reads (event seal, digest seal), a digest sealed twice (the
    first event carrying it wins, as in the walk), and one never sealed."""
    issuer = await box.mint(**NONE)
    saids = [_said(f"tel{n}") for n in range(6)]
    for n, said in enumerate(saids):
        seal = {"i": _said("reg"), "s": f"{n:x}", "d": said} if n % 2 else {"d": said}
        await issuer.anchor(seals=(seal,))
    await issuer.anchor(seals=({"d": saids[2]}, {"d": _said("other")}))
    db = box._hby.db
    for said in (*saids, _said("other"), _said("never")):
        _agree(db, issuer.aid, said)
    assert _agree(db, issuer.aid, saids[2])[0] == 3, "the first event carrying it, as keripy"
    assert _agree(db, issuer.aid, _said("never")) is None
    assert _agree(db, "E" + "A" * 43, saids[0]) is None, "a prefix with no KEL"


async def test_an_anchor_written_after_the_index_was_built_is_found(box):
    issuer = await box.mint(**NONE)
    early, late = _said("early"), _said("late")
    await issuer.anchor(seals=({"d": early},))
    db = box._hby.db
    assert _agree(db, issuer.aid, early) is not None
    assert _agree(db, issuer.aid, late) is None
    await issuer.anchor(seals=({"d": late},))
    assert _agree(db, issuer.aid, late) == (issuer.key_state.sn, issuer.key_state.said)


async def test_a_lookup_reads_what_is_new_not_the_kel(box, monkeypatch):
    """THE BOUND. Once the index has seen the KEL, finding the newest anchor reads the events
    written since and the one it confirms, where the walk reads every event below it."""
    issuer = await box.mint(**NONE)
    for n in range(40):
        await issuer.anchor(seals=({"d": _said(f"old{n}")},))
    db = box._hby.db
    assert keripatch.anchoring_scan(db, issuer.aid, _said("old0")) is not None
    newest = _said("newest")
    await issuer.anchor(seals=({"d": newest},))
    reads = _Reads(box, issuer.aid, monkeypatch)

    assert keripatch.anchoring_scan(db, issuer.aid, newest)[0] == issuer.key_state.sn
    assert reads.count <= 2, reads.count

    reads.count = 0
    assert keripatch.ORIGINAL_SCAN(db, issuer.aid, newest)[0] == issuer.key_state.sn
    assert reads.count > 40, "keripy's walk reads every event below the anchor"


async def test_a_miss_reads_nothing_old(box, monkeypatch):
    """A head anchored past the held KEL was the costliest case: the walk read the whole KEL to
    find nothing, then every other KEL the database holds."""
    issuer = await box.mint(**NONE)
    for n in range(40):
        await issuer.anchor(seals=({"d": _said(f"old{n}")},))
    db = box._hby.db
    assert keripatch.anchoring_scan(db, issuer.aid, _said("warm")) is None
    reads = _Reads(box, issuer.aid, monkeypatch)

    assert keripatch.anchoring_scan(db, issuer.aid, _said("absent")) is None
    assert reads.count == 0


async def test_an_anchor_in_interactions_a_recovery_superseded_is_no_longer_found(box):
    """A recovery rotation at sn 2 supersedes the interactions from there: an anchor that lived
    only in one of them is gone from the KEL the walk reads, and from the index too."""
    issuer = await box.mint(**NONE)
    kept, superseded = _said("kept"), _said("superseded")
    await issuer.anchor(seals=({"d": kept},))
    await issuer.anchor(seals=({"d": superseded},))
    await issuer.anchor(seals=({"d": _said("after")},))
    db = box._hby.db
    assert _agree(db, issuer.aid, superseded) == (2, db.kels.getLast(keys=issuer.aid, on=2))

    await _recover(box, issuer, at=2)

    assert _agree(db, issuer.aid, superseded) is None
    assert _agree(db, issuer.aid, kept)[0] == 1
    assert _agree(db, issuer.aid, _said("after")) is None


async def test_what_the_index_cannot_key_goes_to_keripys_walk(box, monkeypatch):
    """A SAID that is not a string, or a prefix that is not UTF-8, is answered by the walk."""
    issuer = await box.mint(**NONE)
    await issuer.anchor(seals=({"d": _said("e")},))
    db = box._hby.db
    walked = []
    original = keripatch.ORIGINAL_SCAN
    monkeypatch.setattr(keripatch, "ORIGINAL_SCAN",
                        lambda *args: walked.append(args) or original(*args))

    assert keripatch.anchoring_scan(db, issuer.aid, _said("e").encode()) is None
    assert keripatch.anchoring_scan(db, b"\xff\xfe", _said("e")) is None
    assert len(walked) == 2


def test_a_seal_digest_that_cannot_be_hashed_is_not_indexed():
    """sealDigests passes a mapping's d through whatever it is; a list there matches no SAID in the
    walk, and must not break the index."""

    class _Serder:
        sad = {"a": [{"d": ["not", "a", "digest"]}, {"d": "Edigest"}, "Ebare"]}

    assert keripatch._digests(_Serder()) == ("Edigest", "Ebare")


async def test_a_candidate_whose_body_is_gone_is_skipped_as_the_walk_skips_it(box, monkeypatch):
    """The index named sn 1 when it last read it; if that event's body cannot be read now, the
    walk passes over it and so does the replacement, finding the later event that carries the
    same digest."""
    issuer = await box.mint(**NONE)
    said = _said("twice")
    await issuer.anchor(seals=({"d": said},))
    await issuer.anchor(seals=({"d": said},))
    db = box._hby.db
    assert _agree(db, issuer.aid, said)[0] == 1
    gone = db.kels.getLast(keys=issuer.aid, on=1)
    evts = db.evts
    original = evts.get
    monkeypatch.setattr(evts, "get", lambda keys, *args, **kwargs: (
        None if tuple(keys) == (issuer.aid, gone) else original(keys, *args, **kwargs)))

    assert _agree(db, issuer.aid, said) == (2, issuer.key_state.said)


async def test_an_unreadable_event_below_the_anchor_fails_as_the_walk_fails(box, monkeypatch):
    """Codex's full pass on the land: an event whose read raises is not a missing body. The walk
    raises when it reaches one before an anchor, so the replacement must too, not skip it and
    accept a later seal."""
    issuer = await box.mint(**NONE)
    said = _said("late")
    await issuer.anchor(seals=({"d": _said("early")},))
    await issuer.anchor(seals=({"d": said},))
    db = box._hby.db
    broken = db.kels.getLast(keys=issuer.aid, on=1)
    evts = db.evts
    original = evts.get

    def failing(keys, *args, **kwargs):
        if _named(keys) == (issuer.aid, broken):
            raise OSError("unreadable")
        return original(keys, *args, **kwargs)

    monkeypatch.setattr(evts, "get", failing)

    with pytest.raises(OSError):
        keripatch.ORIGINAL_SCAN(db, issuer.aid, said)
    with pytest.raises(OSError):
        keripatch.anchoring_scan(db, issuer.aid, said)


async def test_an_unreadable_event_above_the_anchor_does_not_stop_finding_it(box, monkeypatch):
    """The walk stops at the anchor and never reads past it, so an unreadable event above the
    anchor changes nothing, and the replacement's index extension must not make it."""
    issuer = await box.mint(**NONE)
    said = _said("early")
    await issuer.anchor(seals=({"d": said},))
    await issuer.anchor(seals=({"d": _said("late")},))
    db = box._hby.db
    broken = db.kels.getLast(keys=issuer.aid, on=2)
    evts = db.evts
    original = evts.get

    def failing(keys, *args, **kwargs):
        if _named(keys) == (issuer.aid, broken):
            raise OSError("unreadable")
        return original(keys, *args, **kwargs)

    monkeypatch.setattr(evts, "get", failing)

    assert keripatch.ORIGINAL_SCAN(db, issuer.aid, said)[0] == 1
    assert keripatch.anchoring_scan(db, issuer.aid, said)[0] == 1
    monkeypatch.setattr(evts, "get", original)
    assert _agree(db, issuer.aid, _said("late"))[0] == 2, "the index resumes once it can read"
