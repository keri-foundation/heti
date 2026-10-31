"""An issuer's cost per act does not grow with the credentials it already holds (@7jv6je6c,
@2efs0w8j).

Measured for imbu-kel-growth: every issuance cloned the issuer's whole KEL into
``Issuance.kel``, and keripy's TEL anchor discovery walked the KEL from sn 0 for each TEL event,
so the thousandth credential paid for the 999 before it. The oracle here is a count rather than a
clock: how many of the issuer's key events an act reads out of the store, which a busy machine
cannot make flaky and which is exactly the quantity that grew.
"""

import pytest
from keri.core import coring
from keri.db import basing

from heti.anchored import produce
from heti.anchored.produce import errors, keripatch

from . import issuing
from .test_registries import ATTRS, SCHEMA_RAW

NONE = dict(witnesses=(), toad=0)


@pytest.fixture
def box(home, passcode, recovery):
    with produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery) as opened:
        yield opened


async def _parties(box):
    issuer = await box.mint(alias="issuer", **NONE)
    holder = await box.mint(alias="holder", **NONE)
    return issuer, holder, box.learn_schema(raw=SCHEMA_RAW)


class _Reads:
    """Counts the issuer's key events read out of the store while armed."""

    def __init__(self, box, aid, monkeypatch):
        self.count = 0
        self.armed = False
        evts = box._hby.db.evts
        original = evts.get
        prefix = aid.encode()

        def counting(keys, *args, **kwargs):
            top = keys[0] if isinstance(keys, tuple) else keys
            if self.armed and (top.encode() if isinstance(top, str) else bytes(top)) == prefix:
                self.count += 1
            return original(keys, *args, **kwargs)

        monkeypatch.setattr(evts, "get", counting)

    async def during(self, act):
        self.count, self.armed = 0, True
        try:
            result = await act()
        finally:
            self.armed = False
        return self.count, result


# --- @7jv6je6c: the KEL is read only when asked for ---


async def test_issuing_reads_the_same_number_of_key_events_whatever_the_issuer_holds(
        box, monkeypatch):
    """THE BOUND. The tenth issuance and the fiftieth read exactly as many of the issuer's key
    events, though the KEL has grown by forty events between them."""
    issuer, holder, schema = await _parties(box)
    reads = _Reads(box, issuer.aid, monkeypatch)

    async def issue():
        return await issuer.issue(schema=schema, attributes=ATTRS, issuee=holder.aid)

    for _ in range(9):
        await issue()
    early, _ = await reads.during(issue)
    for _ in range(40):
        await issue()
    late, _ = await reads.during(issue)
    assert issuer.key_state.sn >= 50
    assert late == early, f"issuance read {early} key events at sn 10 and {late} at sn 50"


async def test_revoking_reads_the_same_number_of_key_events_whatever_the_issuer_holds(
        box, monkeypatch):
    issuer, holder, schema = await _parties(box)
    issued = [await issuer.issue(schema=schema, attributes=ATTRS, issuee=holder.aid)
              for _ in range(45)]
    reads = _Reads(box, issuer.aid, monkeypatch)
    early, _ = await reads.during(lambda: issuer.revoke(said=issued[5].said))
    for issuance in issued[6:44]:
        await issuer.revoke(said=issuance.said)
    late, _ = await reads.during(lambda: issuer.revoke(said=issued[44].said))
    assert late == early, f"revocation read {early} key events early and {late} late"


async def test_an_issuances_kel_is_the_issuers_kel_when_it_is_read(box, monkeypatch):
    issuer, holder, schema = await _parties(box)
    reads = _Reads(box, issuer.aid, monkeypatch)
    _, issuance = await reads.during(
        lambda: issuer.issue(schema=schema, attributes=ATTRS, issuee=holder.aid))
    reads.armed = True
    assert issuance.kel == issuer.kel()
    assert issuance.kel.startswith(issuer.kel()[:4])
    assert isinstance(issuance.kel, bytes)


async def test_the_kel_is_cloned_once_however_often_it_is_read(box, monkeypatch):
    issuer, holder, schema = await _parties(box)
    issuance = await issuer.issue(schema=schema, attributes=ATTRS, issuee=holder.aid)
    reads = _Reads(box, issuer.aid, monkeypatch)
    reads.armed = True
    first = issuance.kel
    once = reads.count
    assert issuance.kel is first
    assert reads.count == once > 0


async def test_a_revocation_and_a_direct_issuance_carry_the_kel_the_same_way(box):
    issuer, holder, schema = await _parties(box)
    issuance = await issuer.issue(schema=schema, attributes=ATTRS, issuee=holder.aid)
    revocation = await issuer.revoke(said=issuance.said)
    assert revocation.kel == issuer.kel()
    direct = await issuer.issue_direct(schema=box.learn_schema(raw=issuing.direct(SCHEMA_RAW)),
                                       attributes=ATTRS)
    assert direct.kel == issuer.kel()


def test_an_artifact_built_with_bytes_keeps_them_as_given():
    built = produce.Issuance(acdc=b"a", chain=b"c", kel=b"k", said="E")
    assert built.kel == b"k"
    assert built == produce.Issuance(acdc=b"a", chain=b"c", kel=lambda: b"k", said="E")
    assert "kel=b'k'" in repr(built)


def test_an_artifact_is_still_frozen():
    built = produce.Issuance(acdc=b"a", chain=b"c", kel=b"k", said="E")
    with pytest.raises(AttributeError):
        built.kel = b"other"


def test_a_kel_that_is_neither_bytes_nor_a_callable_is_refused():
    with pytest.raises(TypeError):
        produce.Issuance(acdc=b"a", chain=b"c", kel="not bytes", said="E")


async def test_reading_the_kel_after_the_lockbox_closed_refuses_by_name(
        home, passcode, recovery, raises_code):
    with produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery) as box:
        issuer, holder, schema = await _parties(box)
        issuance = await issuer.issue(schema=schema, attributes=ATTRS, issuee=holder.aid)
    with raises_code(errors.LOCKBOX_CLOSED):
        issuance.kel


# --- @2efs0w8j: anchoring events are found through an index, as keripy would find them ---


def test_the_sealing_replacement_is_installed():
    assert basing.Baser.fetchLastSealingEventByEventSeal is keripatch.sealing_event


def _seal(registry: str, sn: int, said: str) -> dict:
    return {"i": registry, "s": f"{sn:x}", "d": said}


def _said(label: str) -> str:
    return coring.Diger(ser=label.encode()).qb64


def _agree(db, pre, seal, sn=0):
    ours = keripatch.sealing_event(db, pre, seal, sn)
    theirs = keripatch.ORIGINAL_SEALING(db, pre, seal, sn)
    assert (None if ours is None else ours.said) == (None if theirs is None else theirs.said), \
        f"the answers differ for {seal} from sn {sn}"
    return ours


async def test_the_index_agrees_with_keripys_walk_for_every_seal_and_every_start(box):
    issuer = await box.mint(**NONE)
    seals = [_seal(_said(f"r{n}"), n % 3, _said(f"e{n}")) for n in range(6)]
    for seal in seals:
        await issuer.anchor(seals=(seal,))
    await issuer.anchor(seals=(seals[2], {"d": _said("plain")}))  # the same seal, later
    db = box._hby.db
    for sn in range(issuer.key_state.sn + 2):
        for seal in (*seals, _seal(_said("never"), 0, _said("never"))):
            _agree(db, issuer.aid, seal, sn)
            _agree(db, issuer.aid.encode(), seal, sn)
    assert _agree(db, issuer.aid, seals[2]).sn == 3, "the first event carrying it, as keripy"
    assert _agree(db, issuer.aid, seals[2], 4).sn == issuer.key_state.sn


async def test_events_written_after_the_index_was_built_are_found(box):
    issuer = await box.mint(**NONE)
    early = _seal(_said("r"), 0, _said("early"))
    await issuer.anchor(seals=(early,))
    db = box._hby.db
    assert _agree(db, issuer.aid, early) is not None
    late = _seal(_said("r"), 1, _said("late"))
    assert _agree(db, issuer.aid, late) is None
    await issuer.anchor(seals=(late,))
    assert _agree(db, issuer.aid, late).sn == issuer.key_state.sn


async def test_an_event_short_of_toad_is_passed_over_as_keripy_passes_it(box, monkeypatch):
    issuer = await box.mint(**NONE)
    seal = _seal(_said("r"), 0, _said("twice"))
    await issuer.anchor(seals=(seal,))
    short = box._hby.kevers[issuer.aid].serder.said
    await issuer.anchor(seals=(seal,))
    db = box._hby.db
    witnessed = basing.Baser.fullyWitnessed
    monkeypatch.setattr(basing.Baser, "fullyWitnessed",
                        lambda self, serder: serder.said != short and witnessed(self, serder))
    assert _agree(db, issuer.aid, seal).sn == issuer.key_state.sn


async def test_seals_of_another_shape_and_unknown_prefixes_find_nothing(box):
    issuer = await box.mint(**NONE)
    seal = _seal(_said("r"), 0, _said("e"))
    await issuer.anchor(seals=(seal,))
    db = box._hby.db
    reordered = {"d": seal["d"], "i": seal["i"], "s": seal["s"]}
    for odd in ({"d": seal["d"]}, reordered):
        assert _agree(db, issuer.aid, odd) is None
    assert _agree(db, "E" + "A" * 43, seal) is None


async def test_a_seal_with_an_unhashable_value_is_answered_by_keripys_own_walk(box):
    issuer = await box.mint(**NONE)
    await issuer.anchor(seals=(_seal(_said("r"), 0, _said("e")),))
    assert _agree(box._hby.db, issuer.aid, {"i": ["a list"], "s": "0", "d": _said("e")}) is None


async def test_a_start_that_is_not_a_plain_sequence_number_goes_to_keripy(box):
    issuer = await box.mint(**NONE)
    seal = _seal(_said("r"), 0, _said("e"))
    await issuer.anchor(seals=(seal,))
    assert _agree(box._hby.db, issuer.aid, seal, True) is not None


class _Kel:
    """A KEL the index can be pointed at, whose history a test may rewrite as a recovery would.

    Each event is (said, seals, establishment); seals of None is an event whose body is missing.
    """

    def __init__(self, *events):
        self.events = list(events)
        self.read = 0

    def last(self, on):
        return self.events[on][0] if 0 <= on < len(self.events) else None

    def items(self, start):
        for on in range(start, len(self.events)):
            self.read += 1
            yield on, self.events[on][0], self.events[on][1]

    def seals_at(self, on):
        self.read += 1
        return self.events[on][1] if 0 <= on < len(self.events) else None

    def establishment(self):
        on = max(n for n, event in enumerate(self.events) if event[2])
        return on, self.events[on][0]


SEAL = ("Ereg", "0", "Etel")


def test_a_kel_rewritten_beneath_the_index_is_reindexed():
    kel = _Kel(("Eicp", (), True), ("Eone", (SEAL,), False))
    index = keripatch.SealIndex()
    assert index.lookup(kel, SEAL, 0) == [1]
    # Recovered: a rotation at sn 1 supersedes the interaction event the index holds there.
    kel.events = [("Eicp", (), True), ("Erot", (), True), ("Ethree", (SEAL,), False)]
    assert index.lookup(kel, SEAL, 0) == [2]
    kel.events = [("Eicp", (SEAL,), True)]  # shorter than the index
    assert index.lookup(kel, SEAL, 0) == [0]
    assert index.lookup(kel, SEAL, 1) == []


def test_a_rotation_after_the_indexed_history_extends_the_index_without_rereading_it():
    """An ordinary rotation adds an establishment event past what the index holds; nothing it
    holds was superseded, so only the new events are read (hostile pass 1, finding 1)."""
    events = [("Eicp", (), True)] + [(f"E{n}", (), False) for n in range(1, 1000)]
    kel = _Kel(*events)
    index = keripatch.SealIndex()
    assert index.lookup(kel, SEAL, 0) == []
    kel.events += [("Erot", (), True), ("Eafter", (SEAL,), False)]
    kel.read = 0
    assert index.lookup(kel, SEAL, 0) == [1001]
    assert kel.read == 2


def test_an_event_whose_body_was_missing_is_indexed_once_it_is_there():
    """keripy's walk skips a missing body and finds it once restored; so must the index
    (hostile pass 1, finding 2)."""
    kel = _Kel(("Eicp", (), True), ("Eone", None, False), ("Etwo", (), False))
    index = keripatch.SealIndex()
    assert index.lookup(kel, SEAL, 0) == []
    assert index.lookup(kel, SEAL, 0) == [], "still missing, still a gap"
    kel.events[1] = ("Eone", (SEAL,), False)
    assert index.lookup(kel, SEAL, 0) == [1]
    kel.read = 0
    assert index.lookup(kel, SEAL, 0) == [1]
    assert kel.read == 0, "a gap once filled is not read again"


async def test_a_restored_event_body_is_found_as_keripy_finds_it(box):
    issuer = await box.mint(**NONE)
    seal = _seal(_said("r"), 0, _said("e"))
    await issuer.anchor(seals=(seal,))
    db = box._hby.db
    preb, said = issuer.aid.encode(), box._hby.kevers[issuer.aid].serder.said
    body = db.evts.get(keys=(preb, said))
    db.evts.rem(keys=(preb, said))
    assert _agree(db, issuer.aid, seal) is None
    db.evts.put(keys=(preb, said), val=body)
    assert _agree(db, issuer.aid, seal) is not None


async def test_a_prefix_that_is_not_utf8_finds_nothing_as_keripy_finds_nothing(box):
    """hostile pass 1, finding 4: refused the way keripy's own walk refuses it."""
    issuer = await box.mint(**NONE)
    seal = _seal(_said("r"), 0, _said("e"))
    await issuer.anchor(seals=(seal,))
    assert _agree(box._hby.db, b"\xff", seal) is None


def test_a_seal_in_an_event_whose_value_cannot_be_hashed_is_not_indexed():
    """keripy would compare such a seal and never match a well-formed one, so it is skipped."""
    seal = {"i": "Ereg", "s": "0", "d": "Etel"}
    assert list(keripatch._keyed([{"i": ["a list"], "s": "0", "d": "Etel"}, seal])) == [
        ("Ereg", "0", "Etel")]


async def test_a_candidate_that_is_no_longer_the_last_event_at_its_sn_is_not_trusted(
        box, monkeypatch):
    issuer = await box.mint(**NONE)
    seal = _seal(_said("r"), 0, _said("e"))
    await issuer.anchor(seals=(seal,))
    db = box._hby.db
    assert keripatch.sealing_event(db, issuer.aid, seal) is not None
    anchored = issuer.key_state.sn
    real = db.kels.getLast
    monkeypatch.setattr(db.kels, "getLast", lambda keys, on=0: None if on == anchored
                        else real(keys=keys, on=on))
    assert keripatch.sealing_event(db, issuer.aid, seal) is None


async def test_an_event_body_that_cannot_be_read_is_skipped_as_keripy_skips_it(box, monkeypatch):
    """land hostile pass 2, finding 1: keripy's walk skips an event whose body fails to read, so
    the index treats it as missing rather than letting the failure escape."""
    issuer = await box.mint(**NONE)
    seal = _seal(_said("r"), 0, _said("e"))
    await issuer.anchor(seals=(seal,))
    db = box._hby.db
    said = box._hby.kevers[issuer.aid].serder.said
    real = db.evts.get

    def broken(keys, *args, **kwargs):
        if keys[1] in (said, said.encode()):
            raise ValueError("a body that does not parse")
        return real(keys, *args, **kwargs)

    monkeypatch.setattr(db.evts, "get", broken)
    assert _agree(db, issuer.aid, seal) is None
    assert _agree(db, issuer.aid, seal) is None, "still unreadable on the gap's retry"
    monkeypatch.setattr(db.evts, "get", real)
    assert _agree(db, issuer.aid, seal) is not None
