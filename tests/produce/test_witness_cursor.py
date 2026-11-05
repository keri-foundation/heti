"""A refresh asks each witness only for what it first-saw past heti's cursor (@6nwugfvw).

Measured for witness-kel-growth from keri-bench's bench-targets-2: every refresh downloaded the
issuer's whole KEL from each witness it asked, and a witness builds that answer synchronously at
about 0.45 ms an event, so near 22,000 events one fetch passed the 10 s deadline, abandoned answers
piled up on the witness, and it grew to 8.4 GB. @557x8ypw made the consumer's replay cost what is
new; this makes the witness's answer cost what is new.

The oracle is what crossed the wire, observed at heti's one fetch seam: which URL each witness was
asked, and how many of the contact's key events came back. A clock cannot be flaky about either.
"""

import asyncio
from dataclasses import replace

import httpx
import pytest
from keri.app import indirecting

from heti.anchored import produce
from heti.anchored.produce import errors, keripatch
from heti.anchored.produce import lockbox as boxing

from .test_anchor import A_DIGEST
from .test_recheck_after_recovery import _recover
from .witnesses import Pool, settle


@pytest.fixture
def box(home, passcode, recovery):
    with produce.Lockbox.create(path=home, passcode=passcode, timeout=8.0,
                                recovery=recovery) as opened:
        yield opened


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


class _Wire:
    """Every fetch heti makes, with how many of one identifier's key events each answer carried."""

    def __init__(self, box, monkeypatch):
        self.db = box._hby.db
        self.asked = []
        original = boxing._fetch

        async def recording(url, timeout):
            content = await original(url, timeout)
            self.asked.append((url, content))
            return content

        monkeypatch.setattr(boxing, "_fetch", recording)

    def events(self, aid):
        return [sum(1 for prefix, _, _ in boxing._skim(self.db, content).carried if prefix == aid)
                for _, content in self.asked]

    def urls(self):
        return [url for url, _ in self.asked]

    def kinds(self):
        """Each fetch as what was asked: a first-seen ``fn`` query, an ``sn`` query, or an OOBI."""
        return ["oobi" if "/oobi/" in url else "sn" if "&sn=" in url else "fn"
                for url in self.urls()]


async def _scene(box, issuer, pool, *, events=0):
    """An issuer designating both witnesses at toad 2, met by ``box`` through the first."""
    witnesses = tuple([await issuer.learn_witness(oobi=pool.oobi(aid)) for aid in pool.aids])
    facet = await issuer.mint(witnesses=witnesses, toad=2, alias="issuer")
    for aid in pool.aids:
        await box.learn_witness(oobi=pool.oobi(aid))
    for _ in range(events):
        await facet.anchor(seals=({"d": A_DIGEST},))
    await settle()
    oobi = f"{pool.relays[witnesses[0]].url}oobi/{facet.aid}/witness/{witnesses[0]}"
    contact = await box.add_other(oobi=oobi, alias="issuer")
    return facet, witnesses, contact


async def _grow(facet, count):
    for _ in range(count):
        await facet.anchor(seals=({"d": A_DIGEST},))
    await settle()


# --- the bound: a refresh asks each witness for what it first-saw since ---


async def test_a_refresh_asks_each_witness_only_for_what_it_first_saw_since(
        box, issuer, pool, monkeypatch):
    """THE BOUND. After 20 events and then 3 more, each witness is asked from one before the
    count it has already served, and answers with the event heti took from it last and the 3 new
    ones — not the 24 it holds."""
    facet, witnesses, contact = await _scene(box, issuer, pool, events=20)
    wire = _Wire(box, monkeypatch)
    await _grow(facet, 3)

    state = await contact.refresh(timeout=8.0)

    assert state.sn == 23
    for witness in witnesses:
        url = pool.relays[witness].url
        assert f"{url}query?typ=kel&pre={facet.aid}&fn=20" in wire.urls(), wire.urls()
    assert wire.events(facet.aid) == [4, 4], "each witness served what was new, and only that"


async def test_a_refresh_with_nothing_new_is_answered_with_the_one_event_and_corroborates(
        box, issuer, pool, monkeypatch):
    facet, witnesses, contact = await _scene(box, issuer, pool, events=2)
    wire = _Wire(box, monkeypatch)

    state = await contact.refresh(timeout=8.0)

    assert state.sn == 2
    assert all("/query?" in url for url in wire.urls()), wire.urls()
    assert wire.events(facet.aid) == [1, 1]
    assert box._silence[facet.aid] == ()


async def test_the_cursor_carries_forward_across_refreshes(box, issuer, pool, monkeypatch):
    facet, witnesses, contact = await _scene(box, issuer, pool, events=1)
    for grown in (2, 5):
        await _grow(facet, grown)
        await contact.refresh(timeout=8.0)
    wire = _Wire(box, monkeypatch)
    await _grow(facet, 1)

    assert (await contact.refresh(timeout=8.0)).sn == 9
    assert all(url.endswith("&fn=8") for url in wire.urls()), wire.urls()


# --- the property that rules out a sequence-number cursor ---


async def test_a_recovery_below_the_held_head_is_delivered_through_the_cursor(
        box, issuer, pool, monkeypatch):
    """The case @557x8ypw rejected an sn cursor for. The consumer holds two interactions a thief
    made with the stolen key; the controller recovers at the first of them, so the KEL it stands
    on ends below the held head. A witness first-sees the recovery after the events it supersedes,
    so asking each witness from its cursor delivers it, and the consumer takes it up."""
    facet, witnesses, contact = await _scene(box, issuer, pool, events=1)
    await _grow(facet, 2)  # the thief's two interactions, at 2 and 3
    assert (await contact.refresh(timeout=8.0)).sn == 3
    wire = _Wire(box, monkeypatch)

    await _recover(issuer, facet, at=2)
    await settle()
    state = await contact.refresh(timeout=8.0)

    assert (state.sn, state.latest_ilk) == (2, "rot")
    assert all("fn=3" in url for url in wire.urls()), wire.urls()
    assert wire.events(facet.aid) == [2, 2], "the thief's last event, then the recovery"


# --- a witness that cannot or will not honour the cursor ---


async def test_a_witness_that_ignores_fn_answers_whole_and_still_corroborates(
        box, issuer, monkeypatch):
    """A stock keripy witness: fn is ignored and the whole history comes back, carrying the
    inception, so it is judged as every answer was before and the refresh succeeds. The pool is
    stood up after keripy's own endpoint is restored, because falcon binds a resource's methods
    when the route is added."""
    monkeypatch.setattr(indirecting.QueryEnd, "on_get", keripatch.ORIGINAL_QUERY)
    stock = await Pool(count=2).start()
    try:
        facet, witnesses, contact = await _scene(box, issuer, stock, events=4)
        await _grow(facet, 2)
        wire = _Wire(box, monkeypatch)

        state = await contact.refresh(timeout=8.0)

        assert state.sn == 6
        assert all("/query?" in url for url in wire.urls())
        assert wire.events(facet.aid) == [7, 7]
        assert box._cursors[(facet.aid, witnesses[0])].count == 7
    finally:
        await stock.stop()


async def test_a_witness_that_does_not_serve_the_query_is_asked_its_oobi_instead(
        box, issuer, pool, monkeypatch):
    """A witness that answers the KEL query with 404, a server that never had the route, can do no
    better than its whole OOBI, so that is what it is asked. Unlike a failure to arrive
    (@2vdu69r6), an answered refusal is a fact about the witness."""
    facet, witnesses, contact = await _scene(box, issuer, pool, events=2)
    original = boxing._fetch

    async def no_query(url, timeout):
        if "/query?" in url:
            request = httpx.Request("GET", url)
            refusal = httpx.HTTPStatusError("404 Not Found", request=request,
                                            response=httpx.Response(404, request=request))
            raise errors.OOBI_UNANSWERED(oobi=url, cause="HTTPStatusError") from refusal
        return await original(url, timeout)

    monkeypatch.setattr(boxing, "_fetch", no_query)
    wire = _Wire(box, monkeypatch)
    await _grow(facet, 1)

    state = await contact.refresh(timeout=8.0)

    assert state.sn == 3
    assert all("/oobi/" in url for url in wire.urls())


async def test_an_event_past_the_held_head_that_keripy_rejects_neither_credits_nor_contradicts(
        box, issuer, pool, monkeypatch):
    """@6x6gfmql. Only the prefix keripy verified, up to the head heti held, is credited: an
    answer that reaches the head and then carries an event keripy refused is still an answer,
    and the refused event is not taken up."""
    facet, witnesses, contact = await _scene(box, issuer, pool, events=2)
    original = boxing._fetch

    async def forged(url, timeout):
        content = await original(url, timeout)
        if "/query?" in url:
            return content.replace(b'"s":"3"', b'"s":"9"', 1)
        return content

    await _grow(facet, 1)
    monkeypatch.setattr(boxing, "_fetch", forged)

    state = await contact.refresh(timeout=8.0)

    assert state.sn == 2, "the forged event was not taken up"
    assert box._silence[facet.aid] == ()


# --- a witness whose log no longer continues from the cursor (land hostile pass 1) ---


async def test_an_answer_that_does_not_open_with_the_last_event_taken_is_asked_by_sequence_number(
        box, issuer, pool, monkeypatch):
    """A witness restored from a backup may first-see a recovery at an ordinal below the cursor,
    so the event at the cursor is no longer the one heti took there. That is not by itself a
    break (@6x6gfmql): the witness is asked by sequence number from the cursor's event, which
    does not depend on first-seen order, and nothing is asked whole. Modelled by asking each
    witness one ordinal later than heti meant, so the first-seen answer opens on another event."""
    facet, witnesses, contact = await _scene(box, issuer, pool, events=3)
    original = boxing._fetch

    async def shifted(url, timeout):
        if "&fn=" in url:
            base, fn = url.rsplit("&fn=", 1)
            url = f"{base}&fn={int(fn) + 1}"
        return await original(url, timeout)

    monkeypatch.setattr(boxing, "_fetch", shifted)
    wire = _Wire(box, monkeypatch)
    await _grow(facet, 2)

    state = await contact.refresh(timeout=8.0)

    assert state.sn == 5
    assert wire.kinds() == ["fn", "sn", "fn", "sn"], wire.urls()
    assert f"{pool.relays[witnesses[0]].url}query?typ=kel&pre={facet.aid}&sn=3" in wire.urls()
    assert (facet.aid, witnesses[0]) not in box._cursors, (
        "first-seen order is what is in doubt, so the next ask is seeded from the held head")


async def test_an_empty_answer_from_a_cursor_is_asked_by_sequence_number(
        box, issuer, pool, monkeypatch):
    """A 204, or a 200 with nothing in it, opens with no event at all, which is the same miss."""
    facet, witnesses, contact = await _scene(box, issuer, pool, events=2)
    original = boxing._fetch

    async def emptied(url, timeout):
        if "&fn=" in url:
            return b""
        return await original(url, timeout)

    monkeypatch.setattr(boxing, "_fetch", emptied)
    wire = _Wire(box, monkeypatch)
    await _grow(facet, 1)

    assert (await contact.refresh(timeout=8.0)).sn == 3
    assert wire.kinds() == ["fn", "sn", "fn", "sn"], wire.urls()


async def test_an_answer_by_sequence_number_that_opens_on_another_event_is_asked_whole(
        box, issuer, pool, monkeypatch):
    """A witness that answers by sequence number with some other event at the cursor's place
    is a break in what it holds, and only then is its whole OOBI asked (@6x6gfmql)."""
    facet, witnesses, contact = await _scene(box, issuer, pool, events=3)
    original = boxing._fetch

    async def shifted(url, timeout):
        for key in ("&fn=", "&sn="):
            if key in url:
                base, at = url.rsplit(key, 1)
                url = f"{base}{key}{int(at) + 1}"
        return await original(url, timeout)

    monkeypatch.setattr(boxing, "_fetch", shifted)
    wire = _Wire(box, monkeypatch)
    await _grow(facet, 2)

    assert (await contact.refresh(timeout=8.0)).sn == 5
    assert wire.kinds() == ["fn", "sn", "oobi", "fn", "sn", "oobi"], wire.urls()
    assert box._cursors[(facet.aid, witnesses[0])].count == 6


async def test_a_witness_behind_the_held_head_is_never_asked_whole(
        box, issuer, pool, monkeypatch, raises_code):
    """THE BENCH'S RESTART (@6x6gfmql). A witness whose store filled holds less than heti does,
    so it answers the seeded ask with nothing and holds no event at the held sequence number.
    It has nothing to add: it counts as not having answered, it keeps its cursor, and its whole
    KEL, which at 40,000 events could not arrive in time, is never asked. Modelled by asking the
    first witness for nothing first-seen and for a sequence number it does not hold."""
    facet, witnesses, contact = await _scene(box, issuer, pool, events=2)
    behind = pool.relays[witnesses[0]].url
    held = box._cursors[(facet.aid, witnesses[0])]
    original = boxing._fetch
    asked = []

    async def lagging(url, timeout):
        asked.append(url)
        if url.startswith(behind) and "&fn=" in url:
            return b""
        if url.startswith(behind) and "&sn=" in url:
            base, at = url.rsplit("&sn=", 1)
            url = f"{base}&sn={int(at) + 50}"
        return await original(url, timeout)

    monkeypatch.setattr(boxing, "_fetch", lagging)
    await _grow(facet, 1)

    with raises_code(errors.PENDING_CORROBORATION):
        await contact.refresh(timeout=8.0)
    assert not [url for url in asked if url.startswith(behind) and "/oobi/" in url], asked
    assert [url for url in asked if url.startswith(behind) and "&sn=" in url], asked
    assert box._cursors[(facet.aid, witnesses[0])] == held, "the cursor stayed where it was"


async def test_an_answer_by_sequence_number_with_nothing_in_it_is_behind_not_a_break(
        box, issuer, pool, monkeypatch, raises_code):
    """Kimi on @6x6gfmql: only an answer opening on another event is a break. One with no event
    of the identifier in it has nothing to add, as a witness that answers 400 has nothing, so it
    counts as not having answered and nothing whole is asked of it."""
    facet, witnesses, contact = await _scene(box, issuer, pool, events=2)
    behind = pool.relays[witnesses[0]].url
    original = boxing._fetch
    asked = []

    async def empty(url, timeout):
        asked.append(url)
        if url.startswith(behind) and "/query?" in url:
            return b""
        return await original(url, timeout)

    monkeypatch.setattr(boxing, "_fetch", empty)
    await _grow(facet, 1)

    with raises_code(errors.PENDING_CORROBORATION):
        await contact.refresh(timeout=8.0)
    assert not [url for url in asked if url.startswith(behind) and "/oobi/" in url], asked


async def test_an_answer_by_sequence_number_that_is_the_whole_kel_is_kept_as_one(
        box, issuer, pool, monkeypatch):
    """A witness that ignores the sequence number answers with its whole history, opening with
    the inception. That is a whole answer already in hand, so it is judged as one rather than
    fetched a second time from the OOBI (kimi on @6x6gfmql)."""
    facet, witnesses, contact = await _scene(box, issuer, pool, events=2)
    original = boxing._fetch

    async def stock(url, timeout):
        if "&fn=" in url:
            return b""
        if "&sn=" in url:
            url = url.rsplit("&sn=", 1)[0]
        return await original(url, timeout)

    monkeypatch.setattr(boxing, "_fetch", stock)
    wire = _Wire(box, monkeypatch)
    await _grow(facet, 1)

    assert (await contact.refresh(timeout=8.0)).sn == 3
    assert wire.kinds() == ["fn", "sn", "fn", "sn"], wire.urls()
    assert box._cursors[(facet.aid, witnesses[0])].count == 4, "placed from the whole answer"


# --- where a cursor may come from ---


async def test_a_host_that_is_not_the_witnesss_own_endpoint_places_no_cursor(
        box, issuer, pool):
    """The OOBI names a witness, but it is fetched from an address that witness's own signed
    loc-scheme does not give, so its answer is not evidence of that witness's first-seen order."""
    witnesses = tuple([await issuer.learn_witness(oobi=pool.oobi(aid)) for aid in pool.aids])
    facet = await issuer.mint(witnesses=witnesses, toad=2, alias="issuer")
    for aid in pool.aids:
        await box.learn_witness(oobi=pool.oobi(aid))
    elsewhere = pool.relays[witnesses[0]].url.replace("127.0.0.1", "localhost")

    await box.add_other(oobi=f"{elsewhere}oobi/{facet.aid}/witness/{witnesses[0]}")

    assert (facet.aid, witnesses[0]) not in box._cursors
    assert box._cursors[(facet.aid, witnesses[1])].count == 1


# --- how far a cursor moves ---


def test_the_cursor_moves_over_the_accepted_prefix_and_stops_at_the_first_event_not_accepted(
        box):
    from heti.testing import Baseline

    held = Baseline.inception(witnesses=0).interact().interact()
    with box._locks.environment:
        boxing._absorb_replies(box._hby.db, held.stream())
    accepted = list(boxing._skim(box._hby.db, held.stream()).carried)
    unheld = (held.aid, 3, "E" + "z" * 43)
    other = ("E" + "o" * 43, 0, "E" + "p" * 43)
    db = box._hby.db

    assert boxing._accepted(db, held.aid, accepted) == 3
    assert boxing._accepted(db, held.aid, [other, *accepted]) == 3, "another prefix is not counted"
    assert boxing._accepted(db, held.aid, [*accepted[:2], unheld, accepted[2]]) == 2
    assert boxing._accepted(db, held.aid, []) == 0


async def test_an_answer_whose_events_keripy_accepted_none_of_leaves_no_cursor(
        box, issuer, pool):
    facet, witnesses, contact = await _scene(box, issuer, pool, events=1)
    oobi = f"{pool.relays[witnesses[0]].url}oobi/{facet.aid}/witness/{witnesses[0]}"
    held = box._cursors[(facet.aid, witnesses[0])]

    box._advance(facet.aid, oobi, [(facet.aid, 0, "E" + "z" * 43)], None)

    assert (facet.aid, witnesses[0]) not in box._cursors
    assert held.count == 2


def test_an_answer_from_a_cursor_needs_no_inception_and_an_answer_from_nought_does(box):
    from heti.testing import Baseline

    held = Baseline.inception(witnesses=0).interact()
    with box._locks.environment:
        boxing._absorb_replies(box._hby.db, held.stream())
    carried = list(boxing._skim(box._hby.db, held.stream()).carried)
    db = box._hby.db
    aid = held.aid
    head = carried[-1][1:]
    unheld = (aid, 2, "E" + "z" * 43)

    assert boxing._credits(db, aid, b"", carried, since=None, head=head)
    assert boxing._credits(db, aid, b"", carried[1:], since=1, head=head)
    assert not boxing._credits(db, aid, b"", [], since=2, head=head), (
        "a cursor's answer opens with an event")
    assert not boxing._credits(db, aid, b"", carried[1:], since=None, head=head), "a fragment"
    assert not boxing._credits(db, aid, b"", [], since=0, head=head), (
        "from nought, nothing is no answer")
    assert not boxing._credits(db, aid, b"", [unheld], since=2, head=head)
    assert boxing._credits(db, aid, b"", carried, since=5, head=head), (
        "a stock witness answered whole")


def test_only_the_verified_prefix_up_to_the_held_head_is_credited(box):
    """@6x6gfmql. Events past the head heti held, accepted or not, neither credit nor
    contradict; an event at or below it that keripy did not take contradicts; and an answer
    that does not reach the held head is not credited, so a refresh never succeeds on held
    state alone."""
    from heti.testing import Baseline

    held = Baseline.inception(witnesses=0).interact()
    with box._locks.environment:
        boxing._absorb_replies(box._hby.db, held.stream())
    carried = list(boxing._skim(box._hby.db, held.stream()).carried)
    db = box._hby.db
    aid = held.aid
    head = carried[-1][1:]
    beyond = (aid, 2, "E" + "z" * 43)
    rewritten = (aid, 1, "E" + "y" * 43)

    assert boxing._credits(db, aid, b"", [carried[1], beyond], since=1, head=head)
    assert boxing._credits(db, aid, b"", [*carried, beyond], since=None, head=head)
    assert not boxing._credits(db, aid, b"", [carried[0], rewritten], since=None, head=head), (
        "an event at the head that is not the one held contradicts")
    assert not boxing._credits(db, aid, b"", [rewritten, carried[1]], since=1, head=head)
    assert not boxing._credits(db, aid, b"", carried[:1], since=None, head=head), (
        "a key history that stops short of the held head does not reach it")
    assert not boxing._credits(db, aid, b"", [beyond], since=2, head=head), (
        "only events past the head is no answer about the head")


def test_an_answer_from_a_cursor_about_somebody_else_or_not_cesr_does_not_count(box):
    """Found by test_others' decoy row: with no event of the contact in it, every event it
    carries for the contact is trivially accepted, so an answer about somebody else, or bytes
    that are not a stream, would have counted as nothing new."""
    from heti.testing import Baseline

    held = Baseline.inception(witnesses=0).interact()
    decoy = replace(Baseline.inception(witnesses=0), salt=b"somebody else!!!")
    assert decoy.aid != held.aid
    db = box._hby.db
    with box._locks.environment:
        boxing._absorb_replies(db, held.stream())
        boxing._absorb_replies(db, decoy.stream())
    theirs = list(boxing._skim(db, decoy.stream()).carried)

    head = (1, boxing._skim(db, held.stream()).carried[-1][2])
    assert not boxing._credits(db, held.aid, decoy.stream(), theirs, since=2, head=head)
    assert not boxing._credits(db, held.aid, b"this is not CESR", [], since=2, head=head)


# --- a cursor heti never had, or lost, is seeded from the held head (@2vdu69r6) ---


async def test_a_witness_with_no_cursor_is_asked_from_the_held_head_not_whole(
        box, issuer, pool, monkeypatch):
    """THE SEED. Found on keri-bench's live fill: the third witness under toad 2 of 3, and every
    witness after a restart, had no cursor, so its first ask was the whole KEL, and past about
    14,000 events that answer never finished inside its share of the deadline. With the KEL held,
    the cursor is rebuilt from it: each witness is asked from the held head's sequence number,
    answers with that event and what is new, and the cursor is placed from that answer. Modelled
    as a process that kept its KEL and lost its cursors, which is a restart."""
    facet, witnesses, contact = await _scene(box, issuer, pool, events=20)
    box._cursors.clear()
    wire = _Wire(box, monkeypatch)
    await _grow(facet, 3)

    state = await contact.refresh(timeout=8.0)

    assert state.sn == 23
    assert not [url for url in wire.urls() if "/oobi/" in url], "nothing was asked whole"
    first, second = (pool.relays[witness].url for witness in witnesses)
    # The second is seeded at the head the first answer has just brought heti to.
    assert wire.urls() == [f"{first}query?typ=kel&pre={facet.aid}&fn=20",
                           f"{second}query?typ=kel&pre={facet.aid}&fn=23"], wire.urls()
    assert wire.events(facet.aid) == [4, 1]
    for witness in witnesses:
        assert box._cursors[(facet.aid, witness)] == boxing._Cursor(
            count=24, sn=23, said=facet.key_state.said)


async def test_a_seeded_ask_that_misses_its_opening_is_asked_by_sequence_number(
        box, issuer, pool, monkeypatch):
    """A witness whose first-seen ordinal is not the sequence number, as after a recovery, opens a
    seeded answer on another event. The seed was a guess at its first-seen order, so the ask by
    sequence number answers instead, and nothing is asked whole (@6x6gfmql). Modelled by asking
    each witness one ordinal later than heti meant."""
    facet, witnesses, contact = await _scene(box, issuer, pool, events=3)
    box._cursors.clear()
    original = boxing._fetch

    async def shifted(url, timeout):
        if "&fn=" in url:
            base, fn = url.rsplit("&fn=", 1)
            url = f"{base}&fn={int(fn) + 1}"
        return await original(url, timeout)

    monkeypatch.setattr(boxing, "_fetch", shifted)
    wire = _Wire(box, monkeypatch)
    await _grow(facet, 2)

    assert (await contact.refresh(timeout=8.0)).sn == 5
    assert wire.kinds() == ["fn", "sn", "fn", "sn"], wire.urls()


async def test_a_cursor_query_that_fails_keeps_the_cursor_and_asks_nothing_whole(
        box, issuer, pool, monkeypatch):
    """THE KEEP. Found on keri-bench's live fill: a cursor ask that failed on the client side, its
    deadline share spent, popped the cursor and asked the same host for the whole KEL with what
    was left, and from then on that witness was asked whole on every refresh. A failure to arrive
    says nothing about the witness's log, so the cursor stays, that witness counts as not having
    answered this time, and the next refresh asks it from the cursor again."""
    facet, witnesses, contact = await _scene(box, issuer, pool, events=4)
    first = box._cursors[(facet.aid, witnesses[0])]
    host = pool.relays[witnesses[0]].url
    original = boxing._fetch
    failed = []

    async def flaky(url, timeout):
        if url.startswith(f"{host}query?") and not failed:
            failed.append(url)
            raise errors.OOBI_UNANSWERED(oobi=url, cause="ReadTimeout")
        return await original(url, timeout)

    monkeypatch.setattr(boxing, "_fetch", flaky)
    wire = _Wire(box, monkeypatch)

    assert (await contact.refresh(timeout=8.0)).sn == 4
    assert failed, "the first witness's cursor ask was made, and failed"
    assert not [url for url in wire.urls() if url.startswith(host) and "/oobi/" in url], (
        "the host whose cursor ask failed was not asked for the whole KEL")
    assert box._cursors[(facet.aid, witnesses[0])].count >= first.count, "the cursor stayed"

    wire.asked.clear()
    await _grow(facet, 1)
    assert (await contact.refresh(timeout=8.0)).sn == 5
    assert f"{host}query?typ=kel&pre={facet.aid}&fn=4" in wire.urls(), wire.urls()


def test_only_an_answered_refusal_of_the_route_counts_as_not_serving_the_query():
    """A 404, 405 or 501 says the server has no KEL query; a timeout, a failed connection, a 5xx
    or an answer too large says nothing about that (@2vdu69r6)."""
    request = httpx.Request("GET", "http://w.example/query")

    def answered(status):
        refusal = httpx.HTTPStatusError(str(status), request=request,
                                        response=httpx.Response(status, request=request))
        failure = errors.OOBI_UNANSWERED(oobi="u", cause="HTTPStatusError")
        failure.__cause__ = refusal
        return failure

    timed_out = errors.OOBI_UNANSWERED(oobi="u", cause="ReadTimeout")
    timed_out.__cause__ = httpx.ReadTimeout("slow", request=request)

    assert all(boxing._refused_route(answered(status)) for status in (404, 405, 501))
    assert not boxing._refused_route(answered(503))
    assert not boxing._refused_route(timed_out)
    assert not boxing._refused_route(errors.OOBI_UNANSWERED(oobi="u", cause="ConnectError"))
    assert not boxing._refused_route(errors.OVERSIZE(where="u", cap="1"))


async def test_a_refused_query_that_spent_the_deadline_asks_nothing_whole(
        box, issuer, pool, monkeypatch, raises_code):
    """A refusal of the route falls back to the OOBI only with time left to ask it: one that came
    back after the deadline had passed ends that witness's ask rather than starting a whole one."""
    facet, witnesses, contact = await _scene(box, issuer, pool, events=1)
    oobi = f"{pool.relays[witnesses[0]].url}oobi/{facet.aid}/witness/{witnesses[0]}"
    asked = []

    async def slow_refusal(url, timeout):
        asked.append(url)
        await asyncio.sleep(timeout + 0.05)
        request = httpx.Request("GET", url)
        refusal = httpx.HTTPStatusError("404 Not Found", request=request,
                                        response=httpx.Response(404, request=request))
        raise errors.OOBI_UNANSWERED(oobi=url, cause="HTTPStatusError") from refusal

    monkeypatch.setattr(boxing, "_fetch", slow_refusal)

    with raises_code(errors.OOBI_UNANSWERED):
        await box._answer(facet.aid, oobi, 0.05)
    assert len(asked) == 1 and "/query?" in asked[0], "the whole OOBI was never asked"


async def test_an_ask_by_sequence_number_that_fails_to_arrive_asks_nothing_whole(
        box, issuer, pool, monkeypatch, raises_code):
    """A failure to arrive says nothing about the witness's log (@2vdu69r6), on the ask by
    sequence number as on the first-seen one: the cursor stays and nothing whole is asked."""
    facet, witnesses, contact = await _scene(box, issuer, pool, events=2)
    slow = pool.relays[witnesses[0]].url
    held = box._cursors[(facet.aid, witnesses[0])]
    original = boxing._fetch
    asked = []

    async def timing_out(url, timeout):
        asked.append(url)
        if url.startswith(slow) and "&fn=" in url:
            return b""
        if url.startswith(slow) and "&sn=" in url:
            raise errors.OOBI_UNANSWERED(oobi=url, cause="ReadTimeout")
        return await original(url, timeout)

    monkeypatch.setattr(boxing, "_fetch", timing_out)
    await _grow(facet, 1)

    with raises_code(errors.PENDING_CORROBORATION):
        await contact.refresh(timeout=8.0)
    assert not [url for url in asked if url.startswith(slow) and "/oobi/" in url], asked
    assert box._cursors[(facet.aid, witnesses[0])] == held


async def test_a_miss_that_spent_the_deadline_asks_nothing_more(
        box, issuer, pool, monkeypatch, raises_code):
    facet, witnesses, contact = await _scene(box, issuer, pool, events=1)
    oobi = f"{pool.relays[witnesses[0]].url}oobi/{facet.aid}/witness/{witnesses[0]}"
    asked = []

    async def slow_miss(url, timeout):
        asked.append(url)
        await asyncio.sleep(timeout + 0.05)
        return b""

    monkeypatch.setattr(boxing, "_fetch", slow_miss)

    with raises_code(errors.OOBI_UNANSWERED):
        await box._answer(facet.aid, oobi, 0.05)
    assert len(asked) == 1 and "&fn=" in asked[0], "nothing was asked after the deadline"


async def test_a_corroborating_answer_that_stops_short_of_the_held_head_is_not_credited(
        box, issuer, pool, monkeypatch, raises_code):
    """@6x6gfmql: a refresh never succeeds on held state alone. A witness answering with only
    the inception agrees with everything it carries and still does not reach the head."""
    facet, witnesses, contact = await _scene(box, issuer, pool, events=2)
    db = issuer._hby.db
    said = db.kels.getLast(keys=facet.aid, on=0)
    said = said.encode() if isinstance(said, str) else said
    inception = bytes(db.cloneEvtMsg(pre=facet.aid, fn=0, dig=said))
    second = pool.relays[witnesses[1]].url
    original = boxing._fetch

    async def short(url, timeout):
        if url.startswith(second) and "/query?" in url:
            return inception
        return await original(url, timeout)

    monkeypatch.setattr(boxing, "_fetch", short)

    with raises_code(errors.PENDING_CORROBORATION):
        await contact.refresh(timeout=8.0)


async def test_a_tail_that_spent_the_deadline_asks_nothing_whole(
        box, issuer, pool, monkeypatch, raises_code):
    facet, witnesses, contact = await _scene(box, issuer, pool, events=1)
    oobi = f"{pool.relays[witnesses[0]].url}oobi/{facet.aid}/witness/{witnesses[0]}"
    asked = []

    async def slow_refusal(url, timeout):
        asked.append(url)
        if "&fn=" in url:
            return b""
        await asyncio.sleep(timeout + 0.05)
        request = httpx.Request("GET", url)
        refusal = httpx.HTTPStatusError("404 Not Found", request=request,
                                        response=httpx.Response(404, request=request))
        raise errors.OOBI_UNANSWERED(oobi=url, cause="HTTPStatusError") from refusal

    monkeypatch.setattr(boxing, "_fetch", slow_refusal)

    with raises_code(errors.OOBI_UNANSWERED):
        await box._answer(facet.aid, oobi, 0.2)
    assert [("&fn=" in url, "&sn=" in url) for url in asked] == [(True, False), (False, True)]


def _refused(url, status, body):
    """The failure _fetch raises for an answered refusal, carrying what the witness said."""
    request = httpx.Request("GET", url)
    response = httpx.Response(status, request=request)
    response.heti_refusal = body
    refusal = httpx.HTTPStatusError(f"{status}", request=request, response=response)
    failure = errors.OOBI_UNANSWERED(oobi=url, cause="HTTPStatusError")
    failure.__cause__ = refusal
    return failure


def test_only_keripys_own_no_event_refusal_reads_as_behind():
    """codex on the land of @6x6gfmql, and kimi before it: a 400 is behind only when the
    witness says it holds no event at that sequence number, as keripy's query does."""
    url = "http://w.example/query?typ=kel&pre=E&sn=5"
    said = b'{"title": "400 Bad Request", "description": "non-existant event at seq-num 5"}'
    assert boxing._behind(_refused(url, 400, said))
    assert not boxing._behind(_refused(url, 400, b"query syntax unsupported"))
    assert not boxing._behind(_refused(url, 404, said))
    assert not boxing._behind(errors.OOBI_UNANSWERED(oobi=url, cause="ReadTimeout"))


async def test_a_400_that_does_not_say_behind_is_asked_whole(box, issuer, pool, monkeypatch):
    facet, witnesses, contact = await _scene(box, issuer, pool, events=2)
    original = boxing._fetch

    async def unsupported(url, timeout):
        if "&fn=" in url:
            return b""
        if "&sn=" in url:
            raise _refused(url, 400, b"query syntax unsupported")
        return await original(url, timeout)

    monkeypatch.setattr(boxing, "_fetch", unsupported)
    wire = _Wire(box, monkeypatch)
    await _grow(facet, 1)

    assert (await contact.refresh(timeout=8.0)).sn == 3
    assert wire.kinds() == ["fn", "oobi", "fn", "oobi"], wire.urls()


async def test_a_refusal_is_read_no_further_than_its_bound(monkeypatch):
    """What a refusal says is read only up to REFUSAL_CAP, whatever the far end sends."""
    body = b"x" * (boxing.REFUSAL_CAP * 4)

    async def chunks():
        for at in range(0, len(body), 512):
            yield body[at:at + 512]

    def handler(request):
        return httpx.Response(400, content=chunks())

    transport = httpx.MockTransport(handler)
    real = httpx.AsyncClient

    monkeypatch.setattr(httpx, "AsyncClient",
                        lambda **kwargs: real(transport=transport, **kwargs))
    with pytest.raises(errors.BakoboError) as caught:
        await boxing._fetch("http://w.example/query?typ=kel&pre=E&sn=5", 1.0)
    assert len(caught.value.__cause__.response.heti_refusal) == boxing.REFUSAL_CAP


async def test_a_refusal_that_arrives_slowly_is_read_no_longer_than_the_deadline(monkeypatch):
    """codex's fix pass on the land of @6x6gfmql: a peer dripping a refusal must not hold an ask
    past its deadline. What arrived in time is what heti reads."""
    import time

    async def chunks():
        for _ in range(100):
            await asyncio.sleep(0.01)
            yield b"x" * 4

    def handler(request):
        return httpx.Response(400, content=chunks())

    transport = httpx.MockTransport(handler)
    real = httpx.AsyncClient
    monkeypatch.setattr(httpx, "AsyncClient",
                        lambda **kwargs: real(transport=transport, **kwargs))
    started = time.monotonic()
    with pytest.raises(errors.BakoboError) as caught:
        await boxing._fetch("http://w.example/query?typ=kel&pre=E&sn=5", 0.05)
    assert time.monotonic() - started < 0.5
    assert not boxing._behind(caught.value)
    assert not boxing._refused_route(caught.value) and caught.value.code_args[-1] == "ReadTimeout", (
        "a refusal cut off by the deadline is a failure to arrive, which keeps the cursor")
