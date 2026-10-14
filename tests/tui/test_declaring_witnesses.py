"""The second seam for the test flag: a witness that declares itself laboratory infrastructure.

`this.i` @0uq4v4fg. @9nk9w47r's first seam was ``--test`` and the throwaway witness, both of them
facts about how heti *made* an identifier. This one is something heti *learns*: a witness signs a
``/decl/tags`` declaration about itself, an AID inherits it from any witness in its set, and the
digit goes onto the name where it travels.

The screens are what these rows guard, because the flag is only ever a label — nothing heti does
changes because of one (@9z0gf872), so an unexplained digit is the whole failure mode. Every
automatic write is announced where it happens (@9nk9w47r), and this one names the witness as well
as the digit: the fact belongs to the witness, and the remedy — designate somebody else — is about
the witness too.

The witnesses here are the produce suite's real ones, for the reason ``test_standing_witnesses.py``
uses them: a declaration that travels is the point, and only a witness that really serves an OOBI
can show that it travelled.
"""


from __future__ import annotations

from .conftest import RECOVERY

import asyncio

import pytest
from produce.witnesses import Pool

from heti.anchored import produce
from heti.tui.commands import run_line
from heti.tui.session import Session


@pytest.fixture
async def pool():
    running = await Pool(count=2).start()
    try:
        yield running
    finally:
        await running.stop()


@pytest.fixture
def box(home, passcode):
    with produce.Lockbox.create(recovery=RECOVERY, path=home, passcode=passcode, timeout=8.0) as opened:
        yield opened


def _session(console_factory, box=None, **kwargs):
    session = Session(console=console_factory(**kwargs))
    session.lockbox = box
    return session


async def _typed(line, session):
    """One command, off the loop this test is serving witnesses from."""
    status = await asyncio.to_thread(run_line, line, session)
    return status, session.console.out.getvalue(), session.console.err.getvalue()


def only_other(box):
    found = [facet for facet in box.facets() if isinstance(facet, produce.OtherFacet)]
    assert len(found) == 1, found
    return found[0]


# --- W1-W3: minting against a witness that has declared ---


async def test_minting_against_a_declaring_witness_marks_the_name(box, pool, console_factory):
    """W1. Nobody typed `--test`; the witness said it, and the name carries it from here on."""
    pool.declare(pool.aids[0], [produce.TESTNET])
    session = _session(console_factory, box)
    await _typed(f"witness {pool.oobi(pool.aids[0])}", session)

    session = _session(console_factory, box)
    status, out, err = await _typed(
        f"mint --witness {pool.aids[0]} --toad 1 --role buyer", session
    )

    mine = next(facet for facet in box.facets() if isinstance(facet, produce.OwnFacet))
    assert (status, err) == (0, ""), out
    assert mine.naming.alias == "me-buyer,6"
    assert "a witness that says it belongs to a test environment" in out
    assert pool.aids[0] in out
    assert "Nothing clears that" in out


async def test_a_silent_witness_marks_nothing(box, pool, console_factory):
    """W2. Silence is not assurance, and it is not a warning either — it is simply no claim."""
    session = _session(console_factory, box)
    await _typed(f"witness {pool.oobi(pool.aids[0])}", session)

    session = _session(console_factory, box)
    status, out, err = await _typed(
        f"mint --witness {pool.aids[0]} --toad 1 --role buyer", session
    )

    mine = next(facet for facet in box.facets() if isinstance(facet, produce.OwnFacet))
    assert (status, err) == (0, ""), out
    assert mine.naming.alias == "me-buyer"
    assert "test environment" not in out


async def test_a_label_of_ones_own_has_nowhere_to_carry_the_digit(box, pool, console_factory):
    """W3. heti writes flags onto names it composed, so the person hears why none appeared."""
    pool.declare(pool.aids[0], [produce.TESTNET])
    session = _session(console_factory, box)
    await _typed(f"witness {pool.oobi(pool.aids[0])}", session)

    session = _session(console_factory, box)
    status, out, _ = await _typed(
        f"mint --witness {pool.aids[0]} --toad 1 --alias 'the sandbox one'", session
    )

    mine = next(facet for facet in box.facets() if isinstance(facet, produce.OwnFacet))
    assert status == 0
    assert mine.naming.flags == ""
    assert "there is nowhere on that name to say so" in out


async def test_the_person_and_the_witness_agreeing_writes_one_digit(box, pool, console_factory):
    """W3's edge: `--test` on a mint that would have inherited it anyway is not two flags."""
    pool.declare(pool.aids[0], [produce.TESTNET])
    session = _session(console_factory, box)
    await _typed(f"witness {pool.oobi(pool.aids[0])}", session)

    session = _session(console_factory, box)
    status, out, _ = await _typed(
        f"mint --witness {pool.aids[0]} --toad 1 --role buyer --test", session
    )

    mine = next(facet for facet in box.facets() if isinstance(facet, produce.OwnFacet))
    assert status == 0
    assert mine.naming.alias == "me-buyer,6"
    assert mine.naming.flags == "6"


# --- W4-W5: somebody else's identifier, which is the case worth more ---


async def test_resolving_a_contact_witnessed_by_a_laboratory_marks_their_name(
    box, pool, tmp_path, passcode, console_factory
):
    """W4. The thing no screen in heti could say before: *their* identifier is a test one."""
    pool.declare(pool.aids[0], [produce.TESTNET])
    session = _session(console_factory, box)
    await _typed(f"witness {pool.oobi(pool.aids[0])}", session)
    theirs = await asyncio.to_thread(
        lambda: run_line(f"mint --witness {pool.aids[0]} --toad 1 --role seller", session)
    )
    assert theirs == 0
    mine = next(facet for facet in box.facets() if isinstance(facet, produce.OwnFacet))

    with produce.Lockbox.create(recovery=RECOVERY, path=str(tmp_path / "far"), passcode=passcode,
                                timeout=8.0) as stranger:
        watching = _session(console_factory, stranger, answers=("2",))
        url = f"{pool.relays[pool.aids[0]].url}oobi/{mine.aid}/witness"
        status, out, err = await _typed(f"resolve {url} --who Dale --role seller", watching)

        assert (status, err) == (0, ""), out
        assert only_other(stranger).naming.alias == "dale-seller,60"
        assert "a witness that says it belongs to a test environment" in out


async def test_a_refresh_notices_a_witness_that_has_declared_since(
    box, pool, tmp_path, passcode, console_factory
):
    """W5. The declaration arrived after the contact did, which is the ordinary way round."""
    session = _session(console_factory, box)
    await _typed(f"witness {pool.oobi(pool.aids[0])}", session)
    assert (await _typed(f"mint --witness {pool.aids[0]} --toad 1 --role seller", session))[0] == 0
    mine = next(facet for facet in box.facets() if isinstance(facet, produce.OwnFacet))

    with produce.Lockbox.create(recovery=RECOVERY, path=str(tmp_path / "far"), passcode=passcode,
                                timeout=8.0) as stranger:
        watching = _session(console_factory, stranger, answers=("2",))
        url = f"{pool.relays[pool.aids[0]].url}oobi/{mine.aid}/witness"
        assert (await _typed(f"resolve {url} --who Dale --role seller", watching))[0] == 0
        assert only_other(stranger).naming.alias == "dale-seller,0"

        pool.declare(pool.aids[0], [produce.TESTNET])
        watching = _session(console_factory, stranger)
        status, out, err = await _typed("refresh dale-seller,0", watching)

        assert (status, err) == (0, ""), out
        assert only_other(stranger).naming.alias == "dale-seller,60"
        assert "a witness that says it belongs to a test environment" in out


async def test_two_declaring_witnesses_are_named_together(box, pool, console_factory):
    """W1's plural. The sentence has to read for a set, because a witness set is usually one."""
    for aid in pool.aids:
        pool.declare(aid, [produce.TESTNET])
    session = _session(console_factory, box)
    for aid in pool.aids:
        await _typed(f"witness {pool.oobi(aid)}", session)

    session = _session(console_factory, box)
    named = " ".join(f"--witness {aid}" for aid in pool.aids)
    status, out, err = await _typed(f"mint {named} --toad 2 --role buyer", session)

    assert (status, err) == (0, ""), out
    assert "witnesses that say they belong to a test environment" in out
    assert all(aid in out for aid in pool.aids)


# --- what heti could not ask, which is not the same as being told no ---
#
# Driven at the helper rather than through a command, and the reason is a measurement rather than
# convenience: a witness serving an OOBI replays the loc scheme of *every* witness in the resolved
# identifier's set, so a lockbox that has spoken to one witness of a healthy set holds an address
# for all of them (recorded in `tests/produce/test_declarations.py`). Every live path therefore
# reaches every witness, and the branch that says otherwise has no live path to reach it through.
# @0uq4v4fg keeps it anyway, because the case it covers — key state held without an address for one
# of its witnesses — is real even where this suite cannot stage it, and silence must never read as
# assurance.


class _Holding:
    """An identifier that answers about its witness set and nothing else."""

    def __init__(self, inherited):
        self.inherited = inherited


def test_a_witness_heti_could_not_ask_is_said_to_be_unasked(console_factory):
    session = _session(console_factory)
    facet = _Holding(produce.Inherited(tags=(), declared=(), silent=("Bwit0",),
                                       unasked=("Bwit1",)))

    from heti.tui.commands import _inherited

    owed = _inherited(facet, session, "That identifier")

    assert "I hold no address for this witness" in owed
    assert "Bwit1" in owed and "Bwit0" not in owed
    assert "not the same as being told no" in owed


def test_several_witnesses_heti_could_not_ask_read_as_several(console_factory):
    session = _session(console_factory)
    facet = _Holding(produce.Inherited(tags=(), declared=(), silent=(),
                                       unasked=("Bwit0", "Bwit1")))

    from heti.tui.commands import _inherited

    owed = _inherited(facet, session, "That identifier")

    assert "I hold no address for these witnesses" in owed
    assert "whether they are" in owed
