"""U13: `pending` — the queue screen over what this lockbox has in flight.

`@3k0l2kdk`'s whole point is the last column of the read model rather than the first: *a
person opening a wallet wants to know who they are blocking*. So the screen leads with whose
move it is — two headed groups, not a column somebody has to scan — and the REPL says on the
way in that something is waiting, because a queue nobody looks at is the `kli` failure this
replaces.

The read model itself is the library's and is tested in ``tests/produce/test_pending.py``.
What is under test here is the screen: the grouping, the words each kind of act gets, the
parties still owed named alias-first-pill-second, and the sentence an empty queue says. The
renderer is driven directly over hand-built ``Pending`` rows for the shapes that would
otherwise need live witnesses — the pattern ``test_untrusted.py`` uses for
``_reresolution_screen`` — and through ``run_line`` over a real lockbox for the rest.
"""

from .conftest import RECOVERY

import pytest
from entviz.terminal import pill as entviz_pill

from heti.anchored import produce
from heti.anchored.produce.facets import OtherFacet
from heti.anchored.produce.pending import DELEGATION_APPROVAL, WITNESS_RECEIPTS, Pending
from heti.tui.commands import _in_flight, _pending_screen, run_line
from heti.tui.session import Session

NONE = dict(witnesses=(), toad=0)
AN_AID = "E" + "M" * 43
"""A delegator outside this lockbox — `test_contacts.py`'s own stand-in."""

A_WITNESS = "B" + "M" * 43
ANOTHER_WITNESS = "B" + "N" * 43


def _pill(value: str) -> str:
    from entviz.terminal import ansi

    return ansi(entviz_pill(value), color="none")


def _session(console_factory, box=None, **kwargs):
    session = Session(console=console_factory(**kwargs))
    session.lockbox = box
    return session


def _run(line, session):
    status = run_line(line, session)
    return status, session.console.out.getvalue(), session.console.err.getvalue()


@pytest.fixture
def box(home, passcode):
    with produce.Lockbox.create(recovery=RECOVERY, path=home, passcode=passcode) as opened:
        yield opened


def _row(**overrides) -> Pending:
    """One row of the read model, built by hand — the library's own frozen shape."""
    fields = dict(aid=AN_AID, alias="9-me-as-buyer", act=WITNESS_RECEIPTS, sn=1,
                  said="E" + "P" * 43, waiting_on_me=True, held=1, needed=2,
                  missing=(A_WITNESS,))
    return Pending(**(fields | overrides))


# --- U13.1: the shapes, refused before a lockbox is asked anything ---

def test_pending_without_a_lockbox_is_refused(console_factory):
    status, _, err = _run("pending", _session(console_factory))
    assert status == 2
    assert "e.state.missing.session.lockbox.f" in err


def test_pending_takes_no_arguments(console_factory):
    for line in ("pending mine", "pending --mine"):
        status, _, err = _run(line, _session(console_factory))
        assert status == 2, line
        assert "e.input.format.command.f" in err


# --- U13.2: an empty queue is a sentence, and never a header over nothing ---

def test_an_empty_queue_says_so_in_one_complete_sentence(box, console_factory):
    status, out, err = _run("pending", _session(console_factory, box))
    assert (status, err) == (0, "")
    assert out == "Nothing here is in flight.\n"


async def test_a_lockbox_with_nothing_waiting_prints_no_heading(box, console_factory):
    await box.mint(alias="9-me-as-buyer", **NONE)
    status, out, _ = _run("pending", _session(console_factory, box))
    assert (status, out) == (0, "Nothing here is in flight.\n")


# --- U13.3: whose move it is, led with rather than buried in a column ---

async def test_a_delegation_this_lockbox_can_discharge_is_yours_to_move(box,
                                                                       console_factory,
                                                                       assert_plain_parity):
    """Both keys are in this one store, which is an explicitly supported deployment
    (`@8vhr5458`) and the one case where the queue can honestly say the move is yours."""
    boss = await box.mint(alias="9-boss", **NONE)
    await box.mint(alias="9-sub", delegator=boss.aid, **NONE)

    def render(color):
        session = _session(console_factory, box, color=color)
        assert run_line("pending", session) == 0
        return session.console.out.getvalue()

    plain = assert_plain_parity(render)
    lines = plain.splitlines()
    assert lines[0] == "Yours to move:"
    assert lines[1].startswith("  9-sub  ")
    assert "a delegator's approval" in lines[1] and "0 of 1" in lines[1]
    assert lines[2] == f"      owed by 9-boss  {_pill(boss.aid)}"
    assert "Waiting on somebody else:" not in plain


async def test_a_delegation_somebody_else_owes_is_not_yours_to_move(box, console_factory):
    OtherFacet(lockbox=box, aid=AN_AID).rename(alias="9-them-as-boss")
    await box.mint(alias="9-sub", delegator=AN_AID, **NONE)

    status, out, err = _run("pending", _session(console_factory, box))

    assert (status, err) == (0, "")
    lines = out.splitlines()
    assert lines[0] == "Waiting on somebody else:"
    assert lines[1].startswith("  9-sub  ")
    assert lines[2] == f"      owed by 9-them-as-boss  {_pill(AN_AID)}"
    assert "Yours to move:" not in out, "no header over an empty half"
    assert "publish" not in out, "a remedy for a move that is not yours would be noise"


async def test_the_remedies_are_named_once_under_the_rows_that_are_yours(box,
                                                                        console_factory):
    """`_reresolution_screen`'s idiom: the commands once, under a table whose own column
    already separates the kinds, rather than repeated down the screen."""
    boss = await box.mint(alias="9-boss", **NONE)
    await box.mint(alias="9-sub", delegator=boss.aid, **NONE)

    _, out, _ = _run("pending", _session(console_factory, box))

    assert out.endswith(
        "Run `publish <alias>` for the witness receipts, and `delegation request <alias> "
        "<file>` for an approval a delegator owes you.\n"
    )


# --- U13.4: the rows the renderer draws, over the read model's own shape ---

def test_both_halves_are_headed_and_ordered_as_the_library_gave_them(console_factory, box):
    console = console_factory()
    _pending_screen(console, box, (
        _row(alias="9-mine", waiting_on_me=True),
        _row(alias="9-theirs", act=DELEGATION_APPROVAL, waiting_on_me=False, held=0,
             needed=1, missing=(AN_AID,)),
    ))

    lines = console.out.getvalue().splitlines()
    assert lines[0] == "Yours to move:"
    assert lines[1].startswith("  9-mine")
    assert "witness receipts" in lines[1]
    assert lines[3] == "Waiting on somebody else:"
    assert lines[4].startswith("  9-theirs")
    assert "a delegator's approval" in lines[4]


def test_an_identifier_with_no_alias_is_named_by_its_own_value(console_factory, box):
    console = console_factory()
    _pending_screen(console, box, (_row(alias=None),))
    assert console.out.getvalue().splitlines()[1].startswith(f"  {AN_AID}  ")


def test_every_party_still_owed_gets_a_line_of_its_own(console_factory, box):
    console = console_factory()
    _pending_screen(console, box, (_row(held=1, needed=3,
                                        missing=(A_WITNESS, ANOTHER_WITNESS)),))

    lines = console.out.getvalue().splitlines()
    assert "1 of 3" in lines[1]
    assert lines[2] == f"      owed by {A_WITNESS}  {_pill(A_WITNESS)}"
    assert lines[3] == f"      owed by {ANOTHER_WITNESS}  {_pill(ANOTHER_WITNESS)}"


def test_a_row_owing_nobody_carries_no_owed_line(console_factory, box):
    console = console_factory()
    _pending_screen(console, box, (_row(missing=()),))
    assert "owed by" not in console.out.getvalue()


def test_a_party_still_owed_that_this_lockbox_knows_is_named_by_its_alias(console_factory,
                                                                          box):
    OtherFacet(lockbox=box, aid=A_WITNESS).rename(alias="9-wit-one")
    console = console_factory()
    _pending_screen(console, box, (_row(),))
    assert f"      owed by 9-wit-one  {_pill(A_WITNESS)}" in console.out.getvalue()


async def test_a_multisig_short_of_its_signatures_is_in_the_queue_and_names_who_is_owed(
    box, console_factory,
):
    """The kind the queue was built for. It is never yours to move — deriving a multisig is
    what signs it, so this party has already contributed — and the row says who has not.

    ``needed`` is what the library computed rather than the number of members: a weighted
    threshold can be satisfied by fewer than all of them, so counting the roster here would
    report a different number from the one the configuration actually asks for.
    """
    marta = await box.mint(alias="9-marta-as-founder", **NONE)
    tomas = await box.mint(alias="9-tomas-as-cfo", **NONE)
    proposal = marta.propose_group(members=[marta.aid, tomas.aid], isith="2",
                                   witnesses=(), toad=0)
    box.facet(aid=marta.review_group(proposal=proposal).gid).rename(alias="9-the-board")

    status, out, err = _run("pending", _session(console_factory, box))

    assert (status, err) == (0, "")
    lines = out.splitlines()
    assert lines[0] == "Waiting on somebody else:"
    assert lines[1].startswith("  9-the-board  ")
    assert "its members' signatures" in lines[1]
    assert "1 of 2" in lines[1]
    assert lines[2] == f"      owed by 9-tomas-as-cfo  {_pill(tomas.aid)}"
    assert "Yours to move:" not in out
    assert "publish" not in out, "nothing here offers a move that is not the person's"


def test_an_act_this_build_has_no_word_for_degrades_to_the_librarys_own(console_factory,
                                                                        box):
    """The read model's ``act`` is a plain string so a later kind is a new row rather than a
    breaking change, and a screen that has no prose for one says the library's word rather
    than dropping the row — the register's own degrade-never-fail rule, one layer along."""
    console = console_factory()
    _pending_screen(console, box, (_row(act="group-signatures"),))
    assert "group-signatures" in console.out.getvalue()


# --- U13.5: the line the REPL says on the way in ---

@pytest.mark.parametrize("whose, expected", [
    (("mine",), "One thing is in flight here, and it is yours to move."),
    (("theirs",), "One thing is in flight here, and the next move on it is somebody "
                  "else's."),
    (("theirs", "theirs"), "2 things are in flight here, and none of them is yours to "
                           "move."),
    (("mine", "theirs"), "2 things are in flight here, and one of them is yours to move."),
    (("mine", "mine", "theirs"), "3 things are in flight here, and 2 of them are yours to "
                                 "move."),
])
def test_the_count_line_counts_and_says_whose_move_it_is(whose, expected, console_factory,
                                                          box, monkeypatch):
    monkeypatch.setattr(type(box), "pending", lambda self: tuple(
        _row(waiting_on_me=(which == "mine")) for which in whose
    ))
    session = _session(console_factory, box)

    _in_flight(session)

    assert session.console.out.getvalue() == (
        f"{expected} Type `pending` to see what waits.\n"
    )


def test_the_count_line_is_silent_when_nothing_waits(box, console_factory):
    session = _session(console_factory, box)
    _in_flight(session)
    assert session.console.out.getvalue() == ""


async def test_opening_a_lockbox_says_what_is_waiting_in_it(home, passcode,
                                                            console_factory):
    with produce.Lockbox.create(recovery=RECOVERY, path=home, passcode=passcode) as opened:
        boss = await opened.mint(alias="9-boss", **NONE)
        await opened.mint(alias="9-sub", delegator=boss.aid, **NONE)
    session = _session(console_factory, secrets=(passcode,))

    status, out, err = _run(f"open {home}", session)

    assert (status, err) == (0, "")
    assert out.endswith(
        "One thing is in flight here, and it is yours to move. Type `pending` to see what "
        "waits.\n"
    )
    assert out.startswith("Opened the lockbox at "), "the opening is still said first"
    session.lockbox.close()


def test_opening_an_empty_lockbox_says_nothing_about_a_queue(home, passcode,
                                                             console_factory):
    produce.Lockbox.create(recovery=RECOVERY, path=home, passcode=passcode).close()
    session = _session(console_factory, secrets=(passcode,))

    status, out, _ = _run(f"open {home}", session)

    assert status == 0
    assert out == f"Opened the lockbox at {home}.\n"
    session.lockbox.close()


# --- U13.6: what somebody else wrote, on this screen too ---

def test_a_hostile_alias_in_a_queue_row_is_filtered(console_factory, box):
    from .test_untrusted import HOSTILE, OBEYED

    console = console_factory()
    _pending_screen(console, box, (_row(alias=HOSTILE),))

    out = console.out.getvalue()
    assert not any(character in out for character in OBEYED)
    assert len(out.splitlines()) == 4, (
        "a header, one row, the party still owed, and the remedy — a hostile alias is one "
        "row whatever it says"
    )


def test_the_screen_strips_to_exactly_the_uncolored_one(box, console_factory,
                                                        assert_plain_parity):
    def render(color):
        console = console_factory(color=color)
        _pending_screen(console, box, (_row(), _row(alias="9-theirs",
                                                    waiting_on_me=False)))
        return console.out.getvalue()

    assert_plain_parity(render)
