"""The screen that explains a flag, and the two ways to change one by hand (`this.i` @77q4tzd9).

Daniel's commission was that heti guide people to *notice* flags and *suggest* the maintenance
that would clear them, without imposing much work. This is the on-demand half of that: the place
somebody goes when a digit has appeared on a name and they want to know what it is doing there.

Three things it owes a reader, and they are what the rows below hold it to.

**What the digit means, in the user register.** Not a section number, not the word "flag" and a
number, and never nothing at all — an unrecognized digit is described as unrecognized, because a
build that quietly skipped one would be hiding a warning from a later version of the convention.

**What would clear it, named as a command where there is one.** Several of the digits are terminal
in the convention and the honest answer is that nothing clears them; saying so is more use than
leaving somebody to hunt for a verb that does not exist.

**That an absent flag is not a clean bill of health.** The convention says it in as many words, and
a screen listing what is wrong invites exactly the opposite reading, so it says so too.

The two mutators are narrow on purpose. Heti maintains five of the digits itself, and hand-editing
one of those would put the person's answer and heti's next observation in disagreement — so each is
refused by name, pointing at the act that really decides it. What is left is the three heti cannot
observe, which are the person's to record.
"""

from __future__ import annotations

import pytest
from keri.core import signing

from heti.anchored import produce
from heti.tui.commands import run_line
from heti.tui.session import Session

NONE = dict(witnesses=(), toad=0)


def own_key_aid(seed: bytes = b"a flags aid-----") -> str:
    return signing.Salter(raw=seed).signers(count=1, transferable=False)[0].verfer.qb64


def _session(console_factory, box=None, **kwargs):
    session = Session(console=console_factory(**kwargs))
    session.lockbox = box
    return session


def _run(line, session):
    status = run_line(line, session)
    return status, session.console.out.getvalue(), session.console.err.getvalue()


@pytest.fixture
def box(home, passcode):
    with produce.Lockbox.create(path=home, passcode=passcode, timeout=8.0) as opened:
        yield opened


@pytest.fixture
def contact(box, console_factory):
    """Somebody else's identifier, named and unconfirmed — so it carries the doubt."""
    _run(f"remember {own_key_aid()} --who Wanda --role witness", _session(console_factory, box))
    return box.facet(alias="wanda-as-witness,0")


# --- one entry, explained -----------------------------------------------------------------


def test_a_flag_is_explained_in_words_and_the_verb_that_clears_it_is_named(contact,
                                                                           console_factory,
                                                                           box):
    status, out, _ = _run("flags wanda-as-witness,0", _session(console_factory, box))

    assert status == 0
    assert "0" in out
    assert "unverified" in out.lower()
    assert "confirm" in out, "the verb that would clear it, named as a command"


def test_an_entry_with_nothing_on_it_says_so_and_says_what_that_is_not(box, console_factory):
    """The sentence the convention insists on. A screen that lists what is wrong invites the
    reading that a short list means all is well, and absence asserts nothing at all."""
    _run("mint --no-witnesses --role treasurer", _session(console_factory, box))

    status, out, _ = _run("flags me-as-treasurer", _session(console_factory, box))

    assert status == 0
    assert "nothing" in out.lower()
    assert "asserts nothing" in out or "does not mean" in out


def test_several_flags_are_each_explained(box, console_factory):
    _run("mint --no-witnesses --role buyer --test", _session(console_factory, box))
    session = _session(console_factory, box, answers=("abandoned",))
    _run("abandon me-as-buyer,6", session)

    status, out, _ = _run("flags me-as-buyer,86", _session(console_factory, box))

    assert status == 0
    assert "test" in out.lower() and "retired" in out.lower()


def test_a_digit_from_a_later_version_is_surfaced_rather_than_skipped(box, console_factory):
    """§6.3: the registry is reserved to the specification, so a digit outside it is a warning
    from an edition this build has not read — never somebody's private note, which goes in the
    second group where no reader may interpret it."""
    _run("mint --no-witnesses --alias 'mine,3'", _session(console_factory, box))

    status, out, _ = _run("flags 'mine,3'", _session(console_factory, box))

    assert status == 0
    assert "3" in out
    assert "does not know" in out or "not know" in out


def test_a_partless_label_is_read_for_flags_and_says_where_they_came_from(box, console_factory):
    """A person put the digit there themselves, and heti will not maintain one on a label it
    did not compose — so the screen says which of the two kinds of entry this is."""
    _run("mint --no-witnesses --alias 'mine,7'", _session(console_factory, box))

    status, out, _ = _run("flags 'mine,7'", _session(console_factory, box))

    assert status == 0
    assert "7" in out and "transact" in out.lower()


def test_a_label_whose_comma_is_punctuation_is_not_read_as_flagged(box, console_factory):
    _run("mint --no-witnesses --alias 'Acme, Inc.'", _session(console_factory, box))

    status, out, _ = _run("flags 'Acme, Inc.'", _session(console_factory, box))

    assert status == 0
    assert "nothing" in out.lower()


# --- setting and clearing by hand ----------------------------------------------------------


def test_a_flag_heti_cannot_observe_is_the_persons_to_set(box, console_factory):
    """Pairwise, second-hand and do-not-use. heti has no way to see any of them, so recording
    one is exactly what this command is for."""
    _run("mint --no-witnesses --role buyer", _session(console_factory, box))

    status, out, _ = _run("flags me-as-buyer --set 1", _session(console_factory, box))

    assert status == 0
    assert box.facet(alias="me-as-buyer,1") is not None
    assert "me-as-buyer,1" in out


def test_the_same_flag_can_be_taken_off_again(box, console_factory):
    _run("mint --no-witnesses --role buyer", _session(console_factory, box))
    _run("flags me-as-buyer --set 7", _session(console_factory, box))

    status, _, _ = _run("flags me-as-buyer,7 --clear 7", _session(console_factory, box))

    assert status == 0
    assert box.facet(alias="me-as-buyer") is not None


def test_a_flag_heti_maintains_is_refused_and_the_real_verb_is_named(contact, console_factory,
                                                                     box):
    """Hand-clearing the doubt would put the person's answer and heti's next observation in
    disagreement, and the answer would lose. The ceremony is what decides it."""
    status, _, err = _run("flags wanda-as-witness,0 --clear 0", _session(console_factory, box))

    assert status == 2
    assert "confirm" in err


def test_a_terminal_flag_cannot_be_taken_off(box, console_factory):
    """Nothing clears compromised, and the convention says why: the answer to a compromised
    identifier is to abandon it rather than to re-verify it."""
    _run("mint --no-witnesses --role buyer --test", _session(console_factory, box))

    status, _, err = _run("flags me-as-buyer,6 --clear 6", _session(console_factory, box))

    assert status == 2
    assert "test" in err.lower() or "does not become" in err


def test_a_reserved_digit_is_refused_with_the_ones_that_exist_named(box, console_factory):
    _run("mint --no-witnesses --role buyer", _session(console_factory, box))

    status, _, err = _run("flags me-as-buyer --set 2", _session(console_factory, box))

    assert status == 2
    assert "2" in err


def test_setting_a_flag_on_a_label_of_ones_own_is_allowed_because_the_person_asked(
    box, console_factory,
):
    """@8t5uez4y: a partless alias may carry flags if and only if the person put them there.
    Asking for one is putting it there."""
    _run("mint --no-witnesses --alias mine", _session(console_factory, box))

    status, _, _ = _run("flags mine --set 7", _session(console_factory, box))

    assert status == 0
    assert box.facet(alias="mine,7") is not None


def test_a_label_with_a_comma_in_the_name_will_not_take_one(box, console_factory):
    """There is nowhere unambiguous to put it, and the remedy is a rename, which is the
    person's to make."""
    _run("mint --no-witnesses --alias 'Acme, Inc.'", _session(console_factory, box))

    status, _, err = _run("flags 'Acme, Inc.' --set 7", _session(console_factory, box))

    assert status == 2
    assert "comma" in err


def test_saying_both_set_and_clear_is_refused(box, console_factory):
    _run("mint --no-witnesses --role buyer", _session(console_factory, box))

    status, _, err = _run("flags me-as-buyer --set 1 --clear 7", _session(console_factory, box))

    assert status == 2
    assert "--set" in err and "--clear" in err


# --- the whole lockbox ---------------------------------------------------------------------


def test_the_bare_command_lists_every_entry_carrying_something(box, console_factory):
    """The maintenance view: what is flagged, and whose move it is."""
    _run(f"remember {own_key_aid()} --who Wanda --role witness", _session(console_factory, box))
    _run("mint --no-witnesses --role buyer --test", _session(console_factory, box))
    _run("mint --no-witnesses --role seller", _session(console_factory, box))

    status, out, _ = _run("flags", _session(console_factory, box))

    assert status == 0
    assert "wanda-as-witness,0" in out
    assert "me-as-buyer,6" in out
    assert "me-as-seller" not in out, "an entry with nothing on it is not maintenance"


def test_the_bare_command_says_whose_move_each_one_is(box, console_factory):
    """The shape `pending` established: a queue nobody can act on is a queue nobody reads."""
    _run(f"remember {own_key_aid()} --who Wanda --role witness", _session(console_factory, box))

    status, out, _ = _run("flags", _session(console_factory, box))

    assert status == 0
    assert "confirm" in out


def test_a_lockbox_with_nothing_flagged_says_so_in_one_line(box, console_factory):
    _run("mint --no-witnesses --role seller", _session(console_factory, box))

    status, out, _ = _run("flags", _session(console_factory, box))

    assert status == 0
    assert len(out.splitlines()) == 1


def test_changing_a_flag_on_nobody_in_particular_is_refused(box, console_factory):
    """Bare `flags` is a listing, so a line that asks to change one has not said which."""
    status, _, err = _run("flags --set 7", _session(console_factory, box))

    assert status == 2
    assert "--set" in err


def test_an_entry_with_no_name_at_all_carries_nothing(box, console_factory):
    """A flag rides on a name, so an identifier that has none has nowhere to carry one — and
    the screen answers rather than failing on the way to an answer."""
    _run("mint --no-witnesses", _session(console_factory, box))
    facet = next(iter(box.facets()))

    status, out, _ = _run(f"flags {facet.aid}", _session(console_factory, box))

    assert status == 0
    assert "Nothing is flagged" in out


def test_something_that_is_not_a_digit_at_all_is_refused(box, console_factory):
    _run("mint --no-witnesses --role buyer", _session(console_factory, box))

    status, _, err = _run("flags me-as-buyer --set pairwise", _session(console_factory, box))

    assert status == 2
    assert "digit" in err


def test_a_flag_that_is_only_a_fact_asks_nothing_of_anybody(box, console_factory):
    """Test, retired and compromised are facts about an identifier rather than work waiting to
    be done, so the maintenance view says so instead of inventing a chore."""
    _run("mint --no-witnesses --role buyer --test", _session(console_factory, box))

    status, out, _ = _run("flags", _session(console_factory, box))

    assert status == 0
    assert "nothing to do" in out


def test_flags_without_a_lockbox_is_refused(console_factory):
    status, _, err = _run("flags", _session(console_factory))
    assert status == 2
    assert "e.state.missing.session.lockbox.f" in err
