"""Where a value came from, asked at the moment the entry is made (`this.i` @7zqsgz78).

@7qcm7m6u decided that heti maintains the unverified flag rather than warning about it, and
leaned on a claim that turned out to be about heti rather than about the world: that every
resolution yields an unconfirmed entry. It does, but only because heti never asked. Somebody who
received an identifier over a channel they already trusted to be the other party has performed the
confirm ceremony out of band, in advance, and making them do it again against a value those same
people sent is ceremony for its own sake.

So both doors ask, and the question has three properties that are not negotiable.

**It is not a y/n.** `confirm`'s own reason — that y/n is what people answer without reading —
applies with more force here, because a keystroke that clears the doubt is cheaper than the
ceremony it stands in for, and that is how a ceremony gets hollowed out. A word is typed, exactly
as `confirm` and `abandon` and `forget` ask for one.

**It asks about provenance, and the untrusted route is what silence means.** Nobody is talked into
anything by a prompt they skipped, and a script that pipes lines into heti gets the careful answer
rather than the convenient one.

**It asks about the assertion rather than the transport.** COIA is strict that confirming who
somebody is while leaving their capacity open does not clear the flag, so the question names what
is being vouched for — this identifier is that party, acting in that role, in that context — and
not merely that the link arrived unaltered.

`remember` carries these tests rather than `resolve`, because the two share the ceremony and this
door needs no network: an identifier that carries its own key has nothing to fetch (@93zcwvcs).
The rows that prove `resolve` asks the same question live beside the other live-witness rows.
"""


from __future__ import annotations

from .conftest import RECOVERY

import pytest
from keri.core import signing

from heti.anchored import produce
from heti.tui.commands import run_line
from heti.tui.session import Session


def own_key_aid(seed: bytes = b"a provenance aid") -> str:
    return signing.Salter(raw=seed).signers(count=1, transferable=False)[0].verfer.qb64


AID = own_key_aid()


def _session(console_factory, box=None, **kwargs):
    session = Session(console=console_factory(**kwargs))
    session.lockbox = box
    return session


def _run(line, session):
    status = run_line(line, session)
    return status, session.console.out.getvalue(), session.console.err.getvalue()


@pytest.fixture
def box(home, passcode):
    with produce.Lockbox.create(recovery=RECOVERY, path=home, passcode=passcode, timeout=8.0) as opened:
        yield opened


# --- the question, and what each answer records -------------------------------------------


def test_an_entry_that_was_named_carries_the_doubt_in_its_alias(box, console_factory):
    """The default, and the case @7qcm7m6u was written about. Nobody said the value arrived over
    a channel they trusted, so the alias says as much wherever it travels."""
    session = _session(console_factory, box, answers=("Wanda", "witness", "", ""))

    status, out, _ = _run(f"remember {AID}", session)

    assert status == 0
    named = box.facet(aid=AID).naming
    assert named.alias == "wanda-witness,0"
    assert named.flags == "0"
    assert box.facet(aid=AID).confirmed is False
    assert "confirm" in out, "the screen names the verb that would clear it"


def test_a_value_that_came_over_a_trusted_channel_carries_no_doubt(box, console_factory):
    """The case heti used to make impossible. The ceremony was performed out of band before
    heti ever saw the value, and typing the word is how that is recorded."""
    session = _session(console_factory, box, answers=("Wanda", "witness", "", "trusted"))

    status, out, _ = _run(f"remember {AID}", session)

    assert status == 0
    named = box.facet(aid=AID).naming
    assert named.alias == "wanda-witness"
    assert named.flags == ""
    assert box.facet(aid=AID).confirmed is True
    assert "trusted" in out


def test_what_the_answer_rested_on_is_recorded_beside_it(box, console_factory):
    """Absence of the flag asserts nothing by itself, so heti keeps the sentence that says what
    the absence rests on — and a later screen can state it rather than implying evidence."""
    session = _session(console_factory, box, answers=("Wanda", "witness", "", "trusted"))

    _run(f"remember {AID}", session)

    ground = box.facet(aid=AID).confirmed_ground
    assert ground, "something was recorded"
    assert "trusted" in ground or "channel" in ground


def test_the_question_names_the_whole_assertion_and_not_the_link(box, console_factory):
    """COIA refuses to clear the flag on a partial confirmation: confirming who somebody is
    while leaving their capacity open still carries doubt. So the prompt says what is being
    vouched for, in the words the person themselves just typed."""
    prompts = []
    session = _session(console_factory, box, answers=("Wanda", "witness", "Acme", ""),
                       prompts=prompts)

    _, out, _ = _run(f"remember {AID}", session)

    said = out[:out.index("Type trusted")] if "Type trusted" in out else out
    assert "Wanda" in said and "witness" in said and "Acme" in said, (
        "the assertion is named where the person reads it, immediately above the question"
    )
    assert prompts[-1].startswith("Type trusted"), "and the question itself stays short"


def test_anything_other_than_the_word_is_the_careful_answer(box, console_factory):
    """Not a y/n, and not a fuzzy match either. The word or nothing."""
    for answer in ("y", "yes", "TRUSTED", "trusted enough", ""):
        aid = own_key_aid(answer.encode().ljust(16, b"-")[:16])
        session = _session(console_factory, box, answers=("Wanda", "witness", "", answer))

        _run(f"remember {aid}", session)

        assert box.facet(aid=aid).confirmed is False, answer


def test_a_prompt_nobody_is_there_to_answer_takes_the_careful_reading(box, console_factory):
    """A piped script, or a terminal at Ctrl-D. Silence is never taken for assent."""
    session = _session(console_factory, box, answers=("Wanda", "witness", ""))

    status, _, _ = _run(f"remember {AID}", session)

    assert status == 0
    assert box.facet(aid=AID).confirmed is False
    assert box.facet(aid=AID).naming.flags == "0"


def test_the_line_can_say_it_instead_of_the_prompt(box, console_factory):
    """For somebody who already knows, and for anything driving heti from a script."""
    prompts = []
    session = _session(console_factory, box, prompts=prompts)

    status, _, _ = _run(f"remember {AID} --who Wanda --role witness --trusted", session)

    assert status == 0
    assert box.facet(aid=AID).confirmed is True
    assert box.facet(aid=AID).naming.alias == "wanda-witness"
    assert prompts == [], "the line said all of it"


# --- a label of one's own is still a label ------------------------------------------------


def test_a_partless_entry_is_asked_the_same_question_and_carries_no_digit(box,
                                                                          console_factory):
    """The flag rides on the alias, and heti does not write one onto a label it did not
    compose. What it records is the same either way, and the screen says it in words."""
    session = _session(console_factory, box, answers=("",))

    status, out, _ = _run(f"remember {AID} 'the notary'", session)

    assert status == 0
    named = box.facet(aid=AID).naming
    assert named.alias == "the notary"
    assert named.flags == ""
    assert box.facet(aid=AID).confirmed is False
    assert "not yet confirmed" in out or "unconfirmed" in out


def test_an_entry_with_no_name_at_all_is_still_asked(box, console_factory):
    """Declining to name somebody is not declining to say how you met them, and the decision
    is worth recording whether or not there is an alias to hang a digit on."""
    session = _session(console_factory, box, answers=("", "trusted"))

    status, _, _ = _run(f"remember {AID}", session)

    assert status == 0
    assert box.facet(aid=AID).naming.alias is None
    assert box.facet(aid=AID).confirmed is True


# --- confirm, afterwards ------------------------------------------------------------------


def test_confirming_later_drops_the_digit_from_the_alias(box, console_factory):
    """The other half of @7qcm7m6u: heti maintains the flag, so the ceremony that clears the
    doubt clears the digit with it, rather than leaving a warning nobody can act on."""
    session = _session(console_factory, box, answers=("Wanda", "witness", "", ""))
    _run(f"remember {AID}", session)
    assert box.facet(aid=AID).naming.alias == "wanda-witness,0"

    session = _session(console_factory, box, answers=("confirmed",))
    status, out, _ = _run("confirm wanda-witness,0", session)

    assert status == 0
    assert box.facet(aid=AID).naming.alias == "wanda-witness"
    assert "wanda-witness" in out


def test_confirming_a_label_of_ones_own_changes_no_string(box, console_factory):
    session = _session(console_factory, box)
    _run(f"remember {AID} 'the notary'", session)

    session = _session(console_factory, box, answers=("confirmed",))
    status, _, _ = _run("confirm 'the notary'", session)

    assert status == 0
    assert box.facet(aid=AID).naming.alias == "the notary"
    assert box.facet(aid=AID).confirmed is True


def test_the_ceremony_records_its_own_ground(box, console_factory):
    """`confirm` is a full-value comparison over a channel the person trusts, so what it rests
    on is that comparison — and saying so is what keeps an unflagged entry meaningful."""
    session = _session(console_factory, box, answers=("Wanda", "witness", "", ""))
    _run(f"remember {AID}", session)

    session = _session(console_factory, box, answers=("confirmed",))
    _run("confirm wanda-witness,0", session)

    assert "compar" in box.facet(aid=AID).confirmed_ground


# --- the shapes, refused before anything is written ---------------------------------------


def test_remember_still_takes_a_label_as_two_words(box, console_factory):
    """The shape that existed before this, unchanged: `remember <identifier> <alias>`."""
    session = _session(console_factory, box, answers=("",))

    status, _, _ = _run(f"remember {AID} wan", session)

    assert status == 0
    assert box.facet(aid=AID).naming.alias == "wan"
    assert box.facet(aid=AID).naming.parted is False


def test_a_label_and_the_parts_on_one_line_are_refused(box, console_factory):
    status, _, err = _run(f"remember {AID} wan --role witness", _session(console_factory, box))

    assert status == 2
    assert "role" in err.lower()


def test_a_role_with_nobody_named_is_refused(box, console_factory):
    """A role says what somebody is for, so it describes nothing on its own. The prompt asks
    who first for the same reason: a blank answer there ends the naming rather than going on
    to ask what an unnamed person does."""
    status, _, err = _run(f"remember {AID} --role witness", _session(console_factory, box))

    assert status == 2
    assert "--who" in err


def test_naming_a_contact_reflexively_is_refused(box, console_factory):
    """`--mine` says the subject is the person at the keyboard, and this door is for somebody
    else's identifier. The convention's reflexive case is for one's own."""
    status, _, err = _run(f"remember {AID} --role witness --mine", _session(console_factory, box))

    assert status == 2
    assert "--mine" in err or "own" in err
