"""Naming an identifier of one's own, and changing what one is called.

`this.i` @8t5uez4y: heti composes an alias from three answers rather than taking a string
somebody typed. `mint` is where an identifier of one's own is named, so it is where the answers
are asked for — the alias is reflexive by construction, so there are only two questions, and
"what role?" is one a person can answer while they are already thinking about why they are making
the identifier.

Nothing here refuses. A person who wants their own label says so and keeps it, an identifier can
still be minted with no name at all, and a prompt nobody is there to answer leaves things exactly
as they were before any of this existed. What changes is what happens when somebody does answer:
heti knows what the alias means afterwards, which is what lets it maintain flags on one, notice
when a role has changed, and explain what a digit is doing there.
"""


from __future__ import annotations

from .conftest import RECOVERY

import pytest

from heti.anchored import produce
from heti.tui.commands import run_line
from heti.tui.session import Session

A_WITNESS = "BGKVzj4ve0VSd8z_AmvhLg4lqcC_9WYX90k03q-R_Ydo"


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


def only(box):
    """The one facet this lockbox holds, whatever it ended up called."""
    found = list(box.facets())
    assert len(found) == 1, found
    return found[0]


# --- mint composes ------------------------------------------------------------------------


def test_mint_asks_what_the_identifier_is_for_and_composes_the_answer(box, console_factory):
    """The two questions, and the alias that comes out. Reflexive by construction: it is one of
    your own identifiers, so the subject is you and the convention writes the pronoun."""
    prompts = []
    session = _session(console_factory, box, answers=("treasurer", "Acme"), prompts=prompts)

    status, out, _ = _run("mint --no-witnesses", session)

    assert status == 0
    named = only(box).naming
    assert named.alias == "me-treasurer-acme"
    assert (named.role, named.scope, named.reflexive) == ("treasurer", "Acme", True)
    assert named.who == ""
    assert "me-treasurer-acme" in out
    assert len(prompts) == 3, prompts
    assert prompts[-1] == "Recovery code: "


def test_an_unconstrained_context_is_a_blank_answer(box, console_factory):
    """The scope is optional in the convention, so it is optional at the prompt, and a blank
    line is how a person says the context is not worth naming."""
    session = _session(console_factory, box, answers=("treasurer", ""))

    _run("mint --no-witnesses", session)

    assert only(box).naming.alias == "me-treasurer"


def test_the_answers_can_be_given_on_the_line_instead(box, console_factory):
    """For somebody who already knows, and for anything driving heti from a script. Nothing is
    asked when the line says it."""
    prompts = []
    session = _session(console_factory, box, prompts=prompts)

    _run("mint --no-witnesses --role treasurer --scope Acme", session)

    assert only(box).naming.alias == "me-treasurer-acme"
    assert prompts == ["Recovery code: "], "the line gave the naming answers"


def test_a_scope_on_the_line_without_a_role_is_refused(box, console_factory):
    """Half an answer. The role is the part the convention cannot do without, so a line that
    gives only the other one has not said what it meant."""
    status, _, err = _run("mint --no-witnesses --scope Acme", _session(console_factory, box))

    assert status == 2
    assert "role" in err


def test_a_person_who_wants_their_own_label_says_so_and_keeps_it(box, console_factory):
    """`--alias` means exactly what it always meant: this string, as typed. The entry has no
    parts, which is a permanent and perfectly good state — heti simply cannot re-render it."""
    prompts = []
    session = _session(console_factory, box, prompts=prompts)

    _run("mint --no-witnesses --alias 'the trading one'", session)

    named = only(box).naming
    assert named.alias == "the trading one"
    assert named.parted is False
    assert prompts == ["Recovery code: "], "the line gave the label"


def test_saying_both_is_refused_rather_than_guessed_between(box, console_factory):
    status, _, err = _run("mint --no-witnesses --alias mine --role treasurer",
                          _session(console_factory, box))

    assert status == 2
    assert "--alias" in err and "--role" in err


def test_a_prompt_nobody_is_there_to_answer_leaves_it_unnamed(box, console_factory):
    """A piped script, or a terminal at Ctrl-D. This is what `mint` did before any of this
    existed, so nothing that used to work has stopped working."""
    session = _session(console_factory, box)

    status, out, _ = _run("mint --no-witnesses", session)

    assert status == 0
    assert only(box).naming.alias is None
    assert only(box).aid in out


def test_a_role_nobody_typed_leaves_it_unnamed_too(box, console_factory):
    """Answering the first question with a blank line is a person declining to name it, which
    is the same outcome as declining to answer at all."""
    session = _session(console_factory, box, answers=("",))

    _run("mint --no-witnesses", session)

    assert only(box).naming.alias is None


def test_a_role_that_survives_nothing_is_refused_in_the_persons_own_words(box, console_factory):
    """Not the same as a blank line. Somebody typed something, and heti has to say why it
    could not use it rather than quietly leaving the identifier unnamed."""
    session = _session(console_factory, box, answers=(".", ""))

    status, _, err = _run("mint --no-witnesses", session)

    assert status == 2
    assert "alias" in err.lower()


def test_the_identifier_exists_even_when_the_naming_fails(box, console_factory):
    """Minting is permanent and naming is not, so the order matters: the identifier is made
    first, and a name that will not compose costs a refusal rather than the identifier."""
    session = _session(console_factory, box, answers=(".", ""))

    _run("mint --no-witnesses", session)

    assert only(box).naming.alias is None, "made, and left unnamed"


# --- rename edits the parts -----------------------------------------------------------------


def test_rename_with_a_string_is_what_it_always_was(box, console_factory):
    """Two words, no flags: this exact label. It makes the entry partless, which is what a
    person asking for their own label is asking for."""
    session = _session(console_factory, box, answers=("treasurer", "Acme"))
    _run("mint --no-witnesses", session)

    _run("rename me-treasurer-acme Ceci", session)

    named = only(box).naming
    assert named.alias == "Ceci"
    assert named.parted is False


def test_rename_can_change_one_part_and_leave_the_rest(box, console_factory):
    """The point of holding the parts. A promotion is one word, and the alias follows."""
    session = _session(console_factory, box, answers=("treasurer", "Acme"))
    _run("mint --no-witnesses", session)

    status, out, _ = _run("rename me-treasurer-acme --role CFO", session)

    assert status == 0
    named = only(box).naming
    assert named.alias == "me-cfo-acme"
    assert (named.role, named.scope, named.reflexive) == ("CFO", "Acme", True)
    assert "me-cfo-acme" in out


def test_a_scope_can_be_dropped_by_naming_it_empty(box, console_factory):
    session = _session(console_factory, box, answers=("treasurer", "Acme"))
    _run("mint --no-witnesses", session)

    _run("rename me-treasurer-acme --scope ''", session)

    assert only(box).naming.alias == "me-treasurer"


def test_editing_a_part_of_an_entry_that_has_none_is_refused_and_says_what_to_do(
    box, console_factory,
):
    """A partless entry has nothing to edit. The remedy is to give it parts, which the refusal
    names, rather than heti guessing them out of the label it was handed."""
    session = _session(console_factory, box)
    _run("mint --no-witnesses --alias mine", session)

    status, _, err = _run("rename mine --role CFO", session)

    assert status == 2
    assert "--who" in err or "role and" in err


def test_giving_a_partless_entry_its_parts_is_one_command(box, console_factory):
    """The way out of the partless state, and the offer heti makes when it notices one. Both
    parts arrive together, so there is no half-named state in between."""
    session = _session(console_factory, box)
    _run("mint --no-witnesses --alias mine", session)

    status, _, _ = _run("rename mine --role treasurer --scope Acme --mine", session)

    assert status == 0
    named = only(box).naming
    assert named.alias == "me-treasurer-acme"
    assert named.reflexive is True


def test_naming_somebody_else_takes_a_who(box, console_factory):
    """`--mine` and `--who` are the two ways to answer the subject question, and exactly one of
    them is right for any entry — which is why neither is a default."""
    from keri.core import signing

    aid = signing.Salter(raw=b"a witness aid---").signers(
        count=1, transferable=False)[0].verfer.qb64
    box.remember(aid=aid, alias="the notary")
    session = _session(console_factory, box)

    status, _, _ = _run("rename 'the notary' --who Wanda --role witness", session)

    assert status == 0
    named = box.facet(aid=aid).naming
    assert named.alias == "wanda-witness,0", (
        "a rename is not a decision about who is behind an identifier, so the doubt rides "
        "along rather than being dropped by the escape hatch"
    )
    assert (named.who, named.reflexive) == ("Wanda", False)


def test_saying_both_who_and_mine_is_refused(box, console_factory):
    session = _session(console_factory, box, answers=("treasurer", "Acme"))
    _run("mint --no-witnesses", session)

    status, _, err = _run("rename me-treasurer-acme --who Cecilia --mine --role CEO",
                          session)

    assert status == 2
    assert "--who" in err and "--mine" in err


def test_a_new_label_and_a_part_on_one_line_are_refused(box, console_factory):
    """The two forms of rename say different things about the same entry, so a line carrying
    both has not decided which one it meant."""
    session = _session(console_factory, box, answers=("treasurer", "Acme"))
    _run("mint --no-witnesses", session)

    status, _, err = _run("rename me-treasurer-acme Ceci --role CFO", session)

    assert status == 2
    assert "role" in err.lower()
