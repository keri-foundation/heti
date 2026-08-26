"""Composing an alias from what heti knows, and reading the flags back off one.

The seam @8eunte04 draws: the library stores who, in what role, in what scope, and the rendered
string; the display layer is the only place that turns the first three into the fourth, because
rendering needs ``heti.coia`` and the quarantine forbids the library importing it. This module is
that place, and it is deliberately made of functions rather than screens — every command in the
next tranche calls into it, and a rule proved once here is a rule none of them can get wrong
separately.

Three things it has to get right, and they are the three the design keeps circling back to.

**A parted entry is recomposed, never patched.** Heti holds the parts, so the way to change what an
alias says is to say it again from the parts. String surgery on a rendered alias is how the flag
digit and the name segment get confused with each other, which is the collision COIA v2 moved the
flags to a suffix to escape.

**A partless entry is left exactly as it was typed.** Every alias in every existing lockbox is one,
and so is any label a person insists on. heti will read flags off one when the person put them
there, and will never add one.

**A comma is only a delimiter when what follows it is digits.** A person who called something
``Acme, Inc.`` wrote punctuation, not a flag group, and a reader that took the second half for a
flag would be inventing a warning. The same reading rule then makes it honest to refuse to *write*
flags onto such a label, because there is nowhere unambiguous to put them.
"""

from __future__ import annotations

import pytest

from heti.anchored.produce.naming import Naming
from heti.tui import aliasing, errors

EN = "en"


# --- composing ---------------------------------------------------------------------------


def test_a_reflexive_alias_takes_the_pronoun_and_never_a_name() -> None:
    """One's own identifier, which is what `mint` makes. COIA marks it by the caller asking,
    so heti passes the sentinel rather than the word "me"."""
    assert aliasing.compose(language=EN, role="treasurer", scope="Acme", reflexive=True) == (
        "me-treasurer-acme"
    )


def test_somebody_elses_alias_takes_their_name() -> None:
    assert aliasing.compose(language=EN, who="Cecilia", role="CEO", scope="Acme") == (
        "cecilia-ceo-acme"
    )


def test_an_unconstrained_context_leaves_the_scope_phrase_out() -> None:
    assert aliasing.compose(language=EN, who="Fred", role="cofounder") == "fred-cofounder"


def test_flags_arrive_after_a_comma_in_the_order_the_spec_fixes() -> None:
    """Descending, so the most serious digit reads first, and deduplicated — neither of which
    the caller has to know."""
    assert aliasing.compose(language=EN, who="Bob", role="payee", flags="69") == (
        "bob-payee,96"
    )
    assert aliasing.compose(language=EN, who="Bob", role="payee", flags="000") == "bob-payee,0"


def test_what_a_person_typed_is_normalized_on_the_way_in() -> None:
    """The three answers are free text a person typed into a prompt, so they arrive with
    capitals and punctuation in them and the alias never does."""
    assert aliasing.compose(language=EN, who="O'Brien & Sons", role="V.P.",
                            scope="Acme, Inc.") == "o-brien-sons-v-p-acme-inc"


def test_a_role_that_survives_nothing_is_refused_in_words_a_person_can_act_on(
    raises_code,
) -> None:
    """Reachable by typing: a person who answers the role prompt with a full stop. The library
    would raise a ValueError at this, which is right for a programming error and wrong for a
    person, so it leaves through the person-facing door instead."""
    with raises_code(errors.ALIAS_UNCOMPOSABLE) as caught:
        aliasing.compose(language=EN, who="Bob", role=".")
    assert "role" in str(caught.value)


def test_a_subject_that_survives_nothing_is_refused_the_same_way(raises_code) -> None:
    with raises_code(errors.ALIAS_UNCOMPOSABLE):
        aliasing.compose(language=EN, who="  ", role="CEO")


def test_a_language_heti_does_not_carry_is_refused_rather_than_falling_back(raises_code) -> None:
    """Unreachable through the settings file, which checks this when it is read. Kept because
    the rule is COIA's rather than the settings file's, and a second caller would not know.

    ``kl`` rather than ``fr``: Appendix A.1 tabulates twelve languages and heti carries all
    twelve, so the refusal now has to be provoked by a code the appendix does not list."""
    with raises_code(errors.ALIAS_UNCOMPOSABLE):
        aliasing.compose(language="kl", who="Bob", role="CEO")


# --- which flags may go where ------------------------------------------------------------


@pytest.mark.parametrize("digit", ["2", "3"])
def test_a_reserved_digit_is_refused_before_the_convention_is_asked(raises_code, digit) -> None:
    """COIA reserves 2 and 3 and forbids a generator emitting either. Refused here rather than
    deeper down so the refusal can say which digits exist, which is the person's next move."""
    with raises_code(errors.FLAG_REFUSED) as caught:
        aliasing.compose(language=EN, who="Bob", role="CEO", flags=digit)
    assert digit in str(caught.value)


def test_a_flag_that_is_not_a_digit_at_all_is_refused(raises_code) -> None:
    with raises_code(errors.FLAG_REFUSED):
        aliasing.compose(language=EN, who="Bob", role="CEO", flags="x")


def test_the_unverified_flag_is_refused_on_ones_own_identifier(raises_code) -> None:
    """The rule the stored reflexive mark exists to make checkable. There is no man in the
    middle between a person and their own identifier, so the doubt the flag records cannot
    arise — and the refusal says that rather than citing a section number."""
    with raises_code(errors.FLAG_REFUSED) as caught:
        aliasing.compose(language=EN, role="CEO", reflexive=True, flags="0")
    assert "your own" in str(caught.value)


def test_every_other_flag_is_fine_on_ones_own_identifier() -> None:
    """Only the unverified one is ruled out. A person's own identifier can be a test one, can
    be retired, and can be discovered to be compromised."""
    assert aliasing.compose(language=EN, role="CEO", reflexive=True, flags="6") == "me-ceo,6"
    assert aliasing.compose(language=EN, role="CEO", reflexive=True, flags="98") == "me-ceo,98"


# --- reading flags back off an alias -----------------------------------------------------


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("bob-ceo", ("bob-ceo", "", "")),
        ("bob-ceo,0", ("bob-ceo", "0", "")),
        ("bob-ceo,96", ("bob-ceo", "96", "")),
        ("bob-ceo,69", ("bob-ceo", "96", "")),
        ("bob-ceo,9,73", ("bob-ceo", "9", "73")),
        ("bob-ceo,,7", ("bob-ceo", "", "7")),
    ],
)
def test_an_alias_that_carries_flags_is_split_into_its_parts(text: str, expected: tuple) -> None:
    assert aliasing.flags_in(text) == expected


@pytest.mark.parametrize(
    "text",
    [
        "Acme, Inc.",
        "Bob, the one from accounting",
        "bob-ceo,9a",
        "bob-ceo,9,7,5",
        "a,b,c,d",
    ],
)
def test_a_comma_that_is_not_a_delimiter_leaves_the_label_whole(text: str) -> None:
    """A person who wrote punctuation gets punctuation back. Reading the second half as a flag
    would be heti inventing a warning nobody recorded, which is worse than missing one."""
    assert aliasing.flags_in(text) is None


def test_a_label_with_no_flags_at_all_still_splits() -> None:
    """The distinction is between "no flags" and "not a flagged alias at all", because the
    second is what decides whether flags may be written onto it later."""
    assert aliasing.flags_in("Ceci") == ("ceci", "", "")


# --- digits from a version of the convention this build has not read ----------------------


def test_a_digit_the_registry_does_not_assign_is_surfaced_rather_than_ignored() -> None:
    """§6.3: an unrecognized digit in the first group is a warning from a later version of the
    specification, so a reader must surface it. Position is a severity hint, since the digits
    are ordered by seriousness."""
    assert aliasing.unrecognized("0") == ()
    assert aliasing.unrecognized("2") == ("2",)
    assert aliasing.unrecognized("93") == ("3",)


def test_a_flag_is_described_in_the_words_a_screen_can_show() -> None:
    assert "unverified" in aliasing.described("0").lower()
    assert "compromised" in aliasing.described("9").lower()


def test_a_flag_nobody_recognizes_is_described_as_exactly_that() -> None:
    """Honest rather than silent: the digit means something to whoever wrote it, this build
    does not know what, and where it sits in the ordering is the only hint available."""
    said = aliasing.described("3")
    assert "3" in said
    assert "not know" in said or "does not" in said


# --- what to store for one entry ---------------------------------------------------------


def test_a_parted_entry_is_recomposed_from_its_parts() -> None:
    """Never patched. The parts are what heti has, so saying it again from them is the only
    operation that cannot go wrong on a string."""
    named = Naming(alias="cecilia-ceo-acme", who="Cecilia", role="CEO", scope="Acme")
    assert aliasing.rendered(named, language=EN, flags="0") == "cecilia-ceo-acme,0"
    assert aliasing.rendered(named, language=EN, flags="") == "cecilia-ceo-acme"


def test_a_reflexive_entry_is_recomposed_with_the_pronoun_of_the_current_language() -> None:
    """Which is why no pronoun is stored: the language is a lockbox setting a person may
    change, and the alias follows it."""
    named = Naming(alias="me-ceo", role="CEO", reflexive=True)
    assert aliasing.rendered(named, language=EN, flags="6") == "me-ceo,6"


def test_a_partless_entry_keeps_the_string_it_was_given() -> None:
    named = Naming(alias="Ceci")
    assert aliasing.rendered(named, language=EN, flags="") == "Ceci"


def test_a_partless_entry_takes_flags_onto_the_end_when_it_is_asked_to() -> None:
    """The person asked, which is the only way a partless alias gets a flag. The label itself
    is untouched — heti does not normalize somebody's own spelling on the way past."""
    assert aliasing.rendered(Naming(alias="Ceci"), language=EN, flags="0") == "Ceci,0"
    assert aliasing.rendered(Naming(alias="Ceci,0"), language=EN, flags="") == "Ceci"
    assert aliasing.rendered(Naming(alias="Ceci,0"), language=EN, flags="96") == "Ceci,96"


def test_a_partless_label_whose_comma_is_punctuation_will_not_take_flags(raises_code) -> None:
    """There is nowhere unambiguous to put them: the same reading rule that keeps ``Acme, Inc.``
    whole would read the result as a label with a stranger comma in it. The remedy is a rename,
    which is the person's to make."""
    with raises_code(errors.FLAG_REFUSED) as caught:
        aliasing.rendered(Naming(alias="Acme, Inc."), language=EN, flags="0")
    assert "comma" in str(caught.value)


def test_a_label_with_a_punctuation_comma_and_no_flags_is_left_alone() -> None:
    """Refusing only bites when a flag is actually being written, so an entry like this is
    perfectly usable for everything else."""
    assert aliasing.rendered(Naming(alias="Acme, Inc."), language=EN, flags="") == "Acme, Inc."


def test_an_entry_with_no_alias_at_all_stays_that_way() -> None:
    assert aliasing.rendered(Naming(alias=None), language=EN, flags="") is None
