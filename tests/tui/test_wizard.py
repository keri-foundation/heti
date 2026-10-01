"""U17: the wizard — recursion, paths, counts, macros, and judgment that may only re-ask.

Unit tests over `heti.tui.wizard`, with no lockbox anywhere. That is the point of the module's
shape: it takes a walked schema and an `Ask` carrying the console, the acting identifier and an
alias map, so it is a pure function of (schema, answers) and every branch of it can be provoked
by scripting answers rather than by arranging a credential.

The rows that matter most are the ones about *direction*. Everything checked here is a second,
weaker copy of what the schema enforces, and being more permissive costs nothing while being
more restrictive makes a valid credential unissuable (`this.i` @29fgxphv). So every check has a
row proving it yields when the same answer comes back.
"""

from datetime import datetime, timezone

import pytest

from heti.anchored.produce import SchemaField
from heti.tui import wizard


def _ask(console_factory, answers, *, acting="EME", contacts=None, prompts=None, clock=None):
    console = console_factory(answers=answers, prompts=prompts)
    extra = {} if clock is None else {"clock": clock}
    return wizard.Ask(console=console, acting=acting, contacts=contacts or {}, **extra), console


def _field(name="grade", **kwargs):
    kwargs.setdefault("kind", "string")
    return SchemaField(name=name, **kwargs)


# --- the flat case, and the path ---


def test_a_flat_field_is_asked_for_by_name(console_factory):
    ask, _ = _ask(console_factory, ("gold",))
    assert wizard.asked(ask, (_field(),)) == {"grade": "gold"}


def test_an_optional_field_left_blank_is_omitted(console_factory):
    ask, _ = _ask(console_factory, ("",))
    assert wizard.asked(ask, (_field(),)) == {}


def test_a_nested_field_is_named_by_its_whole_path(console_factory):
    prompts = []
    ask, _ = _ask(console_factory, ("paymaster",), prompts=prompts)
    shape = (_field("facet", kind="object", required=True,
                    fields=(_field("role", required=True),)),)

    wizard.asked(ask, shape)

    assert any("facet.role" in prompt for prompt in prompts), \
        "the path says where you are, because indentation alone does not survive wrapping"


def test_a_nested_field_is_indented_as_well(console_factory):
    prompts = []
    ask, _ = _ask(console_factory, ("paymaster",), prompts=prompts)
    shape = (_field("facet", kind="object", required=True,
                    fields=(_field("role", required=True),)),)

    wizard.asked(ask, shape)

    inner = next(prompt for prompt in prompts if "facet.role" in prompt)
    assert inner.startswith("  "), "indentation reinforces the path; it never replaces it"


def test_nesting_produces_a_nested_answer(console_factory):
    ask, _ = _ask(console_factory, ("paymaster", "act"))
    shape = (_field("facet", kind="object", required=True, fields=(
        _field("role", required=True), _field("mode", required=True),
    )),)

    assert wizard.asked(ask, shape) == {"facet": {"role": "paymaster", "mode": "act"}}


def test_an_optional_object_is_offered_before_it_is_walked(console_factory):
    """Otherwise somebody gets dragged through four fields of a block they did not want."""
    ask, _ = _ask(console_factory, ("",))
    shape = (_field("constraints", kind="object", fields=(_field("acts", required=True),)),)
    assert wizard.asked(ask, shape) == {}


def test_an_optional_object_that_is_wanted_is_walked(console_factory):
    ask, _ = _ask(console_factory, ("y", "create commitment"))
    shape = (_field("constraints", kind="object", fields=(_field("acts", required=True),)),)
    assert wizard.asked(ask, shape) == {"constraints": {"acts": "create commitment"}}


# --- lists: the part recursion does not solve ---


def test_a_list_asks_how_many_and_then_asks_that_many_times(console_factory):
    prompts = []
    ask, _ = _ask(console_factory, ("2", "one", "two"), prompts=prompts)
    shape = (_field("acts", kind="array", required=True, item=_field("", required=True)),)

    assert wizard.asked(ask, shape) == {"acts": ["one", "two"]}
    assert any("acts[0]" in prompt for prompt in prompts)
    assert any("acts[1]" in prompt for prompt in prompts)


def test_a_count_that_is_not_a_number_is_asked_again(console_factory):
    ask, console = _ask(console_factory, ("lots", "1", "one"))
    shape = (_field("acts", kind="array", required=True, item=_field("", required=True)),)

    assert wizard.asked(ask, shape) == {"acts": ["one"]}
    assert "wants a number" in console.out.getvalue()


def test_a_blank_count_leaves_an_optional_list_out(console_factory):
    ask, _ = _ask(console_factory, ("",))
    shape = (_field("acts", kind="array", item=_field("")),)
    assert wizard.asked(ask, shape) == {}


def test_a_blank_count_on_a_required_list_gives_an_empty_one(console_factory):
    """Required and empty is a different claim from absent, and the schema judges which it
    wanted — this surface does not decide that for it."""
    ask, _ = _ask(console_factory, ("",))
    shape = (_field("acts", kind="array", required=True, item=_field("")),)
    assert wizard.asked(ask, shape) == {"acts": []}


def test_a_list_of_objects_walks_each_entry(console_factory):
    ask, _ = _ask(console_factory, ("2", "ann", "bob"))
    shape = (_field("rows", kind="array", required=True, item=_field(
        "", kind="object", required=True, fields=(_field("who", required=True),))),)
    assert wizard.asked(ask, shape) == {"rows": [{"who": "ann"}, {"who": "bob"}]}


def test_an_omitted_list_entry_is_empty_rather_than_missing(console_factory):
    """A list with a hole in it would be a different shape from the one that was asked for."""
    ask, _ = _ask(console_factory, ("2", "one", ""))
    shape = (_field("acts", kind="array", required=True, item=_field("")),)
    assert wizard.asked(ask, shape) == {"acts": ["one", ""]}


# --- macros ---


def test_now_becomes_a_timestamp(console_factory):
    ask, _ = _ask(console_factory, ("<NOW>",))
    (value,) = wizard.asked(ask, (_field("dt"),)).values()
    assert value.endswith("+00:00") and "T" in value


def test_now_is_the_instant_the_clock_names(console_factory):
    """Tick 3drf: with the clock injected, `<NOW>` is checked against a known instant rather
    than for its shape alone, so a wrong field order or a dropped microsecond would fail."""
    instant = datetime(2026, 10, 1, 12, 34, 56, 789, tzinfo=timezone.utc)
    ask, _ = _ask(console_factory, ("<NOW>",), clock=lambda: instant)
    assert wizard.asked(ask, (_field("dt"),)) == {"dt": "2026-10-01T12:34:56.000789+00:00"}


def test_me_becomes_the_acting_identifier(console_factory):
    ask, _ = _ask(console_factory, ("<ME>",), acting="EMINE")
    assert wizard.asked(ask, (_field("who"),)) == {"who": "EMINE"}


def test_an_alias_becomes_the_identifier_behind_it(console_factory):
    """@9fnfvyhh promised the wizard completes AIDs from contacts; only `--to` did, and a
    GCD-shaped schema carries AIDs in nested fields no flag can reach."""
    ask, _ = _ask(console_factory, ("<@bob>",), contacts={"bob": "EBOB"})
    assert wizard.asked(ask, (_field("who"),)) == {"who": "EBOB"}


def test_a_macro_is_only_a_macro_when_it_is_the_whole_answer(console_factory):
    ask, _ = _ask(console_factory, ("see <NOW> for details",))
    assert wizard.asked(ask, (_field("note"),)) == {"note": "see <NOW> for details"}


def test_a_doubled_macro_is_how_a_literal_one_is_typed(console_factory):
    ask, _ = _ask(console_factory, ("<<NOW>>",))
    assert wizard.asked(ask, (_field("note"),)) == {"note": "<NOW>"}


def test_a_macro_nobody_knows_is_queried_and_then_taken_literally(console_factory):
    """Typo or not, saying it twice means it. The wizard never simply swallows something it
    did not understand, and never refuses over it either."""
    ask, console = _ask(console_factory, ("<FROB>", "<FROB>"))
    assert wizard.asked(ask, (_field("note"),)) == {"note": "<FROB>"}
    assert "don't know that one" in console.out.getvalue()


def test_an_alias_nobody_knows_is_queried_the_same_way(console_factory):
    ask, _ = _ask(console_factory, ("<@nobody>", "<@nobody>"), contacts={"bob": "EBOB"})
    assert wizard.asked(ask, (_field("who"),)) == {"who": "<@nobody>"}


# --- `?` ---


def test_a_question_mark_explains_the_field_and_asks_again(console_factory):
    ask, console = _ask(console_factory, ("?", "gold"))
    shape = (_field("grade", title="Grade", description="How good.",
                    choices=("gold", "silver"), min_length=2, max_length=8,
                    pattern="^[a-z]+$", required=True),)

    assert wizard.asked(ask, shape) == {"grade": "gold"}

    shown = console.out.getvalue()
    assert "Grade" in shown and "How good." in shown
    assert "required" in shown
    assert "gold, silver" in shown
    assert "at least 2 characters" in shown and "at most 8 characters" in shown
    assert "^[a-z]+$" in shown


def test_a_field_with_no_words_of_its_own_says_so_rather_than_inventing_any(console_factory):
    ask, console = _ask(console_factory, ("?", "x"))
    wizard.asked(ask, (_field("bare"),))
    assert "no title" in console.out.getvalue()


def test_the_numeric_bounds_are_explained_too(console_factory):
    ask, console = _ask(console_factory, ("?", "5"))
    wizard.asked(ask, (_field("n", kind="integer", minimum=1, maximum=9,
                              exclusive_minimum=0, exclusive_maximum=10),))
    shown = console.out.getvalue()
    assert "not below 1" in shown and "not above 9" in shown
    assert "above 0" in shown and "below 10" in shown


# --- the advisory checks, and the direction they may never diverge in ---


def test_an_answer_outside_an_enum_is_queried(console_factory):
    ask, console = _ask(console_factory, ("bronze", "gold"))
    shape = (_field("grade", choices=("gold", "silver"), required=True),)
    assert wizard.asked(ask, shape) == {"grade": "gold"}
    assert "allows gold, silver" in console.out.getvalue()


def test_an_answer_outside_an_enum_is_accepted_when_it_is_given_twice(console_factory):
    """The invariant. The schema is what refuses an issuance; this surface may only re-ask."""
    ask, _ = _ask(console_factory, ("bronze", "bronze"))
    shape = (_field("grade", choices=("gold", "silver"), required=True),)
    assert wizard.asked(ask, shape) == {"grade": "bronze"}


@pytest.mark.parametrize("kwargs, bad, good, says", [
    (dict(min_length=4), "ab", "abcd", "at least 4"),
    (dict(max_length=2), "abcd", "ab", "at most 2"),
    (dict(pattern="^[a-z]+$"), "ABC", "abc", "matching"),
    (dict(kind="integer", minimum=5), "1", "7", "below 5"),
    (dict(kind="integer", maximum=5), "9", "3", "above 5"),
    (dict(kind="integer", exclusive_minimum=5), "5", "6", "not above 5"),
    (dict(kind="integer", exclusive_maximum=5), "5", "4", "not below 5"),
    (dict(kind="integer"), "not a number", "4", "whole number"),
    (dict(kind="number"), "not a number", "4.5", "a number"),
])
def test_a_bound_is_advised_on_and_then_yields(console_factory, kwargs, bad, good, says):
    ask, console = _ask(console_factory, (bad, good))
    assert wizard.asked(ask, (_field("x", required=True, **kwargs),)) == {"x": good}
    assert says in console.out.getvalue()

    again, _ = _ask(console_factory, (bad, bad))
    assert wizard.asked(again, (_field("x", required=True, **kwargs),)) == {"x": bad}


def test_a_pattern_is_unanchored_the_way_json_schema_says(console_factory):
    """`re.search`, never `fullmatch`. Anchoring it would refuse values the schema accepts,
    which is the one direction this surface may not take."""
    ask, console = _ask(console_factory, ("xxABCxx",))
    assert wizard.asked(ask, (_field("x", pattern="ABC", required=True),)) == {"x": "xxABCxx"}
    assert "matching" not in console.out.getvalue()


def test_a_pattern_python_cannot_compile_is_skipped_rather_than_failed(console_factory):
    """ECMA-262 is not Python's dialect. A pattern this surface cannot read is one it has no
    opinion about, not one it may fail somebody over."""
    ask, console = _ask(console_factory, ("anything",))
    assert wizard.asked(ask, (_field("x", pattern="(unclosed", required=True),)) == \
        {"x": "anything"}
    assert "matching" not in console.out.getvalue()


def test_a_required_field_left_blank_is_asked_again_and_then_yields(console_factory):
    ask, console = _ask(console_factory, ("", "", ))
    assert wizard.asked(ask, (_field("grade", required=True),)) == {"grade": ""}
    assert "asks for this one" in console.out.getvalue()


def test_no_bound_is_applied_to_a_field_the_schema_did_not_type_as_a_number(console_factory):
    """A union like `["integer","string"]` walks to kind `unknown`, and a non-numeric answer
    is legitimate there."""
    ask, console = _ask(console_factory, ("words",))
    assert wizard.asked(ask, (_field("x", kind="unknown", required=True),)) == {"x": "words"}
    assert console.out.getvalue() == ""


# --- what the walk refused ---


def test_a_refused_field_is_named_and_skipped_rather_than_asked_for(console_factory):
    ask, console = _ask(console_factory, ())
    shape = (_field("awkward", kind="unknown", refused="it is declared with $ref"),)

    assert wizard.asked(ask, shape) == {}

    shown = console.out.getvalue()
    assert "can't ask for this one" in shown and "$ref" in shown
    assert "issuing will say so" in shown
