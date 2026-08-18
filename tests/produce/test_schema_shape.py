"""The schema walk: what `SchemaEntry.shape` says a credential's attribute block is made of.

`attributes` published the block's top-level names and nothing else, which is why the wizard
could only ask for text (`this.i` @9fnfvyhh) — a schema whose fields are objects had nowhere to
go. `shape` is the same walk carried all the way down, and `attributes` is now derived from it
so the two can never disagree.

The walk stays here rather than in the TUI because `_attributes` already knew the subtle part:
an ACDC offers its `a` section compacted to a SAID or expanded as an object, usually as a
`oneOf` of both, and only the expanded one says what the credential is about (@29fgxphv).

**What it refuses is as much the contract as what it walks.** A construct the walk cannot follow
is marked by name rather than guessed at or silently flattened, because a wizard that invented a
prompt for something it did not understand would collect an answer nobody could validate.
"""

import pytest
from keri.core import scheming

from heti.anchored import produce
from heti.anchored.produce import schemas


def _entry(properties: dict, **block) -> produce.SchemaEntry:
    """A credential-shaped schema whose attribute block declares `properties`."""
    raw = scheming.Schemer(sed={
        "$id": "", "type": "object",
        "properties": {"a": {"type": "object", "properties": properties, **block}},
    }).raw
    return schemas.read(said="E" + "A" * 43, schemer=scheming.Schemer(raw=raw), oobis=())


def _named(shape, name):
    return next(field for field in shape if field.name == name)


# --- the flat case, which must not have changed ---


def test_a_flat_field_is_walked_as_a_scalar():
    shape = _entry({"grade": {"type": "string", "title": "Grade"}}).shape
    (grade,) = shape
    assert (grade.name, grade.kind, grade.title) == ("grade", "string", "Grade")
    assert grade.fields == () and grade.item is None


def test_the_flat_names_are_derived_from_the_shape():
    """`attributes` is what it always was, computed once rather than twice, so a schema can
    never be described two different ways by the same entry."""
    entry = _entry({"grade": {"type": "string"}, "since": {"type": "string"}})
    assert entry.attributes == ("grade", "since")
    assert tuple(field.name for field in entry.shape) == entry.attributes


def test_the_envelope_heti_fills_in_itself_is_not_asked_for():
    entry = _entry({"d": {"type": "string"}, "i": {"type": "string"},
                    "dt": {"type": "string"}, "u": {"type": "string"},
                    "grade": {"type": "string"}})
    assert entry.attributes == ("grade",)


def test_declaration_order_is_kept():
    """A schema author's order is information; re-sorting would scramble a form somebody may
    have met somewhere else."""
    entry = _entry({"zebra": {"type": "string"}, "apple": {"type": "string"}})
    assert entry.attributes == ("zebra", "apple")


def test_a_schema_that_is_not_credential_shaped_declares_nothing():
    raw = scheming.Schemer(sed={"$id": "", "type": "object"}).raw
    entry = schemas.read(said="E" + "A" * 43, schemer=scheming.Schemer(raw=raw), oobis=())
    assert entry.shape == () and entry.attributes == ()


def test_a_schema_nobody_has_fetched_declares_nothing():
    entry = schemas.read(said="E" + "A" * 43, schemer=None, oobis=("http://host/x",))
    assert entry.shape == () and entry.attributes == ()


def test_the_expanded_arm_of_a_oneof_is_the_one_that_is_read():
    """The compacted arm is a SAID string and says nothing about the credential."""
    raw = scheming.Schemer(sed={
        "$id": "", "type": "object",
        "properties": {"a": {"oneOf": [
            {"type": "string"},
            {"type": "object", "properties": {"grade": {"type": "string"}}},
        ]}},
    }).raw
    entry = schemas.read(said="E" + "A" * 43, schemer=scheming.Schemer(raw=raw), oobis=())
    assert entry.attributes == ("grade",)


# --- what the walk is for: nesting ---


def test_an_object_field_carries_its_own_fields():
    shape = _entry({"facet": {"type": "object", "properties": {
        "role": {"type": "string"},
        "mode": {"type": "string"},
    }}}).shape
    facet = _named(shape, "facet")
    assert facet.kind == "object"
    assert tuple(field.name for field in facet.fields) == ("role", "mode")


def test_nesting_goes_further_than_one_level():
    shape = _entry({"a1": {"type": "object", "properties": {
        "b1": {"type": "object", "properties": {"c1": {"type": "string"}}},
    }}}).shape
    inner = _named(_named(_named(shape, "a1").fields, "b1").fields, "c1")
    assert inner.kind == "string"


def test_an_array_carries_the_shape_of_one_item():
    shape = _entry({"acts": {"type": "array", "items": {"type": "string"}}}).shape
    acts = _named(shape, "acts")
    assert acts.kind == "array"
    assert acts.item is not None and acts.item.kind == "string"


def test_an_array_of_objects_carries_the_objects_shape():
    shape = _entry({"rows": {"type": "array", "items": {
        "type": "object", "properties": {"who": {"type": "string"}},
    }}}).shape
    rows = _named(shape, "rows")
    assert tuple(field.name for field in rows.item.fields) == ("who",)


def test_required_is_read_from_the_block_that_declares_it():
    shape = _entry({"grade": {"type": "string"}, "note": {"type": "string"}},
                   required=["grade"]).shape
    assert _named(shape, "grade").required is True
    assert _named(shape, "note").required is False


# --- what a prompt may advise on ---


def test_an_enum_is_carried_as_the_choices_it_is():
    shape = _entry({"mode": {"type": "string", "enum": ["act", "observe"]}}).shape
    assert _named(shape, "mode").choices == ("act", "observe")


def test_the_length_and_numeric_bounds_are_carried():
    shape = _entry({
        "code": {"type": "string", "minLength": 2, "maxLength": 4, "pattern": "^[A-Z]+$"},
        "count": {"type": "integer", "minimum": 1, "maximum": 9},
    }).shape
    code, count = _named(shape, "code"), _named(shape, "count")
    assert (code.min_length, code.max_length, code.pattern) == (2, 4, "^[A-Z]+$")
    assert (count.minimum, count.maximum) == (1, 9)


def test_exclusive_bounds_are_read_as_the_numbers_they_are_in_2020_12():
    """draft-04 made these booleans beside `minimum`; 2020-12 makes them numbers in their own
    right. Reading them as flags would compare against True and refuse valid answers, which is
    the one direction a prompt check may never diverge in (@29fgxphv)."""
    shape = _entry({"n": {"type": "number", "exclusiveMinimum": 0,
                          "exclusiveMaximum": 10}}).shape
    n = _named(shape, "n")
    assert (n.exclusive_minimum, n.exclusive_maximum) == (0, 10)


def test_a_union_type_is_not_reported_as_a_number():
    """`["integer","string"]` makes a non-numeric answer legitimate, so nothing may apply a
    numeric bound to it."""
    shape = _entry({"loose": {"type": ["integer", "string"], "minimum": 3}}).shape
    loose = _named(shape, "loose")
    assert loose.kind == "unknown"
    assert loose.minimum is None


# --- what it refuses, by name ---


@pytest.mark.parametrize("declared, because", [
    ({"$ref": "#/$defs/other"}, "$ref"),
    ({"oneOf": [{"type": "string"}, {"type": "integer"}]}, "oneOf"),
    ({"anyOf": [{"type": "string"}]}, "anyOf"),
    ({"allOf": [{"type": "string"}]}, "allOf"),
    ({"type": "array", "items": [{"type": "string"}]}, "items"),
])
def test_a_construct_the_walk_cannot_follow_is_named_rather_than_guessed_at(declared, because):
    field = _named(_entry({"awkward": declared}).shape, "awkward")
    assert field.refused is not None
    assert because in field.refused


def test_refusing_one_field_does_not_refuse_the_others():
    shape = _entry({"fine": {"type": "string"},
                    "awkward": {"$ref": "#/$defs/x"}}).shape
    assert _named(shape, "fine").refused is None
    assert _named(shape, "awkward").refused is not None


def test_a_cycle_cannot_be_reached_because_ref_is_refused():
    """`$ref` is the only way a JSON Schema gets a cycle, so refusing it is what bounds the
    recursion — the depth cap below is the belt to that pair of braces."""
    shape = _entry({"loop": {"$ref": "#"}}).shape
    assert _named(shape, "loop").refused is not None


def test_nesting_deeper_than_the_cap_is_refused_rather_than_walked():
    deep = {"type": "string"}
    for _ in range(schemas.DEPTH + 2):
        deep = {"type": "object", "properties": {"down": deep}}
    field = _named(_entry({"deep": deep}).shape, "deep")

    at = field
    for _ in range(schemas.DEPTH - 1):
        at = _named(at.fields, "down")
    assert at.refused is not None and "deep" in at.refused.lower()


def test_a_field_declared_as_a_bare_boolean_is_named_rather_than_walked():
    """JSON Schema allows `"grade": true` — a property that says nothing about what it holds.
    There is nothing to ask for, so the walk says so instead of inventing a prompt."""
    field = _named(_entry({"grade": True}).shape, "grade")
    assert field.refused is not None and "boolean" in field.refused
