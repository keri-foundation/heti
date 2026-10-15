"""A schema is checked as JSON Schema 2020-12 or refused (@5ygc8ygm).

ACDC 1.0 makes 2020-12 the only dialect and puts the validator, not the schema, in charge of it
(kswg-acdc-specification spec/spec-body.md:226). jsonschema picks its validator from the schema's
own ``$schema``, so before this a draft-07 schema was checked under draft-07 rules and accepted —
conformance case ACDC-0016.
"""

import json

import pytest
from jsonschema import Draft7Validator, exceptions, validators
from keri.acdc import messaging
from keri.core import scheming
from referencing import Registry
from referencing.jsonschema import DRAFT7

from heti.anchored.produce import errors, fitness

from .test_registries import ATTRS, GENUS, SCHEMA_RAW
from .test_verify_acdc import E, box, facet  # noqa: F401


DIALECT = "https://json-schema.org/draft/2020-12/schema"
DRAFT_07 = "http://json-schema.org/draft-07/schema#"


def _schemer(**fields) -> scheming.Schemer:
    """The suite's schema with ``fields`` laid over it, re-addressed so its SAID stays honest."""
    sed = dict(json.loads(SCHEMA_RAW), **fields)
    sed["$id"] = ""
    return scheming.Schemer(sed=sed)


def _without_dialect(**fields) -> scheming.Schemer:
    sed = dict(json.loads(SCHEMA_RAW), **fields)
    sed.pop("$schema", None)
    sed["$id"] = ""
    return scheming.Schemer(sed=sed)


def _body(attributes) -> bytes:
    return json.dumps({"a": attributes}).encode()


# --- fit() itself ---

@pytest.mark.parametrize("declared", (
    DRAFT_07,
    "http://json-schema.org/draft-04/schema#",
    DIALECT + "#",                                    # a different identifier, however close
    "http://json-schema.org/draft/2020-12/schema",    # so is the http scheme
))  # keripy's Schemer will not even construct a schema whose $schema is empty or not a string
def test_any_other_declared_dialect_is_refused(raises_code, declared):
    schemer = _schemer(**{"$schema": declared})

    with raises_code(errors.SCHEMA_DIALECT) as caught:
        fitness.fit(schemer, _body(ATTRS), misfit=errors.MISFIT_ACDC)

    assert caught.value.code_args == (schemer.said, json.dumps(declared))


def test_the_refusal_comes_before_any_validation(raises_code):
    """A credential that would also misfit is refused for the dialect, which is the schema's
    defect and not the credential's."""
    with raises_code(errors.SCHEMA_DIALECT):
        fitness.fit(_schemer(**{"$schema": DRAFT_07}), _body({"name": 314}),
                    misfit=errors.MISFIT_ACDC)


def test_a_declared_2020_12_schema_validates_as_before(raises_code):
    schemer = _schemer(**{"$schema": DIALECT})
    fitness.fit(schemer, _body(ATTRS), misfit=errors.MISFIT_ACDC)

    with raises_code(errors.MISFIT_ACDC) as caught:
        fitness.fit(schemer, _body({"name": 314}), misfit=errors.MISFIT_ACDC)
    assert caught.value.code_args[0] == schemer.said


def test_a_misfit_is_raised_as_the_code_the_door_names(raises_code):
    with raises_code(errors.SCHEMA_MISMATCH):
        fitness.fit(_without_dialect(), _body({"name": 314}), misfit=errors.SCHEMA_MISMATCH)


def test_an_absent_dialect_is_2020_12_whatever_the_library_default(monkeypatch, raises_code):
    """``dependentRequired`` is a 2020-12 keyword that draft-07 ignores. With jsonschema's own
    default pointed at draft-07, keripy's shape pass (which lets the library choose) accepts the
    credential, and only heti's explicit 2020-12 pass refuses it."""
    schemer = _without_dialect(properties={"a": {
        "type": "object",
        "properties": {"name": {"type": "string"}, "nick": {"type": "string"}},
        "dependentRequired": {"nick": ["name"]},
    }})
    body = _body({"nick": "Z"})
    monkeypatch.setattr(validators, "_LATEST_VERSION", Draft7Validator)
    schemer.verify(raw=body)  # the library's choice passes it

    with raises_code(errors.MISFIT_ACDC) as caught:
        fitness.fit(schemer, body, misfit=errors.MISFIT_ACDC)
    assert isinstance(caught.value.__cause__, exceptions.ValidationError)


# --- a dialect declared below the top (codex's hostile pass on #59) ---

_NICKNAMED = {"type": "object",
              "properties": {"name": {"type": "string"}, "nick": {"type": "string"}},
              "dependentRequired": {"nick": ["name"]}}
"""Refuses ``{"nick": ...}`` without ``name`` under 2020-12; draft-07 ignores the keyword."""


def test_a_nested_schema_cannot_switch_the_dialect(raises_code):
    """jsonschema re-reads ``$schema`` in every subschema it descends into, so one nested
    declaration would check that branch under draft-07 rules."""
    schemer = _without_dialect(properties={"a": dict(_NICKNAMED, **{"$schema": DRAFT_07})})

    with raises_code(errors.SCHEMA_DIALECT) as caught:
        fitness.fit(schemer, _body({"nick": "Z"}), misfit=errors.MISFIT_ACDC)
    assert caught.value.code_args == (schemer.said, json.dumps(DRAFT_07))


def test_a_nested_2020_12_declaration_is_no_defect(raises_code):
    schemer = _without_dialect(properties={"a": dict(_NICKNAMED, **{"$schema": DIALECT})})

    fitness.fit(schemer, _body({"name": "Zork", "nick": "Z"}), misfit=errors.MISFIT_ACDC)
    with raises_code(errors.MISFIT_ACDC):
        fitness.fit(schemer, _body({"nick": "Z"}), misfit=errors.MISFIT_ACDC)


def test_a_property_named_dollar_schema_is_not_a_declaration():
    """Under ``properties`` the key is a field name and its value a subschema, never a dialect."""
    schemer = _without_dialect(properties={"a": {
        "type": "object", "properties": {"$schema": {"type": "string"}}}})

    fitness.fit(schemer, _body({"$schema": DRAFT_07}), misfit=errors.MISFIT_ACDC)


def _referencing(referenced: scheming.Schemer) -> scheming.Schemer:
    """A schema whose ``a`` is the referenced one, resolved as keripy's cache resolver does."""
    uri = f"did:keri:{referenced.said}"
    outer = _without_dialect(properties={"a": {"$ref": uri}})
    registry = Registry().with_resource(uri, DRAFT7.create_resource(referenced.sed))

    class Resolver:
        def resolver(self, scer):
            return registry

    outer.typ = scheming.JSONSchema(resolver=Resolver())
    return outer


def test_a_referenced_schema_cannot_switch_the_dialect(raises_code):
    referenced = scheming.Schemer(sed=dict(_NICKNAMED, **{"$id": "", "$schema": DRAFT_07}))

    with raises_code(errors.SCHEMA_DIALECT) as caught:
        fitness.fit(_referencing(referenced), _body({"nick": "Z"}), misfit=errors.MISFIT_ACDC)
    assert caught.value.code_args == (referenced.said, json.dumps(DRAFT_07))


def test_a_referenced_foreign_dialect_is_refused_even_when_the_credential_misfits_it(
        raises_code):
    """The dialect is the schema's defect and comes first, whatever keripy's pass, which follows
    the reference under draft-07, would have said about the credential (codex's fix pass)."""
    referenced = scheming.Schemer(sed={"$id": "", "$schema": DRAFT_07, "type": "object",
                                       "dependencies": {"nick": ["name"]}})

    with raises_code(errors.SCHEMA_DIALECT):
        fitness.fit(_referencing(referenced), _body({"nick": "Z"}), misfit=errors.MISFIT_ACDC)


def test_a_referenced_2020_12_schema_validates_as_2020_12(raises_code):
    referenced = scheming.Schemer(sed=dict(_NICKNAMED, **{"$id": "", "$schema": DIALECT}))
    outer = _referencing(referenced)

    fitness.fit(outer, _body({"name": "Zork", "nick": "Z"}), misfit=errors.MISFIT_ACDC)
    with raises_code(errors.MISFIT_ACDC):
        fitness.fit(outer, _body({"nick": "Z"}), misfit=errors.MISFIT_ACDC)


def _referencing_optionally(*schemers, extra=None) -> scheming.Schemer:
    """A schema whose ``a`` may carry fields ``f0``, ``f1``... each referencing one schemer, and
    none of them required, so a credential can leave every reference unused."""
    uris = [f"did:keri:{schemer.said}" for schemer in schemers]
    properties = {f"f{index}": {"$ref": uri} for index, uri in enumerate(uris)}
    properties.update(extra or {})
    outer = _without_dialect(properties={"a": {"type": "object", "properties": properties}})
    registry = Registry().with_resources(
        (uri, DRAFT7.create_resource(schemer.sed)) for uri, schemer in zip(uris, schemers))

    class Resolver:
        def resolver(self, scer):
            return registry

    outer.typ = scheming.JSONSchema(resolver=Resolver())
    return outer


def test_an_unused_reference_to_a_foreign_dialect_is_refused_too(raises_code):
    """Parts of a distributed schema make one schema, so its dialect is not a property of the
    credential presented under it (codex's second fix pass)."""
    referenced = scheming.Schemer(sed={"$id": "", "$schema": DRAFT_07, "type": "string"})

    with raises_code(errors.SCHEMA_DIALECT) as caught:
        fitness.fit(_referencing_optionally(referenced), _body({}), misfit=errors.MISFIT_ACDC)
    assert caught.value.code_args == (referenced.said, json.dumps(DRAFT_07))


def test_a_foreign_dialect_two_references_down_is_refused(raises_code):
    deepest = scheming.Schemer(sed={"$id": "", "$schema": DRAFT_07, "type": "string"})
    middle = scheming.Schemer(sed={"$id": "", "$ref": f"did:keri:{deepest.said}"})
    outer = _referencing_optionally(middle)
    inner = outer.typ.resolver.resolver(scer=b"")
    both = inner.with_resource(f"did:keri:{deepest.said}", DRAFT7.create_resource(deepest.sed))

    class Resolver:
        def resolver(self, scer):
            return both

    outer.typ = scheming.JSONSchema(resolver=Resolver())
    with raises_code(errors.SCHEMA_DIALECT):
        fitness.fit(outer, _body({}), misfit=errors.MISFIT_ACDC)


def test_an_unused_dynamic_reference_to_a_foreign_dialect_is_refused(raises_code):
    """``$dynamicRef`` is 2020-12's other way to reach another schema (gemini, reading the fix)."""
    referenced = scheming.Schemer(sed={"$id": "", "$schema": DRAFT_07, "type": "string"})
    outer = _referencing_optionally(referenced)
    sed = json.loads(outer.raw)
    field = sed["properties"]["a"]["properties"]
    field["f0"] = {"$dynamicRef": field["f0"]["$ref"]}
    dynamic = scheming.Schemer(sed=dict(sed, **{"$id": ""}))
    dynamic.typ = outer.typ

    with raises_code(errors.SCHEMA_DIALECT):
        fitness.fit(dynamic, _body({}), misfit=errors.MISFIT_ACDC)


def test_unused_references_heti_cannot_resolve_or_has_seen_are_left_to_validation():
    """An unresolvable reference the credential never reaches is not the schema's dialect, and
    is left as keripy leaves it; a repeated or fragment-only reference is looked at once."""
    referenced = scheming.Schemer(sed={"$id": "", "$schema": DIALECT, "type": "string"})
    outer = _referencing_optionally(referenced, referenced, extra={
        "lost": {"$ref": "did:keri:Enothing"},
        "local": {"$ref": "#/properties/a/properties/f0"},
    })

    fitness.fit(outer, _body({}), misfit=errors.MISFIT_ACDC)
    fitness.fit(outer, _body({"f0": "x", "f1": "y", "local": "z"}), misfit=errors.MISFIT_ACDC)


def test_an_unresolvable_reference_is_still_a_misfit(raises_code):
    outer = _without_dialect(properties={"a": {"$ref": "did:keri:Enothing"}})

    class Resolver:
        def resolver(self, scer):
            return Registry()

    outer.typ = scheming.JSONSchema(resolver=Resolver())
    with raises_code(errors.MISFIT_ACDC):
        fitness.fit(outer, _body(ATTRS), misfit=errors.MISFIT_ACDC)


# --- the doors ---

async def test_an_issuer_refuses_to_issue_under_a_draft_07_schema(box, facet, raises_code):
    schema = box.learn_schema(raw=_schemer(**{"$schema": DRAFT_07}).raw)
    before = box._hab(facet.aid).kever.sner.num

    with raises_code(errors.SCHEMA_DIALECT):
        await facet.issue(schema=schema, attributes=ATTRS)
    with raises_code(errors.SCHEMA_DIALECT):
        await facet.issue_direct(schema=schema, attributes=ATTRS)

    assert box._hab(facet.aid).kever.sner.num == before
    assert facet.credentials(role="issued") == ()


async def test_a_verifier_refuses_a_credential_under_a_draft_07_schema(box, raises_code):
    """ACDC-0016's shape: the credential fits its schema, and the schema is the defect."""
    schema = box.learn_schema(raw=_schemer(**{"$schema": DRAFT_07}).raw)
    acdc = messaging.acdcmap(israid=E, regid=E, schema=schema, attribute=ATTRS)

    with raises_code(errors.SCHEMA_DIALECT):
        await box.verify_acdc(acdc=GENUS + acdc.raw, recency=60)
