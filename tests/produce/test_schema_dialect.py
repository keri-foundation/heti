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
