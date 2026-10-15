"""Schema format keywords constrain credentials at every issue and verification door (@9mmqt8kh)."""

import importlib.util
import json

import pytest
from jsonschema import Draft202012Validator, exceptions
from keri.acdc import messaging
from keri.core import scheming
from keri.kering import Kinds
from referencing import Registry
from referencing.jsonschema import DRAFT7

from heti.anchored.produce import errors, fitness

from .test_registries import GENUS
from .test_verify_acdc import E, box, facet  # noqa: F401


OFFSETLESS = "2026-09-24T12:30:00"
OFFSET = "2026-09-24T12:30:00+00:00"


def _schema():
    return scheming.Schemer(sed={
        "$id": "", "type": "object", "required": ["a"],
        "properties": {"a": {
            "type": "object", "required": ["validFrom"],
            "properties": {"validFrom": {"type": "string", "format": "date-time"}},
        }},
    }).raw


def test_date_time_format_backend_is_installed():
    """An absent optional backend makes jsonschema's format checker silently accept bad time."""
    assert importlib.util.find_spec("rfc3339_validator") is not None
    with pytest.raises(exceptions.FormatError):
        Draft202012Validator.FORMAT_CHECKER.check(OFFSETLESS, "date-time")


@pytest.mark.parametrize("direct", (False, True))
async def test_offsetless_date_time_issues_nothing(box, facet, raises_code, direct):
    schema = box.learn_schema(raw=_schema())
    before = box._hab(facet.aid).kever.sner.num

    with raises_code(errors.SCHEMA_MISMATCH):
        if direct:
            await facet.issue_direct(schema=schema, attributes={"validFrom": OFFSETLESS})
        else:
            await facet.issue(schema=schema, attributes={"validFrom": OFFSETLESS})

    assert box._hab(facet.aid).kever.sner.num == before
    assert facet.credentials(role="issued") == ()


async def test_offset_date_time_is_issued_and_verified(box, facet):
    schema = box.learn_schema(raw=_schema())
    issued = await facet.issue(schema=schema, attributes={"validFrom": OFFSET})

    verdict = await box.verify_acdc(acdc=issued.acdc, tel=issued.chain, recency=60,
                                    blinders=issued.blinder)
    assert verdict.state == "issued"


@pytest.mark.parametrize("kind", (Kinds.json, Kinds.cbor, Kinds.mgpk))
async def test_offsetless_date_time_is_refused_before_gathering(box, raises_code, kind):
    schema = box.learn_schema(raw=_schema())
    acdc = messaging.acdcmap(israid=E, regid=E, schema=schema,
                             attribute={"validFrom": OFFSETLESS}, kind=kind)

    with raises_code(errors.MISFIT_ACDC):
        await box.verify_acdc(acdc=GENUS + acdc.raw, recency=60)


def test_format_check_follows_a_schema_reference():
    """The format pass uses the same external-ref registry as keripy's shape pass."""
    referenced = scheming.Schemer(sed={"$id": "", "type": "string",
                                      "format": "date-time"})
    uri = f"did:keri:{referenced.said}"
    outer = scheming.Schemer(sed={"$id": "", "type": "object",
                                "properties": {"a": {"$ref": uri}}})
    registry = Registry().with_resource(uri, DRAFT7.create_resource(referenced.sed))

    class Resolver:
        def resolver(self, scer):
            assert scer == json.dumps({"a": OFFSETLESS}).encode()
            return registry

    outer.typ = scheming.JSONSchema(resolver=Resolver())
    with pytest.raises(errors.BakoboError, match="date-time") as caught:
        fitness.fit(outer, json.dumps({"a": OFFSETLESS}).encode(), misfit=errors.MISFIT_ACDC)
    assert caught.value.code == errors.MISFIT_ACDC.code
    assert isinstance(caught.value.__cause__, exceptions.ValidationError)
