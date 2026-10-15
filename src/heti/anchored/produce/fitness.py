"""Credential fitness against the schema, including its format promises (@9mmqt8kh).

Not :mod:`heti.tui.fitness`, which judges whether an identifier is built well enough to rely on.
"""

import json

import jsonschema
from jsonschema import Draft202012Validator

from . import errors

DIALECT = "https://json-schema.org/draft/2020-12/schema"
"""The one ``$schema`` ACDC 1.0 allows, compared as an identifier and never dereferenced."""


def fit(schemer, raw: bytes, *, misfit) -> None:
    """Check the same JSON body with keripy's verifier and enabled format validation.

    A schema declaring any dialect but 2020-12 is refused before either check runs, and the
    second check names 2020-12 itself, so an absent ``$schema`` never falls to the library's
    default (@5ygc8ygm). A credential that does not fit raises ``misfit``, the code the calling
    door gives that.
    """
    declared = schemer.sed.get("$schema", DIALECT)
    if declared != DIALECT:
        raise errors.SCHEMA_DIALECT(said=schemer.said, dialect=json.dumps(declared))
    try:
        schemer.verify(raw=raw)
        kwargs = {}
        if schemer.typ.resolver is not None:
            kwargs["registry"] = schemer.typ.resolver.resolver(scer=raw)
        jsonschema.validate(instance=json.loads(raw), schema=schemer.sed,
                            cls=Draft202012Validator,
                            format_checker=Draft202012Validator.FORMAT_CHECKER, **kwargs)
    except Exception as failure:
        raise misfit(said=schemer.said, cause=str(failure)) from failure
