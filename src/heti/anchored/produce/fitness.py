"""Credential fitness against the schema, including its format promises (@9mmqt8kh).

Not :mod:`heti.tui.fitness`, which judges whether an identifier is built well enough to rely on.
"""

import json

import jsonschema
from jsonschema import Draft202012Validator


def fit(schemer, raw: bytes) -> None:
    """Check the same JSON body with keripy's verifier and enabled format validation."""
    schemer.verify(raw=raw)
    kwargs = {}
    if schemer.typ.resolver is not None:
        kwargs["registry"] = schemer.typ.resolver.resolver(scer=raw)
    jsonschema.validate(instance=json.loads(raw), schema=schemer.sed,
                        format_checker=Draft202012Validator.FORMAT_CHECKER, **kwargs)
