"""Credential fitness against the schema, including its format promises (@9mmqt8kh).

Not :mod:`heti.tui.fitness`, which judges whether an identifier is built well enough to rely on.
"""

import json
import re

import jsonschema
import referencing
import referencing.exceptions
from jsonschema import Draft202012Validator

from . import errors

DIALECT = "https://json-schema.org/draft/2020-12/schema"
"""The one ``$schema`` ACDC 1.0 allows, compared as an identifier and never dereferenced."""


def fit(schemer, raw: bytes, *, misfit) -> None:
    """Check the same JSON body with keripy's verifier and enabled format validation.

    A schema declaring any dialect but 2020-12, at any depth or in any schema it references, is
    refused rather than validated, and the second check names 2020-12 itself, so an absent
    ``$schema`` never falls to the library's default (@5ygc8ygm). A credential that does not fit raises ``misfit``, the code the calling
    door gives that.
    """
    try:
        _refuse_foreign(schemer.said, schemer.sed)
        # heti's own pass goes first: it is the one that checks each referenced schema's dialect,
        # and keripy's, which follows a reference under that schema's own $schema, could otherwise
        # refuse the credential first and report the schema's defect as the credential's.
        kwargs = {}
        if schemer.typ.resolver is not None:
            kwargs["registry"] = _checked(schemer.typ.resolver.resolver(scer=raw))
            _refuse_referenced(kwargs["registry"], schemer.sed)
        jsonschema.validate(instance=json.loads(raw), schema=schemer.sed,
                            cls=Draft202012Validator,
                            format_checker=Draft202012Validator.FORMAT_CHECKER, **kwargs)
        schemer.verify(raw=raw)
    except Exception as failure:
        refusal = _dialect_refusal(failure)
        if refusal is not None:
            raise refusal from None
        raise misfit(said=schemer.said, cause=str(failure)) from failure



def forbids_rd(schemer) -> bool:
    """Whether a schema's top level forbids ``rd``, which is what lets a credential under it be
    issued directly (@8k0xerwm): it lists no ``rd`` and closes with ``additionalProperties``
    false. A top level left open admits ``rd`` without listing it, and one closing with a
    subschema may still admit some registry SAID, which no finite check can rule out, so both
    admit it. A top-level ``patternProperties`` pattern that matches ``rd`` lists it too, read
    with ``re.search`` as the fitter reads it; a schema whose pattern Python cannot compile never
    reaches here, since keripy's Schemer refuses it."""
    sed = schemer.sed
    properties = sed.get("properties")
    if isinstance(properties, dict) and "rd" in properties:
        return False
    if any(re.search(pattern, "rd") for pattern in sed.get("patternProperties") or {}):
        return False
    return sed.get("additionalProperties", True) is False

def _declared(node):
    """Every ``$schema`` string in a schema, at any depth.

    jsonschema re-reads ``$schema`` in each subschema it descends into, so a declaration below
    the top switches that branch's dialect as surely as one at the top. A value that is not a
    string is a subschema under ``properties`` (a field named ``$schema``), never a dialect. This
    also reads data under ``const``, ``enum`` or ``default``, where such a string would be refused
    too; that is the closed side to fail on (~5m7r).
    """
    if isinstance(node, dict):
        if isinstance(node.get("$schema"), str):
            yield node["$schema"]
        for child in node.values():
            yield from _declared(child)
    elif isinstance(node, list):
        for child in node:
            yield from _declared(child)


def _refuse_foreign(said, sed) -> None:
    for declared in _declared(sed):
        if declared != DIALECT:
            raise errors.SCHEMA_DIALECT(said=said, dialect=json.dumps(declared))


def _references(node):
    """The document part of every ``$ref`` and ``$dynamicRef`` in a schema, at any depth; a
    fragment-only one names the schema it sits in, which is already being checked."""
    if isinstance(node, dict):
        for keyword in ("$ref", "$dynamicRef"):
            if isinstance(node.get(keyword), str):
                uri = node[keyword].partition("#")[0]
                if uri:
                    yield uri
        for child in node.values():
            yield from _references(child)
    elif isinstance(node, list):
        for child in node:
            yield from _references(child)


def _refuse_referenced(registry, sed) -> None:
    """Retrieve every schema ``sed`` references, transitively, so each one's dialect is checked
    whether or not this credential reaches it.

    The parts of a distributed schema make one schema, so a foreign part is the schema's defect,
    not a property of the credential presented under it. A reference that cannot be retrieved
    for any other reason is left to validation, which refuses it only if the credential reaches
    it, as keripy does.
    """
    pending, seen = list(_references(sed)), set()
    while pending:
        uri = pending.pop()
        if uri in seen:
            continue
        seen.add(uri)
        try:
            resource = registry.get_or_retrieve(uri).value
        except (referencing.exceptions.NoSuchResource,
                referencing.exceptions.Unretrievable) as failure:
            if _dialect_refusal(failure) is not None:
                raise
            continue
        pending.extend(_references(resource.contents))


def _checked(registry):
    """keripy's resolver registry, refusing a referenced schema in a foreign dialect.

    A schema reached through ``$ref`` is checked under its own ``$schema`` just as a nested one
    is, and it is only known when validation follows the reference.
    """
    def retrieve(uri):
        resource = registry.get_or_retrieve(uri).value
        contents = resource.contents
        _refuse_foreign(contents.get("$id", uri) if isinstance(contents, dict) else uri,
                        contents)
        return resource

    return referencing.Registry(retrieve=retrieve)


def _dialect_refusal(failure):
    """The dialect refusal a referencing error is carrying, if it is carrying one.

    referencing wraps whatever a retrieve raises, and jsonschema wraps that in turn, so the
    refusal arrives some links down the exception chain rather than as itself.
    """
    seen = set()
    while failure is not None and id(failure) not in seen:
        seen.add(id(failure))
        if isinstance(failure, errors.BakoboError) and failure.code == errors.SCHEMA_DIALECT.code:
            return failure
        failure = (failure.__cause__ or failure.__context__
                   or getattr(failure, "_wrapped", None))
    return None
