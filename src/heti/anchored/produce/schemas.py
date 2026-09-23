"""What a lockbox can say about a schema, in either of the two states one can be in.

A schema is **known** when its bytes are in the store and their SAID reproduces from them, and
**pointed at** when the lockbox holds an OOBI for a SAID nobody has resolved yet (`this.i`
@7xfg5kqq). There is no third state: heti keeps no record of a schema it merely *saw* named in
something it refused, because a refusal that accumulated state would be memory nobody asked for
and the SAID in it was never fetched from anywhere.

An entry is a frozen read rather than a handle. It carries the bytes themselves for a known
schema, so a caller renders from what the SAID was computed over and never from a second copy,
and it says nothing at all about a pointed-at one beyond where to look — because nothing else
has been established.
"""

from __future__ import annotations

from dataclasses import dataclass

__all__ = ["SchemaEntry", "SchemaField"]

_ENVELOPE = ("d", "u", "i", "dt")
"""The attribute-block keys heti fills in itself when it issues: the block's own SAID, its
privacy nonce, the issuee and the issuance datetime. What is left is what ``Registry.issue``
takes as ``attributes``, which is the list a person needs before issuing under a schema."""


@dataclass(frozen=True)
class SchemaEntry:
    """One schema this lockbox knows about, and how well it knows it."""

    said: str
    """The SAID that names it — the key the store holds it under, and the only name it has."""

    raw: bytes | None
    """The schema's own bytes when they are here, and ``None`` when they are not. This is the
    whole of the known/pointed-at distinction: bytes present is knowing, and everything else an
    entry reports about a schema is read out of them."""

    oobis: tuple[str, ...]
    """Where this SAID can be fetched from, as this lockbox was told. Kept after a resolution
    too — it is then where the bytes came from, which is worth showing and costs nothing."""

    title: str | None
    description: str | None
    """The schema's own words about itself, or ``None``. Never invented and never derived from
    the SAID: a schema that declares no title has none."""

    attributes: tuple[str, ...]
    """The field names the schema's attribute block declares, in the order it declares them —
    what issuing under it would ask a person for. Empty for a schema that is not shaped like a
    credential, and empty for one that is only pointed at, where nothing has been read.

    Derived from :attr:`shape` rather than read a second time, so one schema can never be
    described two different ways by one entry."""

    shape: tuple[SchemaField, ...] = ()
    """The same declaration walked all the way down: nested objects, arrays, what is required,
    and what may be advised on at a prompt (@29fgxphv). `attributes` is its top layer's names."""

    @property
    def known(self) -> bool:
        """Whether the bytes are here. The other state is pointed at, and there is no third."""
        return self.raw is not None


def read(*, said: str, schemer, oobis: tuple[str, ...]) -> SchemaEntry:
    """One entry, from whatever the store holds for a SAID: a ``Schemer``, or nothing but URLs."""
    if schemer is None:
        return SchemaEntry(said=said, raw=None, oobis=oobis, title=None, description=None,
                           attributes=(), shape=())
    sed = schemer.sed
    shape = _shape(sed)
    return SchemaEntry(said=said, raw=schemer.raw, oobis=oobis, title=sed.get("title"),
                       description=sed.get("description"),
                       attributes=tuple(field.name for field in shape), shape=shape)


DEPTH = 8
"""How far down a schema heti will walk before refusing to go further.

`$ref` is refused, and `$ref` is the only way a JSON Schema acquires a cycle, so the recursion
already terminates. This is the belt to that pair of braces: a schema is somebody else's text,
and a structure that is merely very deep rather than circular should meet a sentence rather than
a stack overflow. Eight is far past anything a credential has been seen to declare.
"""

_UNWALKABLE = ("$ref", "oneOf", "anyOf", "allOf")
"""The constructs the walk will not follow, named in refusals rather than guessed at.

Every one of them means "the shape here depends on something else" — a definition elsewhere, or
a choice between alternatives — and a wizard that picked an arm would be collecting answers
against a shape the schema never promised. Refusing by name leaves a person able to see why.

The `oneOf` around the attribute block itself is a different thing and is read, not refused: it
is the ACDC convention for offering the block compacted or expanded, and :func:`_block` knows it.
"""

_SCALARS = frozenset({"string", "integer", "number", "boolean"})


@dataclass(frozen=True)
class SchemaField:
    """One field a credential's attribute block declares, and everything a prompt needs of it.

    Flat for a scalar, `fields` for an object, `item` for an array. `refused` says the walk
    stopped here and why, which a screen shows rather than working around.
    """

    name: str
    kind: str
    """``string``, ``integer``, ``number``, ``boolean``, ``object``, ``array`` — or ``unknown``
    when the schema declares no single type, which a union like ``["integer","string"]`` does."""

    title: str | None = None
    description: str | None = None
    required: bool = False
    fields: tuple[SchemaField, ...] = ()
    item: SchemaField | None = None

    choices: tuple[str, ...] = ()
    pattern: str | None = None
    min_length: int | None = None
    max_length: int | None = None
    minimum: float | None = None
    maximum: float | None = None
    exclusive_minimum: float | None = None
    exclusive_maximum: float | None = None
    """What the schema asserts about a value. Carried so a prompt can *advise* — never so it can
    judge: a check here may re-ask and may never be the reason an issuance cannot happen
    (@29fgxphv). Numeric bounds are carried only for a field whose type is exactly a number, and
    the exclusive pair are the numbers draft 2020-12 makes them rather than draft-04's booleans."""

    refused: str | None = None


def _block(sed):
    """The attribute block's expanded declaration, or ``None`` where there is not one.

    An ACDC offers its ``a`` section two ways — compacted to a SAID string, or expanded as an
    object, usually as a ``oneOf`` of both — and only the expanded one says what the credential
    is about. JSON Schema also allows a property to be a bare boolean, so the shape is checked
    rather than assumed: a schema heti cannot read this from is one it says nothing about, rather
    than one it raises at somebody who only asked for a listing.
    """
    block = sed.get("properties", {}).get("a")
    for shape in (block.get("oneOf", [block]) if isinstance(block, dict) else ()):
        if isinstance(shape, dict) and shape.get("properties"):
            return shape
    return None


def _inner(block) -> dict:
    """Every sub-block of the attribute block that is itself compactable, by name (@9qlhzd30).

    A sub-block is compactable when its declaration offers the same two arms the section itself
    does — its SAID as a string, *and* its contents as an object declaring a ``d``. That is the
    `award` and `sedi-id` pattern, and it is the only shape in which a holder can withhold part
    of an attribute section: what travels in a reduced form is the sub-block's SAID, so a
    sub-block whose schema will not validate a bare string cannot be withheld at all.

    **Both** arms are required, and demanding only the object one was a real defect (PR #11
    review). A property declared as a plain nested object that happens to carry an application
    field called ``d`` satisfies the object half on its own — and heti would then have overwritten
    that field with a SAID on the way out, and offered ``conceal`` over data that is not a
    disclosure block. The string arm is what distinguishes a section from an object.

    Read from the schema rather than inferred from the caller's values, for :func:`_block`'s
    reason: the schema is what says which nested mappings are blocks and which are ordinary
    objects, and guessing from shape would make a plain nested object compactable by accident.
    """
    found = {}
    for name, declared in (block.get("properties") or {}).items():
        if name in _ENVELOPE or not isinstance(declared, dict):
            continue
        arms = declared.get("oneOf")
        if not isinstance(arms, list):
            continue
        compacted = any(isinstance(arm, dict) and arm.get("type") == "string" for arm in arms)
        expanded = next((arm for arm in arms
                         if isinstance(arm, dict) and "d" in (arm.get("properties") or {})), None)
        if compacted and expanded is not None:
            found[name] = expanded
    return found


def _fixed_inner(block) -> dict:
    """Sam-style fixed expanded blocks, identified by declaration rather than caller data.

    These cannot be concealed because they lack a compact string arm, but the wire compactor
    still derives their SAIDs. Their required ``d``, ``u`` and ``value`` fields distinguish them
    from an ordinary object with an application field called ``d``.
    """
    found = {}
    for name, declared in (block.get("properties") or {}).items():
        if name in _ENVELOPE or not isinstance(declared, dict) \
                or declared.get("type") != "object":
            continue
        properties = declared.get("properties")
        required = declared.get("required")
        if isinstance(properties, dict) and isinstance(required, list) \
                and {"d", "u", "value"} <= set(required) \
                and "value" in properties \
                and all(isinstance(properties.get(key), dict)
                        and properties[key].get("type") == "string" for key in ("d", "u")):
            found[name] = declared
    return found


def _shape(sed) -> tuple[SchemaField, ...]:
    """Every field the attribute block declares, walked all the way down."""
    block = _block(sed)
    if block is None:
        return ()
    demanded = block.get("required", [])
    demanded = demanded if isinstance(demanded, list) else []
    return tuple(
        _walk(name, declared, required=name in demanded, depth=1)
        for name, declared in block["properties"].items()
        if name not in _ENVELOPE
    )


def _walk(name: str, declared, *, required: bool, depth: int) -> SchemaField:
    """One field, and whatever it contains, or a refusal saying why not."""
    if depth >= DEPTH:
        return SchemaField(name=name, kind="unknown", required=required,
                           refused="this schema nests deeper than heti will walk")
    if not isinstance(declared, dict):
        return SchemaField(name=name, kind="unknown", required=required,
                           refused="this field is declared as a bare boolean, which says "
                                   "nothing about what it holds")
    for construct in _UNWALKABLE:
        if construct in declared:
            return SchemaField(
                name=name, kind="unknown", required=required,
                title=_text(declared.get("title")),
                description=_text(declared.get("description")),
                refused=f"it is declared with {construct}, which heti does not walk — the "
                        f"shape here depends on something this schema says elsewhere",
            )

    stated = declared.get("type")
    kind = stated if isinstance(stated, str) and stated in _SCALARS | {"object", "array"} \
        else "unknown"
    common = dict(
        name=name, kind=kind, required=required,
        title=_text(declared.get("title")),
        description=_text(declared.get("description")),
        choices=tuple(str(choice) for choice in declared.get("enum", ())),
    )

    if kind == "object":
        demanded = declared.get("required", [])
        demanded = demanded if isinstance(demanded, list) else []
        return SchemaField(**common, fields=tuple(
            _walk(inner, shape, required=inner in demanded, depth=depth + 1)
            for inner, shape in (declared.get("properties") or {}).items()
        ))
    if kind == "array":
        items = declared.get("items")
        if not isinstance(items, dict):
            return SchemaField(**common,
                               refused="its items are declared as a list, which fixes each "
                                       "position separately, and heti walks only a list whose "
                                       "entries are all the same shape")
        return SchemaField(**common,
                           item=_walk("", items, required=True, depth=depth + 1))
    return SchemaField(**common, **_bounds(declared, kind))


def _bounds(declared, kind: str) -> dict:
    """What may be advised on, carried only where it is unambiguous.

    Numeric bounds only for a field the schema types as exactly a number — a union such as
    ``["integer","string"]`` makes a non-numeric answer legitimate, and a prompt that refused one
    would be diverging in the one direction that costs somebody a credential.
    """
    if kind == "string":
        return dict(pattern=_text(declared.get("pattern")),
                    min_length=_whole(declared.get("minLength")),
                    max_length=_whole(declared.get("maxLength")))
    if kind in ("integer", "number"):
        return dict(minimum=_number(declared.get("minimum")),
                    maximum=_number(declared.get("maximum")),
                    exclusive_minimum=_number(declared.get("exclusiveMinimum")),
                    exclusive_maximum=_number(declared.get("exclusiveMaximum")))
    return {}


def _text(value):
    return value if isinstance(value, str) else None


def _whole(value):
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def _number(value):
    # draft-04 spelled the exclusive bounds as booleans beside `minimum`; 2020-12 makes them
    # numbers in their own right. A `True` arriving here is the older spelling, and comparing
    # against it would refuse valid answers, so it is read as absent.
    return value if isinstance(value, (int, float)) and not isinstance(value, bool) else None
