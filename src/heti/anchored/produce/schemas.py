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

__all__ = ["SchemaEntry"]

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
    credential, and empty for one that is only pointed at, where nothing has been read."""

    @property
    def known(self) -> bool:
        """Whether the bytes are here. The other state is pointed at, and there is no third."""
        return self.raw is not None


def read(*, said: str, schemer, oobis: tuple[str, ...]) -> SchemaEntry:
    """One entry, from whatever the store holds for a SAID: a ``Schemer``, or nothing but URLs."""
    if schemer is None:
        return SchemaEntry(said=said, raw=None, oobis=oobis, title=None, description=None,
                           attributes=())
    sed = schemer.sed
    return SchemaEntry(said=said, raw=schemer.raw, oobis=oobis, title=sed.get("title"),
                       description=sed.get("description"), attributes=_attributes(sed))


def _attributes(sed) -> tuple[str, ...]:
    """The attribute block's own field names, read out of the schema and not guessed at.

    An ACDC schema offers its ``a`` section two ways — compacted to a SAID string, or expanded
    as an object — usually as a ``oneOf`` of both, and only the expanded one says what the
    credential is about. A schema that is not shaped like a credential at all declares nothing
    here rather than being forced into the shape: JSON Schema allows a property to be a bare
    boolean, so the shape is checked rather than assumed, and a schema heti cannot read this
    from is a schema it says nothing about instead of raising at a person who only asked for a
    listing.
    """
    block = sed.get("properties", {}).get("a")
    for shape in (block.get("oneOf", [block]) if isinstance(block, dict) else ()):
        named = shape.get("properties") if isinstance(shape, dict) else None
        if named:
            return tuple(name for name in named if name not in _ENVELOPE)
    return ()
