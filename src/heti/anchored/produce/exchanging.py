"""An arbitrary signed exn, built and signed by a facet (@27crntey).

imbu answers as the State's agent on the Overture Protocol and holds no keripy import, so the
receipts and status reports it sends are built here: a KERI v2 ``exn`` addressed to one
recipient, under the caller's route and attributes, signed with the facet's current keys. heti
carries no transport (@8ht325vx), so the bytes are the caller's to convey.

**The wire is Overture's framing** (spec 4.3): one message + attachments group enclosing a JSON
body in a non-native body group, then the sender's signature group and any nested messages, each
itself a message + attachments group. The grant keeps its own top-level shape; nothing here
touches it.

**Nests are carried, not judged.** Each rides the way the grant carries its chain, through
keripy's ``_normalizeNestedStream``. Whether the body commits to a nest by SAID is the caller's
protocol's rule rather than heti's: Overture commits a credential chain by its leaf alone, so a
rule demanding every nest's SAID in the body would refuse a conforming message.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from dataclasses import dataclass

from keri.acdc import ipexing
from keri.core import Diger, exchange as build
from keri.help import helping
from keri.kering import KeriError, Kinds, Vrsn_2_0

from . import errors
from .ipex import _EXN_BODY_LIMIT, _EXN_FIXED_FIELDS, _GENUS, _GRANT_BYTES_LIMIT

__all__ = ["Exchange"]

_BYTES_LIMIT = _GRANT_BYTES_LIMIT
"""The envelope an exchange is built within: the grant's, so anything heti signs is something a
heti fetch door would accept (tick 44qa)."""

_BODY_LIMIT = _EXN_BODY_LIMIT
"""What one KERI v2 message body can carry, refused by name before keripy fails uncoded."""


@dataclass(frozen=True)
class Exchange:
    """A signed exn: its SAID, for a later message to point at, and the bytes to convey."""

    said: str
    wire: bytes
    """Genus-pinned, one message + attachments group, nests inside it."""


def prior_said(prior) -> str:
    """``prior`` as the exn's ``p``: ``""`` for None, or a SAID checked before anything is signed,
    so a typo cannot be signed into a non-repudiable message."""
    if prior is None:
        return ""
    if isinstance(prior, str) and prior:
        try:
            Diger(qb64=prior)
        except (KeriError, ValueError):
            pass
        else:
            return prior
    raise TypeError("prior must be the qb64 SAID of the exn this one answers, or None.")


def exchange(*, facet, route, recipient, attributes, nests, prior, stamp) -> Exchange:
    """The body of :meth:`OwnFacet.exchange`: check, bound, build, sign."""
    facet._lockbox._open_or_raise()
    if not isinstance(route, str) or not route.startswith("/"):
        raise TypeError("route must be a str path beginning with '/'.")
    if route == "/ipex" or route.startswith("/ipex/"):
        raise TypeError(f"route {route} is IPEX, whose only doors are grant, admit and spurn: "
                        "they carry the checks a bare exchange would skip.")
    if not isinstance(recipient, str) or not recipient:
        raise TypeError("recipient is the AID the exchange is addressed to, a non-empty str.")
    if not isinstance(attributes, Mapping):
        raise TypeError(f"attributes must be a mapping, not {type(attributes).__name__}")
    if stamp is not None:
        try:
            helping.fromIso8601(stamp)
        except (TypeError, ValueError):
            raise TypeError("stamp must be an ISO 8601 time as a str, or None for now.") from None
    if isinstance(nests, (bytes, bytearray, str)) or not all(
            isinstance(nest, (bytes, bytearray)) for nest in nests):
        raise TypeError("nests must be a sequence of bytes, one message with its attachments "
                        "each.")
    p = prior_said(prior)
    size = sum(len(nest) for nest in nests)
    if size > _BYTES_LIMIT:
        raise errors.EXCHANGE_OVERSIZE(size=size, limit=_BYTES_LIMIT)
    attributes = dict(attributes)
    body_size = (len(json.dumps(attributes, separators=(",", ":"), ensure_ascii=False).encode())
                 + len(json.dumps([recipient, route], ensure_ascii=False).encode()))
    if body_size + _EXN_FIXED_FIELDS > _BODY_LIMIT:
        raise errors.EXCHANGE_BODY_OVERSIZE(size=body_size + _EXN_FIXED_FIELDS, limit=_BODY_LIMIT)

    framed = []
    for index, nest in enumerate(nests):
        nest = bytes(nest)
        if nest.startswith(_GENUS):
            # A heti artifact as returned, so a grant or another exchange nests unchanged.
            nest = nest[len(_GENUS):]
        try:
            framed.append(bytes(ipexing._normalizeNestedStream(nest)))
        except (KeriError, ValueError) as cause:
            raise errors.MALFORMED_NEST(index=index, cause=str(cause)) from cause

    from .facets import GROUP_SINGLE_SIGNATURE, _demand_live
    from .grouping import GroupFacet, own_facet

    lockbox = facet._lockbox
    if isinstance(own_facet(lockbox=lockbox, aid=facet.aid), GroupFacet):
        raise GROUP_SINGLE_SIGNATURE(aid=facet.aid)
    _demand_live(facet.key_state)
    facet._demand_approved()
    hab = lockbox._hab(facet.aid)
    serder = build(sender=hab.pre, receiver=recipient, prior=p, route=route,
                   attributes=attributes, stamp=stamp, pvrsn=Vrsn_2_0, gvrsn=Vrsn_2_0,
                   kind=Kinds.json)
    wire = _GENUS + bytes(hab.endorse(serder=serder, nested=True, gvrsn=Vrsn_2_0,
                                      nests=framed or None))
    if len(wire) > _BYTES_LIMIT:
        raise errors.EXCHANGE_OVERSIZE(size=len(wire), limit=_BYTES_LIMIT)
    return Exchange(said=serder.said, wire=wire)
