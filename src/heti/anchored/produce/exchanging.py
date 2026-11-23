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

import dataclasses
import json
from collections.abc import Mapping
from dataclasses import dataclass

from keri.acdc import ipexing
from keri.core import Counter, Diger, Number, Parser, Prefixer, exchange as build, messagize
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

_DEPTH_LIMIT = 64
"""How deeply attributes may nest. keripy's builder recurses in Python and fails uncoded somewhere
past 450 levels, where exactly depending on how deep the caller already is (#65)."""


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
            whole = Diger(qb64=prior).qb64 == prior
        except (KeriError, ValueError):
            whole = False
        if whole:
            # Whole, not a digest followed by text the parser would leave unread (#62).
            return prior
    raise TypeError("prior must be the qb64 SAID of the exn this one answers, or None.")


def _whole_aid(aid) -> bool:
    """Whether ``aid`` is exactly one qb64 identifier prefix, with nothing after it."""
    if not isinstance(aid, str) or not aid:
        return False
    try:
        return Prefixer(qb64=aid).qb64 == aid
    except (KeriError, ValueError):
        return False


def _str_keys(value) -> bool:
    """Whether ``value`` holds only plain dicts, lists and tuples as containers, every dict keyed
    by plain str alone, nested no deeper than :data:`_DEPTH_LIMIT`, counting itself as one."""
    pending = [(value, 1)]
    while pending:
        item, depth = pending.pop()
        if isinstance(item, (Mapping, list, tuple)):
            # Plain containers only: json.dumps writes a subclass from its underlying storage, so
            # one that overrides iteration would show this walk other contents than it signs (#65).
            if type(item) not in (dict, list, tuple) or depth > _DEPTH_LIMIT:
                return False
        if isinstance(item, Mapping):
            if not all(type(key) is str for key in item):
                return False
            pending.extend((child, depth + 1) for child in item.values())
        elif isinstance(item, (list, tuple)):
            pending.extend((child, depth + 1) for child in item)
    return True


def _demand_whole_tail(nest: bytes) -> None:
    """Refuse an unframed nest whose bytes after its message are not whole CESR v2 groups.

    keripy's normalizer takes everything after the body as the nest's attachments and frames it
    with them, and its parser reads what it recognises and leaves the rest, so stray bytes or a
    second message would ride inside the frame unread (~5kue). Each v2 counter states its own
    size, so the tail is walked group by group and must end exactly.
    """
    tail = memoryview(nest)[ipexing._streamSerder(nest).size:]
    while tail:
        counter = Counter(qb64b=bytes(tail[:8]), version=Vrsn_2_0)
        step = counter.byteSize() + counter.byteCount()
        if step > len(tail):
            raise ValueError("its attachments end part way through a group")
        tail = tail[step:]


def _framed(index: int, nest: bytes) -> bytes:
    """One nest as the message + attachments group it is carried as, or MALFORMED_NEST."""
    if nest.startswith(_GENUS):
        # A heti artifact as returned, so a grant or another exchange nests unchanged.
        nest = nest[len(_GENUS):]
    try:
        if not ipexing._isNestedStream(nest):
            _demand_whole_tail(nest)
        normal = bytes(ipexing._normalizeNestedStream(nest))
        # An already-framed group is passed through on its leading counter alone, so keripy's
        # own parser must read exactly one whole message out of it: a truncated frame, or one
        # with anything after it, reads as none or as two (#62).
        doms = Parser(version=Vrsn_2_0).parse(ims=bytearray(normal), framed=True,
                                              processive=False)
    # RecursionError: groups nested deeper than the parser can follow (@3ml9qhpc).
    except (KeriError, ValueError, RecursionError) as cause:
        raise errors.MALFORMED_NEST(index=index, cause=str(cause)) from cause
    if not doms or len(doms) != 1:
        raise errors.MALFORMED_NEST(
            index=index, cause="it does not frame exactly one whole message")
    try:
        return _reemitted(doms[0])
    except (KeriError, ValueError) as cause:
        raise errors.MALFORMED_NEST(index=index, cause=str(cause)) from cause


_EMITTED = ("serder", "sigers", "tsgs", "lsgs", "wigers", "cigars", "nests", "local")
"""What keripy's messagize can write back of a parsed message; any other part refuses (@3ml9qhpc)."""


def _reemitted(dom) -> bytes:
    """A parsed nest written back from what keripy read, so nothing it skipped travels (@3ml9qhpc).

    keripy's parser flushes an attachment group it meets inside an attachment section, and stops
    early at some codes, without error, so the bytes given can carry content no parser reads.
    Writing the nest back from the parse carries exactly what was read, whatever the skip rules.
    """
    for field in dataclasses.fields(dom):
        if field.name not in _EMITTED and getattr(dom, field.name):
            raise ValueError(f"it carries {field.name}, which heti cannot carry intact")
    if not (dom.sigers or dom.tsgs or dom.lsgs or dom.wigers or dom.cigars or dom.nests):
        # The empty-group form keripy's own normalizer gives a message with no attachments.
        return bytes(ipexing._normalizeNestedStream(bytes(dom.serder.raw)))
    return bytes(messagize(serder=dom.serder, sigers=dom.sigers or None, tsgs=dom.tsgs or None,
                           lsgs=dom.lsgs or None, wigers=dom.wigers or None,
                           cigars=dom.cigars or None,
                           nests=[_reemitted(nest) for nest in dom.nests] or None,
                           nested=True, gvrsn=Vrsn_2_0))


def exchange(*, facet, **given) -> Exchange:
    """The body of :meth:`OwnFacet.exchange`: check, bound, build, sign."""
    serder, framed = _built(facet=facet, **given)
    hab = facet._lockbox._hab(facet.aid)
    return _exchanged(serder, hab.endorse(serder=serder, nested=True, gvrsn=Vrsn_2_0,
                                          nests=framed or None))


async def exchange_external(*, facet, **given) -> Exchange:
    """:func:`exchange` for a facet whose keys an external signer holds (@57vqcqh6).

    The same body, framed as ``Hab.endorse`` frames it; only the signature is awaited, holding no
    lock, and it is refused if a rotation moved the key while the signer was signing.
    """
    from . import external

    serder, framed = _built(facet=facet, **given)
    lockbox = facet._lockbox
    siger, last = await external.current(lockbox, facet.aid, bytes(serder.raw))
    kever = lockbox._hab(facet.aid).kever
    return _exchanged(serder, messagize(
        serder=serder, tsgs=[(kever.prefixer, Number(sn=last.s), Diger(qb64=last.d), [siger])],
        nested=True, gvrsn=Vrsn_2_0, nests=framed or None))


def _exchanged(serder, signed) -> Exchange:
    wire = _GENUS + bytes(signed)
    if len(wire) > _BYTES_LIMIT:
        raise errors.EXCHANGE_OVERSIZE(size=len(wire), limit=_BYTES_LIMIT)
    return Exchange(said=serder.said, wire=wire)


def _built(*, facet, route, recipient, attributes, nests, prior, stamp):
    """The exn and the framed nests it carries, checked and built but not signed."""
    facet._lockbox._open_or_raise()
    if not isinstance(route, str) or not route.startswith("/"):
        raise TypeError("route must be a str path beginning with '/'.")
    if route == "/ipex" or route.startswith("/ipex/"):
        raise TypeError(f"route {route} is IPEX, whose only doors are grant, admit and spurn: "
                        "they carry the checks a bare exchange would skip.")
    if not _whole_aid(recipient):
        raise TypeError("recipient is the AID the exchange is addressed to, one qb64 prefix.")
    if not isinstance(attributes, Mapping):
        raise TypeError(f"attributes must be a mapping, not {type(attributes).__name__}")
    if stamp is not None:
        try:
            helping.fromIso8601(stamp)
        except (TypeError, ValueError):
            raise TypeError("stamp must be an ISO 8601 time as a str, or None for now.") from None
    if isinstance(nests, (bytes, bytearray, str)):
        raise TypeError("nests must be a sequence of bytes, one message with its attachments "
                        "each.")
    # Read once, item by item, so a generator is neither spent by a check and then carried as
    # nothing nor read past the item that refuses (#62).
    # Each nest is parsed as soon as it is read, so the first malformed one stops the read and
    # tiny nests are never buffered by the million up to the byte bound (~4hlx).
    framed, size = [], 0
    for index, nest in enumerate(nests):
        if not isinstance(nest, (bytes, bytearray)):
            raise TypeError("nests must be a sequence of bytes, one message with its "
                            "attachments each.")
        if not nest:
            # An empty nest adds nothing to the byte bound, which is what otherwise limits how
            # many a call reads (~353e).
            raise errors.MALFORMED_NEST(index=index, cause="it is empty")
        size += len(nest)
        if size > _BYTES_LIMIT:
            raise errors.EXCHANGE_OVERSIZE(size=size, limit=_BYTES_LIMIT)
        framed.append(_framed(index, bytes(nest)))
    p = prior_said(prior)
    attributes = dict(attributes)
    try:
        # allow_nan=False: NaN and Infinity have no JSON spelling, and a strict peer refuses one.
        body_size = (len(json.dumps(attributes, separators=(",", ":"), ensure_ascii=False,
                                    allow_nan=False).encode())
                     + len(json.dumps([recipient, route, stamp], ensure_ascii=False).encode()))
    # UnicodeEncodeError is a ValueError; RecursionError is the encoder past its depth (#65).
    except (TypeError, ValueError, RecursionError) as cause:
        raise TypeError(f"attributes must be JSON a KERI body can carry: {cause}") from None
    # After json.dumps, which refuses a circular value, so the walk ends. JSON keys are strings,
    # so json.dumps folds 1 and "1", or "x" and a str subclass holding "x", into one key and
    # signs a body a peer cannot parse (~3o65, #65). The same walk bounds the depth, because
    # json.dumps takes far deeper values than keripy's builder can (#65).
    if not _str_keys(attributes):
        raise TypeError("attributes must be JSON a KERI body can carry: plain dicts, lists and "
                        f"tuples, every key a str itself, nested at most {_DEPTH_LIMIT} levels "
                        "deep.")
    if body_size + _EXN_FIXED_FIELDS > _BODY_LIMIT:
        raise errors.EXCHANGE_BODY_OVERSIZE(size=body_size + _EXN_FIXED_FIELDS, limit=_BODY_LIMIT)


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
    return serder, framed
