"""A holder presents from a set of copies, each copy belonging to at most one context (@6ffesq9d).

Bulk issuance gives a holder several copies of one credential, each issued to its own holder AID,
so that two verifiers shown different copies share no identifier to join on. Which copy answers
which verifier is the whole of that property, so the choice is heti's invariant rather than the
caller's: a CONTEXT owns at most one copy, a copy belongs to at most one context, ever, and a new
context that finds no fresh copy is refused by name rather than handed a used one.

The context is the recipient's AID unless the caller names another. ``ONE_TIME`` binds a fresh
copy to nothing, so it is never shown again; a label groups verifiers that are not one-to-one with
AIDs. The candidates are the caller's to name, because which facets form a copy set is the owner's
knowledge and heti does not guess which facet acts (@3v6pr7st); the binding check spans the whole
lockbox, so a copy bound elsewhere is refused whatever list it appears in.

Two records, kept apart on purpose. A copy's first binding anchors a digest seal of the grant in
its KEL before the grant is returned, so the claim lives with its witnesses and a restore cannot
roll it back. The context-to-copy map lives in the lockbox, private to the owner, because a seal
over a context could be tested by anyone who reads the KEL and guesses verifiers. A claimed copy
the map does not know is unusable for every context and is never reassigned.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass

from keri.core import serdering
from keri.core.coring import Diger
from keri.db import subing

from . import errors

class _OneTime:
    def __repr__(self) -> str:
        return "ONE_TIME"


ONE_TIME = _OneTime()
"""The context for a presentation no context is ever shown again: a fresh copy, bound to nothing.
An object rather than a string, so no caller's label can ever mean it by accident."""

_LABEL_LIMIT = 256
_COPIES_LIMIT = 256
"""Input is bounded before it is trusted: each candidate costs a KEL read, and a bulk issuance
gives a holder a handful of copies, not hundreds (Codex on #66)."""


@dataclass(frozen=True)
class Presentation:
    """One presentation from a copy, and whether it was the copy's first."""

    copy: str
    """The holder AID that signed the grant: the copy the context owns."""

    credential: str
    """The SAID of the credential the copy holds and the grant conveys."""

    grant: bytes
    """The signed IPEX grant, genus-pinned, for the caller to convey."""

    bound: bool
    """True when this call claimed the copy, anchoring its seal; False when the context already
    owned it, in which case nothing was written and no network was needed."""


@dataclass(frozen=True)
class _Bindings:
    by_context: subing.Suber
    by_copy: subing.Suber


def store(*, reger) -> _Bindings:
    """The context-to-copy map, both ways, on the lockbox's own ACDC environment.

    A context is kept as the digest of its text, so a caller's label of any spelling is a bounded
    key that cannot collide with the key separator.
    """
    return _Bindings(by_context=subing.Suber(db=reger, subkey="cctx."),
                     by_copy=subing.Suber(db=reger, subkey="ccpy."))


async def present(*, lockbox, copies, schema, recipient, context=None, far=None,
                  message: str = "", challenge: str | None = None) -> Presentation:
    """The body of :meth:`Lockbox.present`."""
    lockbox._open_or_raise()
    candidates = _candidates(copies)
    if not isinstance(schema, str) or not schema:
        raise TypeError(f"schema is a schema SAID, a non-empty str, not {schema!r}")
    if not isinstance(recipient, str) or not recipient:
        raise TypeError(f"recipient is the verifier's AID, a non-empty str, not {recipient!r}")
    if context is None:
        context = recipient
    if context is not ONE_TIME and (not isinstance(context, str)
                                    or not 0 < len(context) <= _LABEL_LIMIT
                                    or not _encodable(context)):
        raise TypeError(f"context is ONE_TIME, a label of 1 to {_LABEL_LIMIT} characters of "
                        f"valid Unicode, or omitted for the recipient's AID; not {context!r}")
    facets = [_own(lockbox, aid) for aid in candidates]

    bindings = lockbox._bindings
    key = None if context is ONE_TIME else Diger(ser=context.encode()).qb64
    # Choosing a copy and reserving it happen under one lock with no await inside it, so two
    # presentations in flight can never both find the same copy fresh, nor bind one context
    # twice; the claim that follows runs outside it (@vpttan).
    with lockbox._presenting:
        if key is not None and key in lockbox._claiming_contexts:
            raise errors.COPY_CLAIM_PENDING(aid=lockbox._claiming_contexts[key])
        owned = None if key is None else bindings.by_context.get(keys=(key,))
        if owned is None:
            facet, entry = _fresh(lockbox, facets, schema)
            lockbox._claiming_copies.add(facet.aid)
            if key is not None:
                lockbox._claiming_contexts[key] = facet.aid

    if owned is not None:
        chosen = [facet for facet in facets if facet.aid == owned]
        if not chosen:
            raise errors.CONTEXT_COPY_NOT_OFFERED()
        facet = chosen[0]
        entry = _held(facet, schema)
        if entry is None:
            raise errors.CONTEXT_COPY_LACKS_SCHEMA(aid=facet.aid, schema=schema)
        # A claim whose witnesses never answered is driven home before the copy is shown
        # again, so no grant leaves on a claim only this lockbox has seen. A settled copy,
        # the usual case, returns at once and needs no network.
        await facet._settle_prior(None)
        wire = await facet.grant_async(acdc=entry.acdc, tel=entry.tel, blinders=entry.blinders,
                                       recipient=recipient, far=far, message=message,
                                       challenge=challenge)
        return Presentation(copy=facet.aid, credential=entry.said, grant=wire, bound=False)

    try:
        wire = await facet.grant_async(acdc=entry.acdc, tel=entry.tel, blinders=entry.blinders,
                                       recipient=recipient, far=far, message=message,
                                       challenge=challenge)
        said = _grant_said(wire)
        try:
            await _claim(facet, said)
            if not _first_claim(facet, said):
                # Another act's seal reached the copy while this claim was awaited, so the copy
                # was spent before this presentation owned it (@7ev5mwcf).
                raise errors.COPY_CLAIM_RACED(aid=facet.aid)
        finally:
            # A seal that reached the KEL claims the copy whether or not its witnesses answered,
            # so the context owns it from then on and a retry returns to it rather than stranding
            # it; that retry drives the claim to its witnesses before any grant leaves. A
            # ONE_TIME copy is owned by nothing, which its seal alone already says.
            if key is not None and _first_claim(facet, said):
                bindings.by_copy.pin(keys=(facet.aid,), val=key)
                bindings.by_context.pin(keys=(key,), val=facet.aid)
    finally:
        with lockbox._presenting:
            lockbox._claiming_copies.discard(facet.aid)
            lockbox._claiming_contexts.pop(key, None)
    return Presentation(copy=facet.aid, credential=entry.said, grant=wire, bound=True)


def _fresh(lockbox, facets, schema: str):
    """The first candidate no context owns, no claim marks and no presentation is claiming."""
    bindings = lockbox._bindings
    for facet in facets:
        if (facet.aid in lockbox._claiming_copies
                or bindings.by_copy.get(keys=(facet.aid,)) is not None or _claimed(facet)):
            continue
        entry = _held(facet, schema)
        if entry is not None:
            return facet, entry
    raise errors.NO_FRESH_COPY(schema=schema)


def _candidates(copies) -> tuple[str, ...]:
    if isinstance(copies, (str, bytes)) or not isinstance(copies, Sequence):
        raise TypeError("copies is a sequence of the holder AIDs that hold copies, not "
                        f"{type(copies).__name__}")
    if not 0 < len(copies) <= _COPIES_LIMIT:
        raise TypeError(f"copies names 1 to {_COPIES_LIMIT} holder AIDs, not {len(copies)}")
    for aid in copies:
        if not isinstance(aid, str) or not aid:
            raise TypeError(f"each copy is a holder AID, a non-empty str, not {aid!r}")
    if len(set(copies)) != len(copies):
        raise TypeError("copies names each holder AID once")
    return tuple(copies)


def _encodable(text: str) -> bool:
    try:
        text.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return True


def _own(lockbox, aid: str):
    from .grouping import GroupFacet, own_facet

    if aid not in lockbox._hby.habs:
        raise TypeError(f"{aid} is not one of this lockbox's own identifiers, so it cannot "
                        "present a copy")
    facet = own_facet(lockbox=lockbox, aid=aid)
    if isinstance(facet, GroupFacet):
        raise TypeError(f"{aid} is a group, not one of this lockbox's own single identifiers, "
                        "so it cannot hold a copy")
    return facet


def _held(facet, schema: str):
    """The one credential of ``schema`` the facet holds, None for none, refused for several."""
    found = [entry for entry in facet.credentials(role="held") if entry.schema == schema]
    if len(found) > 1:
        raise errors.AMBIGUOUS_COPY(aid=facet.aid, count=len(found))
    return found[0] if found else None


def _digest_seals(facet):
    """Every digest-only seal the copy's KEL anchors in an interaction event, in order."""
    database = facet._lockbox._hby.db
    for message in database.clonePreIter(pre=facet.aid):
        serder = serdering.SerderKERI(raw=bytes(message))
        if serder.ilk == "ixn":
            for seal in serder.ked.get("a") or ():
                if isinstance(seal, dict) and set(seal) == {"d"}:
                    yield seal["d"]


def _claimed(facet) -> bool:
    """Whether the copy's KEL anchors a digest-only seal, the shape a claim is recorded as.

    heti's direct issuance anchors the same shape, so a copy that ever issued directly reads as
    claimed, which fails closed.
    """
    return next(_digest_seals(facet), None) is not None


def _sealed(facet, said: str) -> bool:
    """Whether the copy's KEL anchors exactly this grant's claim, read as a seal, not as bytes."""
    return said in _digest_seals(facet)


def _first_claim(facet, said: str) -> bool:
    """Whether this grant's claim is the first digest seal the copy's KEL anchors, which is what
    makes the copy this claim's rather than spent by whatever sealed it first (@7ev5mwcf)."""
    return next(_digest_seals(facet), None) == said


async def _claim(facet, said: str) -> None:
    """Anchor the grant's digest seal in the copy's KEL, and prove it landed.

    ``anchor`` may first settle an earlier event still short of its witnesses and return without
    writing the new seal, so the KEL is read back and the anchor tried once more.
    """
    for _ in range(2):
        await facet.anchor(seals=({"d": said},))
        if _sealed(facet, said):
            return
    raise errors.COPY_CLAIM_PENDING(aid=facet.aid)


def _grant_said(wire: bytes) -> str:
    from . import ipex

    return ipex._exn(wire).serder.said
