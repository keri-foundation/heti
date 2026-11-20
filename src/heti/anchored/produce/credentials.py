"""Retention: what a facet keeps of the credentials it holds and the ones it issued (@368skmjs).

Four rulings from that node shape everything here.

**What is kept is evidence and never a verdict.** The store holds the ACDC bytes, the TEL chain,
and any blinded-state disclosures that came with them, exactly as they were conveyed — and an
entry is a *read* over those bytes, computed at the moment it is asked for. A verdict is a
judgment at an instant, and a stored one would be stale truth rendered with the confidence of
fresh, so there is nowhere in this module for one to sit: :class:`CredentialEntry` has no state,
no status and no validity field, and asking whether a credential is still good re-verifies
through ``Lockbox.verify_acdc`` rather than reading anything back.

**Bytes are kept for what was issued too.** A TEL carries a SAID and not the attributes, so an
issuer that kept nothing could not say what it issued, present it again, or answer a holder who
lost it. The registry proves that an issuance happened; only the bytes say what it said.

**Retention is facet-affine.** The key space opens with the facet's own AID, so a facet lists
its own and can never be asked for another's — an enumeration that crossed facets would be the
correlation handle isolation exists to deny (@3v6pr7st).

**Forgetting is local and is not revocation.** :func:`forget` deletes rows in one lockbox.
Revocation is an act in a TEL the world can see, and nothing here touches one.

Retention happens at admit and at issue, the two acts where a party takes something up or emits
it — and at the assembly of a *joint* issuance, which is issuing where the issuer is a group. A
group's credential is filed under the **group's** AID inside each member's own lockbox, because
there is no group lockbox and the group is who issued it (@8qjtuw68). ``verify_acdc`` stays
memoryless — a verifier that accumulated a store would become the
presentation log the next decision refuses — and so, deliberately, does admitting a credential
that was merely *presented*: a facet retains what it is the issuee of, and the presented case is
deferred rather than refused (@368skmjs, deferred by Daniel 2026-08-16).

The store is three sub-dbs on the lockbox's own ACDC environment, beside the registry events, in
the home heti opened (@3qsuwul8). Values are the conveyed bytes and nothing else, which is what
makes "no stored verdict" a property of the storage rather than a convention in the readers.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from dataclasses import dataclass

from keri.core import Counter, serdering
from keri.db import subing
from keri.kering import Version

from . import errors
from .schemas import _ENVELOPE

__all__ = ["CredentialEntry", "HELD", "ISSUED"]

HELD = "held"
"""The role of a credential a facet admitted and is the issuee of."""

ISSUED = "issued"
"""And of one it issued itself. The two roles are the two ways a credential can be a facet's own
affair; everything else that passes through heti belongs to somebody else."""

ROLES = (HELD, ISSUED)
"""Every role there is. A role names the facet's relation to the credential, and it is not the
transaction state a registry commits — a *revoked* credential a facet issued is still ``issued``
here, because what the role says is whose affair it is and never how it stands."""

_GENUS = bytes(Counter.makeGVC(version=Version))
"""The genus pin heti's own artifacts open with (@4ixjgb). Stripped to read, never to store:
what is retained is the bytes as they were conveyed."""


@dataclass(frozen=True)
class CredentialEntry:
    """One retained credential: the evidence, and what the evidence says about itself.

    Every field but ``role`` is read out of the retained ACDC on the way past, so an entry can
    disagree with the bytes only by being recomputed from different ones. What is deliberately
    absent is any word about whether the credential is still good — that question is answered by
    re-verifying, never by reading (@368skmjs).
    """

    said: str
    """The credential's most-compact SAID: the only name it has, and the key it is kept under."""

    schema: str
    """The schema SAID the credential names. What that schema *says* is the schema tier's to
    answer (``Lockbox.schema``), and a retained credential never carries a second copy of it."""

    issuer: str
    issuee: str | None
    """Who issued it, and who it was issued to, resolved through the fork's ``SerderACDC.iseaid``
    so an attribute credential and an aggregate one are read the same way (@u75gb3uv).

    ``None`` in three cases, and they are not distinguishable from each other here: an untargeted
    credential, which is an affidavit binding to no one; one whose attribute block arrived
    compacted to a SAID; and an aggregate whose issuee block arrived withheld, which the fork
    cannot tell from never having had one (tick ``4gnp``)."""

    issued_at: str | None
    """The issuance datetime the attribute block states, verbatim, or ``None`` where it states
    none. Never invented and never read off a clock here: this is the credential's own word."""

    role: str
    """``held`` or ``issued`` — this facet's relation to it, and the only field that is not a
    reading of the bytes, because the bytes do not say whose affair they are."""

    attributes: tuple[tuple[str, str], ...]
    """The attribute block's own fields, in the order it declares them, as text: surfaced and
    never interpreted, the way a verdict surfaces rules (@3pszqp). A value that is not already
    a string is rendered as JSON, so a nested block shows what it holds rather than a type name.
    The envelope heti fills in itself — the block's SAID, its nonce, the issuee, the datetime —
    is not among them: those are reported as fields of their own or not at all.

    Empty in two cases. An attribute block that arrived compacted to a SAID states no fields at
    all. And an AGGREGATE credential has no attribute section to read — its claims live in ``A``,
    block by block — so this is empty for every one of them; surfacing those blocks is a change
    to this dataclass and is held on tick ``63ts`` (~63ts)."""

    acdc: bytes
    tel: bytes | None
    """The retained evidence, genus-pinned exactly as it was conveyed: the credential, and any
    registry chain that came with it. ``None`` means the issuer sealed it directly in its KEL.
    This is what a re-verification judges and what a re-grant
    conveys, so a holder is never one copy removed from what it was given."""

    blinders: bytes | None = None
    """The disclosures a verifier needs to read a blinded registry's state, as one CESR stream:
    the latest non-vacuous update's and every churn after it. Re-derived from the registry's
    salt wherever this facet holds one; never a stored verdict."""


def store(*, reger):
    """The three sub-dbs retention lives in, opened on the lockbox's own ACDC environment.

    Beside the registry events rather than in a store of its own: a credential and the chain
    that attests it are one domain, and a lockbox is meant to stay one movable, backup-able
    unit (@3qsuwul8). Keys are ``(facet AID, role, credential SAID)``; base64url values carry
    no ``.``, so the separator can never be ambiguous.
    """
    return _Kept(acdcs=_Blobs(db=reger, subkey="kacd."), tels=_Blobs(db=reger, subkey="ktel."),
                 blinders=_Blobs(db=reger, subkey="kbld."))


def keep(*, lockbox, aid: str, role: str, acdc: bytes, tel: bytes | None,
         blinders=None) -> None:
    """Retain one credential's evidence for one facet, under the role it arrived by.

    Pinned rather than put, so admitting the same credential twice keeps one copy and the later
    evidence wins — a chain that grew between two admits is the newer truth about the same
    credential, and two rows for one SAID would be a listing that lied about how much is held.
    """
    rows = lockbox._kept
    said = _read(bytes(acdc)).said
    rows.acdcs.pin(keys=(aid, role, said), val=bytes(acdc))
    if tel is None:
        rows.tels.rem(keys=(aid, role, said))
    else:
        rows.tels.pin(keys=(aid, role, said), val=bytes(tel))
    if blinders is None:
        rows.blinders.rem(keys=(aid, role, said))
    else:
        from . import blinding

        rows.blinders.pin(keys=(aid, role, said),
                          val=blinding.stream(blinding.parsed(blinders)))


def renew(*, lockbox, aid: str, role: str, said: str, tel: bytes) -> None:
    """Replace the retained chain for a credential this facet still keeps, and nothing else.

    What an issuer's own revocation produces is more evidence about a credential it already
    holds, not a judgment about it — so the chain it grew from is replaced by the chain it grew
    into. A credential this facet has forgotten is not retained again: forgetting is this
    lockbox ceasing to remember, and a later act on the registry is not an invitation to
    remember it (@368skmjs).
    """
    rows = lockbox._kept
    if rows.acdcs.get(keys=(aid, role, said)) is not None:
        rows.tels.pin(keys=(aid, role, said), val=bytes(tel))
        rows.blinders.rem(keys=(aid, role, said))


def kept(*, lockbox, aid: str, role: str | None) -> tuple[CredentialEntry, ...]:
    """The body of :meth:`OwnFacet.credentials`: this facet's retained credentials, in order.

    Ordered by role and then SAID, which is the same order on any two machines holding the same
    credentials — a SAID is the only name a credential has, and the order the key space is
    already in.
    """
    lockbox._open_or_raise()
    if role is not None and role not in ROLES:
        raise TypeError(
            f"role is one of {' or '.join(ROLES)} — what a facet holds, or what it issued — "
            f"not {role!r}"
        )
    rows = lockbox._kept
    wanted = ROLES if role is None else (role,)
    return tuple(
        _entry(role=each, acdc=raw, tel=rows.tels.get(keys=keys),
               blinders=rows.blinders.get(keys=keys))
        for each in wanted
        for keys, raw in sorted(rows.acdcs.getTopItemIter(keys=(aid, each, "")))
    )


def forget(*, lockbox, aid: str, said: str) -> None:
    """The body of :meth:`OwnFacet.forget`: drop one facet's retained copy of a credential.

    Both roles, because a facet that both issued a credential and holds it has one credential
    and two copies of the evidence, and being asked to forget it means both. Nothing outside
    this lockbox is touched, which is the whole difference from revoking.
    """
    lockbox._open_or_raise()
    if not isinstance(said, str):
        raise TypeError(f"a credential is named by its SAID, a str, not {type(said).__name__}")
    rows = lockbox._kept
    dropped = [role for role in ROLES if rows.acdcs.rem(keys=(aid, role, said))]
    for role in dropped:
        rows.tels.rem(keys=(aid, role, said))
        rows.blinders.rem(keys=(aid, role, said))
    if not dropped:
        raise errors.NOT_RETAINED(aid=aid, said=said)


async def recheck(*, lockbox, aid: str, said: str, recency, timeout):
    """The body of :meth:`OwnFacet.recheck`: judge the retained evidence again, right now.

    The judging is ``verify_acdc``'s and is not re-derived here (@lg5q7y): the retained bytes go
    in, a fresh gather happens inside, and whatever comes back is this moment's answer rather
    than a remembered one. A revoked credential therefore refuses by name, exactly as it would
    for a stranger presenting it.
    """
    lockbox._open_or_raise()
    if not isinstance(said, str):
        raise TypeError(f"a credential is named by its SAID, a str, not {type(said).__name__}")
    rows = lockbox._kept
    for role in ROLES:
        raw = rows.acdcs.get(keys=(aid, role, said))
        if raw is not None:
            tel = rows.tels.get(keys=(aid, role, said))
            return await lockbox.verify_acdc(acdc=raw, tel=tel,
                                             blinders=disclosures(
                                                 lockbox=lockbox, aid=aid, acdc=raw, tel=tel,
                                                 kept=rows.blinders.get(keys=(aid, role, said)),
                                                 held=rows.blinders.get(keys=(aid, role, said))),
                                             recency=recency, timeout=timeout)
    raise errors.NOT_RETAINED(aid=aid, said=said)


def disclosures(*, lockbox, aid: str, acdc: bytes, tel: bytes | None, kept=None, held=None):
    """What ``aid`` can disclose about ``tel``'s blinded state: from the salt it holds for the
    credential's registry when it holds one, reusing any of ``held`` that verifies against its
    update (@2tr6lhe0), else ``kept`` as given, else None. ``held`` is heti's own (the Issuance's
    blinder, the retained rows) and is never conveyed unverified: it only spares a derivation.
    ``kept`` may be a caller's, so it never does.

    Derived rather than remembered, because a chain that grew by a churn or a revocation needs
    a disclosure nobody conveyed (tick 7vhf).
    """
    from . import blinding, verifying

    if tel is None:
        return kept
    rip, updates = verifying._chain(bytes(tel))
    salt = blinding.held(lockbox=lockbox, aid=aid, regid=rip.said)
    if salt is None:
        return kept
    found = blinding.needed(blinding.disclosed(
        salt=salt, said=_read(bytes(acdc)).said, updates=updates,
        held=_held(held)))
    return blinding.stream(found) if found else kept


def kept_blinders(*, lockbox, aid: str, said: str):
    """The disclosures ``aid`` kept when it issued ``said``, or None: heti's own record, which
    ``disclosures`` may reuse (@2tr6lhe0) where a caller's value never spares a derivation."""
    return lockbox._kept.blinders.get(keys=(aid, ISSUED, said))


def _held(value) -> list:
    """Held disclosures, or none if they do not parse: a damaged row costs a derivation, never the
    disclosure (hostile pass on heti#74)."""
    from keri import kering

    from . import blinding

    try:
        return blinding.parsed(value or ())
    except (kering.KeriError, ValueError):
        return []


@dataclass(frozen=True)
class _Kept:
    """The evidence sub-dbs, held together so a caller never reaches one without the others."""

    acdcs: subing.Suber
    tels: subing.Suber
    blinders: subing.Suber


class _Blobs(subing.Suber):
    """A sub-db whose values are evidence bytes and come back as evidence bytes.

    keripy's ``Suber`` decodes to ``str`` on the way out, which is right for the text it was
    written for and wrong for a CESR stream — so the one method that decides is overridden and
    nothing else changes.
    """

    def _des(self, val):
        return bytes(val)


def _entry(*, role: str, acdc: bytes, tel: bytes | None,
           blinders: bytes | None) -> CredentialEntry:
    """One entry, read out of the retained bytes at the moment it is asked for."""
    serder = _read(acdc)
    block = serder.sad.get("a")
    named = block if isinstance(block, Mapping) else {}
    return CredentialEntry(
        said=serder.said,
        schema=serder.sad["s"],
        issuer=serder.sad["i"],
        # The fork's own reader, never a hand-read of `a.i` (@u75gb3uv). An aggregate credential
        # has no `a` section at all — `a` and `A` are an alternate pair — so asking the attribute
        # block who the issuee is reported None for every one of them, and the terminal said an
        # aggregate was issued to nobody. `iseaid` knows both homes and returns None for exactly
        # the three cases that genuinely have no readable issuee: an untargeted credential, a
        # compacted attribute block, and a withheld issuee block (tick `4gnp`).
        issuee=serder.iseaid,
        issued_at=named.get("dt"),
        role=role,
        attributes=tuple(
            (name, value if isinstance(value, str) else json.dumps(value))
            for name, value in named.items() if name not in _ENVELOPE
        ),
        acdc=acdc,
        tel=tel,
        blinders=blinders,
    )


def _read(pinned: bytes):
    """The retained credential, parsed. These are bytes heti verified before it kept them, so
    the parse is a read rather than a judgment — the judging happens again in :func:`recheck`."""
    body = pinned[len(_GENUS):] if pinned.startswith(_GENUS) else pinned
    return serdering.SerderACDC(raw=body)


def retained(*, lockbox, aid: str, role: str, said: str) -> bytes | None:
    """One facet's retained copy of a credential, as the bytes it was kept as, or ``None``.

    The bytes rather than a verdict: the caller is the issuer resuming its own act, and what it
    needs is what it committed to, not a judgment about it. :func:`verify` is the verb for the
    other question and is deliberately not reached from here.
    """
    return lockbox._kept.acdcs.get(keys=(aid, role, said))
