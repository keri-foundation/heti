"""verify_acdc: the party verifies from bytes it was handed plus KELs it gathered itself.

The shape is @5j6lwe52's, over the rules @89kk7cft, @3t2th0fp and @2ce9tr0y pin. Every registry
judgment routes through the fork's verifier core — ``keri.acdc.registring.vet`` for a presented
chain, ``vetAnchor`` for the direct registry-less case — so this module is the *wrap*: gathering,
recency, verdict honesty, and the translation of the fork's refusals into heti's error registry.
It never re-derives a chain rule, an anchor rule, or a binding equality.

What the verdict claims is everything verified and nothing more (@tynop7). It never asserts
presenter-binding: a bytes call has no presenter, so the field is absent rather than false —
verifying a targeted ACDC from bytes proves what the artifact *is* and nothing about who conveys
it (@8wgrc4ld). Rules are SAID-verified by the parse and surfaced as text, never interpreted
(@3pszqp). Only ``revoked`` refuses; any other transaction state the chain verifies to is
reported for the caller's policy to weigh, because heti holds no policy seam.
"""

from __future__ import annotations

import json
from dataclasses import dataclass

from keri import kering
from keri.acdc import registring
from keri.core import Counter, serdering
from keri.kering import Ilks, Version

from . import errors
from .registries import REVOKED

__all__ = ["AcdcVerdict", "Observation"]

ANCHORED = "anchored"
"""The one state a direct (registry-less) ACDC can verify to (@89kk7cft, spec :1667)."""

_GENUS = bytes(Counter.makeGVC(version=Version))
"""The genus pin heti's own artifacts open with — accepted here, never demanded, because the
presenter chooses the wire form (@2ce9tr0y)."""

_ACDC_ILKS = (Ilks.acm, Ilks.act)
"""The top-level ACDC message ilks. Registry events, key events and section messages also parse
under ``SerderACDC``, and none of them is a credential."""


@dataclass(frozen=True)
class Observation:
    """One consulted KEL's as-of: heti's own view, not anybody's assertion (@3t2th0fp)."""

    aid: str
    """Whose key history this observation is of."""

    age: float
    """Seconds since heti itself last observed this KEL through a corroborated gather, measured
    on the lockbox's own monotonic clock at verdict time. ``0.0`` when the gather that backs this
    verdict succeeded fresh, and for the lockbox's own facets, whose KEL is its own store."""

    silent: tuple[str, ...]
    """Designated witnesses that were asked during that gather and contributed nothing — the
    omission caveat, carried as data the way ``Agreement.silent`` carries it (@oiuds2). What a
    silent witness might be withholding is exactly what heti cannot see, so it is named rather
    than smoothed over."""


@dataclass(frozen=True)
class AcdcVerdict:
    """What verify_acdc established, and nothing more (@5j6lwe52, @tynop7).

    There is deliberately no presenter field of any kind: bytes have no presenter, and the IPEX
    path is where a presenter claim can exist at all (@8wgrc4ld). A caller treating this verdict
    as a credential check is making the exact mistake that node names, now visible in the
    verdict's shape instead of hidden in prose.
    """

    said: str
    """The verified most-compact SAID of the presented ACDC."""

    schema: str
    """The schema SAID the ACDC names and was validated against, from the immutable tier."""

    state: str
    """The transaction state at the registry's verified head — or ``"anchored"`` for the direct
    registry-less case, which has one state. Never ``"revoked"``: revoked is a refusal (F2)."""

    registry: str | None
    """The registry's SAID (its rip's ``d``), or ``None`` when the ACDC verified directly."""

    head_sn: int | None
    head_said: str | None
    """The verified head event's position in the registry chain; ``None`` for the direct case."""

    anchored_at: tuple[int, str]
    """The issuer-KEL ``(sn, said)`` couple carrying the decisive seal: the head event's anchor
    for a registry, the direct seal's event otherwise — where in the issuer's own history the
    commitment lives."""

    binding: str | None
    """The binding direction actually established: ``'mutual'`` when ``td == acdc.d`` and
    ``rd == rip.d`` both hold, ``'oneway'`` when the ACDC carries no ``rd`` so only the registry
    commits to the ACDC (@89kk7cft), ``None`` for the direct case, which has no registry to bind."""

    observed: tuple[Observation, ...]
    """Each consulted KEL's as-of and silence caveat. One entry on this path — the issuer's —
    and the tuple is the shape that stays honest when a presenter-bound path adds its own."""

    rules: str | None
    """The rules section, surfaced as text and never interpreted (@3pszqp): the expanded
    section's JSON when the ACDC carries it, the bare SAID when it was compacted, ``None`` when
    there is none. Its SAID is verified by the ACDC's own parse, so this text is exactly what
    the credential's SAID committed to."""


async def verify(*, lockbox, acdc, tel, recency, timeout):
    """The body of :meth:`Lockbox.verify_acdc`, kept beside the types it returns."""
    lockbox._open_or_raise()
    if not isinstance(acdc, (bytes, bytearray)):
        raise TypeError(f"acdc must be bytes, not {type(acdc).__name__}")
    if tel is not None and not isinstance(tel, (bytes, bytearray)):
        raise TypeError(f"tel must be bytes or None, not {type(tel).__name__}")
    if isinstance(recency, bool) or not isinstance(recency, (int, float)) or recency <= 0:
        raise TypeError(
            "recency is the bound, in seconds, on how old heti's own observation of the "
            "issuer's key history may be; it must be a positive number and has no default, "
            "because only the caller's policy knows what stale means (@3t2th0fp)."
        )

    serder = _acdc(bytes(acdc))
    if "e" in serder.sad:
        raise errors.EDGE_BEARING(said=serder.said)
    schema = serder.sad["s"]
    _fitted(lockbox._schema(schema), serder)
    rules = _rules(serder)
    chain = _chain(bytes(tel)) if tel is not None else None

    issuer = serder.sad["i"]
    observation = await _observe(lockbox, issuer, recency, timeout)
    database = lockbox._hby.db
    couple = _direct_couple(database, serder, issuer, presented=chain is not None)

    if chain is None:
        if couple is None:
            raise errors.UNANCHORED(said=serder.said)
        return AcdcVerdict(
            said=serder.said, schema=schema, state=ANCHORED, registry=None,
            head_sn=None, head_said=None, anchored_at=couple, binding=None,
            observed=(observation,), rules=rules,
        )

    rip, updates = chain
    if couple is not None:
        raise errors.DIRECT_REGISTRY_CONFLICT(said=serder.said, regid=rip.said)
    record = _vetted(rip, updates, database=database, acdc=serder)
    if record.state == REVOKED:
        raise errors.ACDC_REVOKED(said=serder.said, regid=record.regid)
    return AcdcVerdict(
        said=serder.said, schema=schema, state=record.state, registry=record.regid,
        head_sn=record.sn, head_said=record.said, anchored_at=record.anchors[-1],
        binding=record.binding, observed=(observation,), rules=rules,
    )


def _acdc(raw: bytes):
    """One ACDC out of the presented bytes, in any kind ``SerderACDC`` parses (@2ce9tr0y)."""
    body = raw[len(_GENUS):] if raw.startswith(_GENUS) else raw
    try:
        serder = serdering.SerderACDC(raw=body)
    except Exception as failure:
        raise errors.NOT_AN_ACDC(cause=type(failure).__name__) from failure
    if len(body) != serder.size:
        raise errors.NOT_AN_ACDC(
            cause=f"{len(body) - serder.size} bytes trail the ACDC, and I won't guess at them",
        )
    if serder.ilk not in _ACDC_ILKS:
        raise errors.NOT_AN_ACDC(cause=f"ilk {serder.ilk} is not an ACDC message")
    # No issuer check: SerderACDC's own verification refuses an ACDC whose `i` is absent or
    # malformed before it ever parses (measured 2026-08-15), so a branch here would be dead.
    named = serder.sad.get("s")
    if not isinstance(named, str) or not named:
        raise errors.NOT_AN_ACDC(
            cause="the ACDC does not name its schema by SAID — heti's schema section is "
                  "identifier-only",
        )
    return serder


def _fitted(schemer, serder) -> None:
    """Validate the ACDC against the schema it names, whatever kind it arrived in.

    ``Schemer.verify`` reads JSON, so a non-JSON kind is re-serialized from the parsed field
    map — the same fields the SAID committed to, checked by the same checker (@2ce9tr0y).
    """
    raw = serder.raw if serder.kind == kering.Kinds.json else json.dumps(serder.sad).encode()
    try:
        schemer.verify(raw=raw)
    except Exception as failure:
        raise errors.MISFIT_ACDC(said=schemer.said, cause=str(failure)) from failure


def _rules(serder) -> str | None:
    """The rules section as text: surfaced, never interpreted (@3pszqp).

    SAID verification costs nothing here because the parse already paid it: a tampered expanded
    section fails the ACDC's own most-compact SAID check (measured 2026-08-15), so text that
    reaches this function is exactly what the credential's SAID committed to.
    """
    section = serder.sad.get("r")
    if section is None:
        return None
    return section if isinstance(section, str) else json.dumps(section)


def _chain(pinned: bytes):
    """The presented registry events: the inception and its updates, parsed and nothing more.

    Structure only — every judgment about the chain belongs to ``vet()``. A second rip among
    the updates, a wrong prior, a gap: all of that is the core's to refuse, not this parser's.
    """
    body = pinned[len(_GENUS):] if pinned.startswith(_GENUS) else pinned
    events, rest = [], body
    while rest:
        try:
            serder = serdering.SerderACDC(raw=rest)
        except Exception as failure:
            raise errors.MALFORMED_REGISTRY(
                cause=f"the registry evidence does not parse as ACDC events "
                      f"({type(failure).__name__})",
            ) from failure
        events.append(serder)
        rest = rest[serder.size:]
    inceptions = [serder for serder in events if serder.ilk == Ilks.rip]
    if not inceptions:
        raise errors.MALFORMED_REGISTRY(
            cause="no registry inception among the presented events",
        )
    return inceptions[0], [serder for serder in events if serder is not inceptions[0]]


async def _observe(lockbox, aid: str, recency, timeout) -> Observation:
    """Gather ``aid``'s KEL through the lockbox's own machinery, bounded by ``recency``.

    Every verify pays a gather (@5j6lwe52). When the gather fails retryably and heti's last
    successful observation of this KEL is within the caller's bound, the stored evidence serves
    and the verdict reports its true age; older refuses retryably, naming the bound (F4). A
    failure that more gathering cannot clear — duplicity above all — surfaces unchanged, because
    dressing it as staleness would fail open. The instants are heti's own, from this process's
    own corroborated gathers: a caller-asserted observation time is provenance, never a claim.
    """
    if aid in lockbox._hby.habs:
        return Observation(aid=aid, age=0.0, silent=())
    from .lockbox import OOBI_FIELD

    if not lockbox._contacts.get(aid, OOBI_FIELD):
        raise errors.MISSING_KEL(aid=aid)
    try:
        await lockbox._resolve_other(aid=aid, timeout=10.0 if timeout is None else timeout)
    except errors.BakoboError as failure:
        if not failure.retryable:
            raise
        instant = lockbox._observed.get(aid)
        if instant is None:
            raise
        age = lockbox._now() - instant
        if age > recency:
            raise errors.STALE_OBSERVATION(
                aid=aid, age=round(age, 3), recency=recency,
            ) from failure
        return Observation(aid=aid, age=age, silent=lockbox._silence.get(aid, ()))
    return Observation(aid=aid, age=0.0, silent=lockbox._silence.get(aid, ()))


def _direct_couple(database, serder, issuer: str, *, presented: bool):
    """Where the issuer's KEL seals the ACDC's own SAID, through the fork's ``vetAnchor``.

    This is the direct-versus-indirect discrimination input (@89kk7cft): a seal found while
    registry evidence was also presented is the F10 conflict, decided by the caller above. A
    seal found only in somebody *else's* KEL is an endorsement — for the direct path that is
    the refusal ``vetAnchor`` names; alongside presented registry evidence it is merely a third
    party's noise, and proves and poisons nothing.
    """
    try:
        return registring.vetAnchor(serder, db=database, issuer=issuer, told=(serder.said,))
    except kering.MissingAnchorError:
        return None
    except kering.MisanchorError as failure:
        if presented:
            return None
        raise errors.MISANCHORED(cause=str(failure)) from failure


def _vetted(rip, updates, *, database, acdc):
    """The registry judgment, which is the fork's and only the fork's (@6sky0f0s, @7wd9j4m4).

    The translation preserves the standard's line between establishing nothing retryably and
    refusing permanently: a missing anchor may be in flight (the maes posture), everything else
    the core refuses is refused here by the leaf that carries its meaning, with the core's own
    sentence as the cause.
    """
    try:
        return registring.vet(rip, updates, db=database, acdc=acdc)
    except kering.MisbindingError as failure:
        raise errors.MISBOUND(cause=str(failure)) from failure
    except kering.MisanchorError as failure:
        raise errors.MISANCHORED(cause=str(failure)) from failure
    except kering.MissingAnchorError as failure:
        raise errors.UNANCHORED(said=acdc.said) from failure
    except (kering.DuplicitousRegistryError, kering.ConflictingRegistriesError) as failure:
        raise errors.REGISTRY_CONFLICT(cause=str(failure)) from failure
    except (kering.ValidationError, kering.InvalidValueError) as failure:
        raise errors.MALFORMED_REGISTRY(cause=str(failure)) from failure
