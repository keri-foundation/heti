"""verify_acdc: the party verifies from bytes it was handed plus KELs it gathered itself.

The shape is @5j6lwe52's, over the rules @89kk7cft, @3t2th0fp and @2ce9tr0y pin. Every registry
judgment routes through the fork's verifier core — ``keri.acdc.regeventing.vet`` for a presented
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

import asyncio
import copy
import json
import re
from contextvars import ContextVar
from dataclasses import replace
from datetime import date, datetime
from collections import namedtuple
from collections.abc import Mapping
from dataclasses import dataclass, field
from types import MappingProxyType

from keri import kering
from keri.acdc import chaining, edging, regeventing, relating
from keri.core import Blinder, Counter, Diger, Noncer, Parser, Prefixer, serdering
from keri.core.mapping import Aggor, Compactor, Mapper
from keri.kering import Ilks, Version, Vrsn_2_0

from heti.anchored.consume.resolve import (_reject_time_addressing, meets_threshold,
                                           read_key_state, satisfied_by)
from heti.anchored.errors import UNWATCHED, WATCHER_TIMEOUT

from . import errors, fitness, keystate, observed, schemas
from .registries import REVOKED, _demand_strict_direct

__all__ = ["AT_ACT", "CURRENT", "FAR_BYTES_LIMIT", "FAR_LIMIT", "HEAD", "AcdcVerdict",
           "LinkStanding", "Observation", "SignedAcdcVerdict", "WardAuthorizationEvidence",
           "read_acdc"]

SIGNED_ACDC_BYTES_LIMIT = 256 * 1024
_RFC3339 = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$")


def _demand_recency(recency) -> None:
    """Require an actual, finite freshness bound before any gathering."""
    if isinstance(recency, bool) or not isinstance(recency, (int, float)) or not (
            0 < recency < float("inf")):
        raise TypeError(
            "recency is the bound, in seconds, on how old heti's own observation of the "
            "named key history may be; it must be a finite positive number and has no "
            "default, because only the caller's policy knows what stale means (@3t2th0fp)."
        )


@dataclass(frozen=True)
class SignedAcdcVerdict:
    """Authenticated claims from a signature proof, with no KEL anchor assertion.

    ``current_establishment`` means current as of ``observed[0].age``, which can lag a
    rotation when a retryable gather failure uses the permitted recency window.
    """

    said: str
    schema: str
    issuer: str
    issuee: str
    u: str
    proofing_datetime: datetime
    observed: tuple[Observation, ...]
    proof: str = "signature"
    claims: Mapping[str, object] = field(default_factory=lambda: _ImmutableClaims({}),
                                         kw_only=True, compare=False, hash=False)
    signing_establishment_sn: int | None = field(default=None, kw_only=True)
    signing_establishment_said: str | None = field(default=None, kw_only=True)
    current_establishment: bool | None = field(default=None, kw_only=True)


async def verify_signed(*, lockbox, acdc, recency, timeout=None) -> SignedAcdcVerdict:
    """Fit and verify a signed ACDC using the issuer's referenced KEL establishment event."""
    _demand_recency(recency)
    if not isinstance(acdc, (bytes, bytearray)) or len(acdc) > SIGNED_ACDC_BYTES_LIMIT:
        raise errors.SIGNED_ACDC_MALFORMED(cause="the artifact is not bounded bytes")
    raw = bytes(acdc)
    body = raw[len(_GENUS):] if raw.startswith(_GENUS) else raw
    pending = bytearray(body)
    try:
        dom = Parser(version=Vrsn_2_0).parseOne(ims=pending, framed=True,
                                                 processive=False)
    except Exception as failure:
        raise errors.SIGNED_ACDC_MALFORMED(
            cause="the CESR stream could not be parsed") from failure
    if dom is None or pending:
        raise errors.SIGNED_ACDC_MALFORMED(cause="the stream has no single complete artifact")
    serder = _acdc(bytes(dom.serder.raw))
    issuer = serder.sad["i"]
    attrs = serder.sad.get("a")
    nonce = serder.sad.get("u")
    issuee, proofed = _signed_fields(attrs, nonce)
    schema = lockbox._schema(serder.sad["s"])
    _fitted(schema, serder)
    observed = await _observe(lockbox, issuer, recency, timeout)
    groups = [(number, diger, sigers) for prefixer, number, diger, sigers in dom.tsgs
              if prefixer.qb64 == issuer]
    if len(groups) != 1:
        raise errors.SIGNED_ACDC_SIGNATURE()
    number, diger, sigers = groups[0]
    established = next((event for event in lockbox._hby.db.getEvtLastPreIter(pre=issuer)
                        if event.sn == number.sn), None)
    if established is None:
        raise errors.SIGNED_ACDC_KEY_STATE()
    if established.said != diger.qb64 or established.ilk not in (
            Ilks.icp, Ilks.rot, Ilks.dip, Ilks.drt):
        raise errors.SIGNED_ACDC_REFERENCE()
    current = read_key_state(lockbox._hby.kevers[issuer].state())
    state = replace(current, keys=tuple(established.sad["k"]),
                    threshold=established.sad["kt"])
    if not meets_threshold(state, satisfied_by(state, bytes(serder.raw),
                                               [siger.qb64 for siger in sigers])):
        raise errors.SIGNED_ACDC_SIGNATURE()
    last_establishment = lockbox._hby.kevers[issuer].lastEst
    return SignedAcdcVerdict(said=serder.said, schema=serder.sad["s"], issuer=issuer,
                             issuee=issuee, u=nonce, proofing_datetime=proofed,
                             observed=(observed,), claims=_verified_claims(serder, schema),
                             signing_establishment_sn=number.sn,
                             signing_establishment_said=diger.qb64,
                             current_establishment=(number.sn == last_establishment.s and
                                                    diger.qb64 == last_establishment.d))


def _signed_fields(attrs, nonce) -> tuple[str, datetime]:
    """The same mandatory signed-ACDC fields at production and verification."""
    issuee = attrs.get("i") if isinstance(attrs, Mapping) else None
    if not isinstance(issuee, str) or not issuee or not isinstance(nonce, str) or not nonce:
        raise errors.SIGNED_ACDC_FIELDS()
    try:
        if Noncer(qb64=nonce).qb64 != nonce:
            raise ValueError("the challenge nonce is not canonical")
    except Exception as failure:
        raise errors.SIGNED_ACDC_FIELDS() from failure
    stamp = attrs.get("proofingDatetime")
    if not isinstance(stamp, str) or not _RFC3339.fullmatch(stamp):
        raise errors.SIGNED_ACDC_PROOFING_TIME()
    try:
        proofed = datetime.fromisoformat(stamp)
    except ValueError as failure:
        raise errors.SIGNED_ACDC_PROOFING_TIME() from failure
    return issuee, proofed


async def verify_nonce_seal(*, lockbox, aid, nonce, recency, timeout=None) -> Observation:
    """Find an exact SealNonce in an already verified AID KEL."""
    _demand_recency(recency)
    if not isinstance(aid, str) or len(aid) > 128 or not isinstance(nonce, str) or len(nonce) > 128:
        raise errors.MALFORMED_NONCE_SEAL_REQUEST()
    try:
        if Prefixer(qb64=aid).qb64 != aid or Noncer(qb64=nonce).qb64 != nonce:
            raise ValueError("the AID or challenge nonce is not canonical")
    except Exception as failure:
        raise errors.MALFORMED_NONCE_SEAL_REQUEST() from failure
    observed = await _observe(lockbox, aid, recency, timeout)
    head = lockbox._hby.kevers[aid].sn
    for event in lockbox._hby.db.getEvtLastPreIter(pre=aid):
        # keripy leaves a superseded run's later interactions above the recovered head, and a
        # challenge answered there was answered with a stolen key (@79mnwny6).
        if event.sn <= head and {"nd": nonce} in (event.sad.get("a") or ()):
            return observed
    raise errors.MISSING_NONCE_SEAL()

FAR_LIMIT = 16
"""The most far nodes one verify will take (@7x58x34w). Each costs a KEL gather and a registry
vet, so this is a flood bound set before any of them is read; a real chain is a handful deep."""

FAR_BYTES_LIMIT = 256 * 1024
"""The most bytes one far node's credential may carry (@7x58x34w). Checked on every pair before
any is parsed, so ``FAR_LIMIT`` oversized pairs cannot multiply parse and schema work; a real ACDC
is a few kilobytes. A far node's registry evidence takes :data:`TEL_BYTES_LIMIT` instead, since it
is a whole registry chain like the near node's (tick 44qa)."""

ACDC_BYTES_LIMIT = FAR_BYTES_LIMIT
"""The most bytes the credential being verified may carry, bounded before it is parsed. The
same object as a far node's credential, so the same bound."""

TEL_BYTES_LIMIT = observed.MAX_ANSWER
"""The most bytes any credential's registry evidence may carry, near or far. Larger than a
credential's, because a registry's chain grows with every revocation and churn;
the Observer's answer bound, so :meth:`Lockbox.verify_current_acdc` never refuses what its
Observer delivered."""

BLINDER_BYTES_LIMIT = 65536
"""The disclosures conveyed with one credential, bounded before anything parses them. One is
about a hundred CESR characters, and a verifier needs one per update back to the latest that
binds the credential, so this leaves room for several hundred churns between real acts."""

ANCHORED = "anchored"
"""The one state a direct (registry-less) ACDC can verify to (@89kk7cft, spec :1667)."""

_GENUS = bytes(Counter.makeGVC(version=Version))
"""The genus pin heti's own artifacts open with — accepted here, never demanded, because the
presenter chooses the wire form (@2ce9tr0y)."""

_ACDC_ILKS = (Ilks.acm, Ilks.act, Ilks.acg)
"""The top-level ACDC message ilks. Registry events, key events and section messages also parse
under ``SerderACDC``, and none of them is a credential.

All three the spec names — "an ACDC itself has a message type of either ``acm``, ``act`` or
``acg``" (ACDC spec-body.md:3067). ``ace`` is deliberately absent: keripy lists it among the
compactable ilks and it has no row in the spec's message-type table, so admitting it would be
this whitelist drifting toward "whatever keripy will parse", which is not a whitelist at all.

Nothing in :func:`verify` reads the attribute section, so admitting ``acg`` is this list catching
up with the spec rather than a second verification path. What the aggregate form does add is one
check keripy does not make, in :func:`_aggregated`."""

_GUARDIAN_SAID = "EDJzXg34opr6-odFix6lpiccfHF7ksITHuIES_MQRH4b"
"""Sam Smith's Guardian at keripy 927c0cb8: a.ward the ward's AID, a.role (@9js7t84x)."""
_WARD_AUTHZ_SAID = "EEDcDtWJYUy5tCjobSl2SSb65qIvsIsAKF1NPecepNIF"
_COUNTY_SAID = "EHRFZBO-cwFJ68sAlW8WqanWDiWpAp0QQTQsQ6zlRkZy"
_AGE_PORTRAIT_SAID = "EPfW52_f_WIMEA9Qhb1WQcPnMXiRe-1FnIFlxqEqp_Bj"

_SEDI_PROFILE_PINS = {
    (_GUARDIAN_SAID, "0.1.0"): "SEDI_Guardian_ACDC_acm_message",
    (_WARD_AUTHZ_SAID, "1.0.0"): "SEDI_Ward_AuthZ",
    (_COUNTY_SAID, "2.0.0"): "SEDI_CountyPresentation",
    (_AGE_PORTRAIT_SAID, "4.0.0"): "SEDI_AgePortraitPresentation",
}
_RETIRED_SEDI_PROFILE_TYPES = frozenset({"SEDI_Ward_Core_ACDC_acm_message", "SEDI_Guardian"})
"""Profiles no longer reviewed: Bakobo's Ward Core gave way to Sam Smith's Core with its guardians
group (@4xtrpk5s), and Bakobo's Guardian 3.0.0 to Sam's own Guardian (@9js7t84x), so a credential
claiming either refuses rather than verifying unchecked."""
_SEDI_PROFILE_TYPES = frozenset(_SEDI_PROFILE_PINS.values()) | _RETIRED_SEDI_PROFILE_TYPES
"""Reviewed schema identities; a credentialType label alone cannot select a profile."""

_PRESENTATION_IDENTITY_EDGES = {
    _COUNTY_SAID: ("identity", "residence"),
    _AGE_PORTRAIT_SAID: ("identity",),
}
"""Identity sources whose a.rd must name the holder's presentation registry (@4t2zqly8)."""

_PRESENTATION_CLAIMS = {
    _COUNTY_SAID: ("residence", "county"),
    _AGE_PORTRAIT_SAID: ("age", "ageOver21"),
}
"""The holder's summary claim and the source edge that must disclose its counterpart."""


_SAM_AGE_SAID = "EPqXrwPT6b0_KghrrMuIdmuD68Aytv1XK6jU86EumgJV"
_SAM_CORE_SAID = "EN0JtdzBmFuTUzyJG9CXZhtdu-bW0V6L95bsVBzi-cY-"
"""Sam Smith's Core at keripy 927c0cb8, with its optional guardians edge group (@4xtrpk5s,
@9js7t84x)."""
_SAM_AGE_OPERATORS = frozenset(("E1E", "NI2I"))
"""The operators Sam's own Age vector carries; anything else could weaken or invert E1E."""
_GUARDIAN_MEMBERS = ("first", "second", "third", "fourth")
"""The guardian edges Sam's Core guardians group may hold."""
_SAM_RESIDENCE_SAID = "EH5hn7CbtDFxhS3IKioC8P-e4YyZoxqzhRpr4X_e32BD"
_SAME_SCHEMA_EDGES = {
    _SAM_CORE_SAID: ("utahAgent", "guardians"),
    _SAM_RESIDENCE_SAID: ("coreIdentity", "utahAgent"),
    _SAM_AGE_SAID: ("coreIdentity", "utahAgent"),
    _COUNTY_SAID: ("identity", "residence"),
    _AGE_PORTRAIT_SAID: ("identity", "age"),
    _GUARDIAN_SAID: ("utahAgent",),
    _WARD_AUTHZ_SAID: ("authority", "subject"),
}
"""Reviewed SEDI profile edges whose pin names the far node's own schema, not a constraint. A
label naming an edge group (Core's guardians) holds each of its member edges to the same rule."""


def _demand_sedi_age_binding(serder) -> None:
    """Refuse a Sam Smith Age that leaves its Core binding open (@3njsju7c).

    His schema types coreIdentity's far schema and operators as any string and list, and makes
    the message type optional, so the bindings Bakobo's own sedi-age pinned are checked here.
    """
    if serder.sad.get("s") != _SAM_AGE_SAID:
        return
    cause = None
    edges = serder.sad.get("e")
    edge = edges.get("coreIdentity") if isinstance(edges, Mapping) else None
    operators = edge.get("o") if isinstance(edge, Mapping) else None
    operators = (operators,) if isinstance(operators, str) else operators
    if serder.sad.get("t") != Ilks.acg:
        cause = "its message type is not acg"
    elif not isinstance(edges, Mapping):
        cause = "its edge section is not expanded, so its binding cannot be checked"
    elif not isinstance(edge, Mapping):
        cause = "it discloses no expanded coreIdentity edge"
    elif edge.get("s") != _SAM_CORE_SAID:
        cause = f"its coreIdentity edge names schema {edge.get('s')}, not SEDI Core"
    elif not isinstance(operators, (list, tuple)) or "E1E" not in operators:
        cause = "its coreIdentity edge does not carry the E1E operator"
    elif not set(operators) <= _SAM_AGE_OPERATORS:
        # An inverting operator such as NOT would turn a revoked Core into a valid edge (Codex).
        cause = f"its coreIdentity edge carries operators {sorted(operators)} beyond E1E and NI2I"
    if cause is not None:
        raise errors.SEDI_AGE_UNBOUND(said=serder.said, cause=cause)


def _far_schemas_named(serder, reached, table) -> None:
    """Refuse a reviewed SEDI profile edge that reaches a credential under another schema.

    The fork treats an edge's ``s`` as a constraint and never compares the far node's own ``s``,
    so a lookalike credential whose shape satisfies the pin would pass. Where Bakobo's reviewed
    profiles mean identity, the far node must be issued under the pinned schema (@2zf2zue9).
    """
    for node in (serder, *(table[said] for said in reached)):
        labels = _SAME_SCHEMA_EDGES.get(node.sad.get("s"), ())
        section = node.sad.get("e")
        for label in labels if isinstance(section, Mapping) else ():
            for edge in _member_edges(section.get(label)):
                _far_schema_named(node, label, edge, table)


def _member_edges(block):
    """The expanded edges a section label holds: the edge itself, or a group's members."""
    if not isinstance(block, Mapping):
        return ()  # withheld or absent: the fork and the profile checks name it
    if "n" in block:
        return (block,)
    return tuple(block[member] for member in _GUARDIAN_MEMBERS
                 if isinstance(block.get(member), Mapping))


def _far_schema_named(node, label, edge, table) -> None:
    """One edge of a reviewed profile must reach a far node issued under the schema it pins."""
    pinned, far = edge.get("s"), table.get(edge.get("n"))
    if isinstance(pinned, str) and far is not None and far.sad.get("s") != pinned:
        raise errors.EDGE_UNSATISFIED(
            said=node.said,
            cause=f"its {label} edge reaches {far.said}, issued under schema "
                  f"{far.sad.get('s')} rather than the {pinned} it pins")


_GUARDIANS_OPERATORS = frozenset(("AND", "OR"))


def _demand_sedi_guardians(serder) -> None:
    """Hold a Sam Smith Core's guardians group to guardianship (@4xtrpk5s, Codex on schema#16).

    His schema leaves the group optional and its operator and each member's far schema and
    operator free, so a member naming another schema would otherwise count as guardianship.
    """
    if serder.sad.get("s") != _SAM_CORE_SAID:
        return
    edges = serder.sad.get("e")
    group = edges.get("guardians") if isinstance(edges, Mapping) else None
    if group is None or isinstance(group, str):
        return  # absent, or withheld whole: the ward checks and the fork decide those
    cause = None
    if not isinstance(group, Mapping) or group.get("o") not in _GUARDIANS_OPERATORS:
        cause = "its operator is not AND or OR"
    else:
        for label, member in group.items():
            if label in ("d", "u", "o"):
                continue
            if label not in _GUARDIAN_MEMBERS:
                cause = f"it holds {label!r}, which is not one of first to fourth"
            elif not isinstance(member, Mapping):
                cause = f"its {label} edge is withheld, so it cannot be checked"
            elif member.get("s") != _GUARDIAN_SAID:
                cause = f"its {label} edge does not name the guardianship schema"
            elif member.get("o") != "NI2I":
                cause = f"its {label} edge's operator is not NI2I"
            if cause is not None:
                break
    if cause is not None:
        raise errors.SEDI_GUARDIANS_UNBOUND(said=serder.said, cause=cause)


def _demand_sedi_profile_pin(said, schemer) -> None:
    """Refuse a claimed SEDI profile unless its schema SAID and version were reviewed."""
    version = schemer.sed.get("version")
    pinned = _SEDI_PROFILE_PINS.get((said, version)) if isinstance(version, str) else None
    if pinned is not None:
        return
    declared = schemer.sed.get("credentialType")
    if isinstance(declared, str) and declared in _SEDI_PROFILE_TYPES:
        raise errors.UNSUPPORTED_SEDI_PROFILE(
            said=said, profile=declared, version=str(version))


@dataclass(frozen=True)
class Observation:
    """One consulted KEL's as-of: heti's own view, not anybody's assertion (@3t2th0fp)."""

    aid: str
    """Whose key history this observation is of."""

    age: float
    """Seconds since this KEL was last learned first-hand, measured on the lockbox's own clock at
    verdict time: from heti's own corroborated gather, or from the poll a watcher answered with,
    dated by the age the watcher signed plus heti's round trip (@58m9nwx0). ``0.0`` when a gather
    backing this verdict succeeded just now, and for the lockbox's own facets, whose KEL is its
    own store."""

    silent: tuple[str, ...]
    """Designated witnesses that were asked during that gather and contributed nothing — the
    omission caveat, carried as data the way ``Agreement.silent`` carries it (@oiuds2). What a
    silent witness might be withholding is exactly what heti cannot see, so it is named rather
    than smoothed over."""

    fresh: bool = False
    """Whether this verify learned the KEL first-hand just now: a gather that succeeded, or a
    watcher that answered within recency with its latest poll succeeded (@58m9nwx0). Only a fresh
    observation can refuse a superseded anchor permanently (@79mnwny6); from stored evidence the
    issuer may since have anchored again."""


@dataclass(frozen=True)
class WardAuthorizationEvidence:
    """Authenticated facts for the caller's ward-action policy; no decision is made here."""

    guardian: str
    ward_core: str
    ward: str
    role: str
    """The guardianship's a.role, as Sam Smith's Guardian discloses it (his vectors: parent).
    What a role may do is the caller's policy, never heti's (@9js7t84x)."""
    issued: str
    """The guardianship's issuedDate value: it holds from then (@9js7t84x)."""
    expires: str | None
    """Its expirationDate value, or None when it has none. heti compares neither date with any
    clock: whether an act falls inside them is the caller's policy, judged at the act's own time,
    so an archived act stays valid as of its positions (@5lt7thzh). A guardianship that withholds
    either date refuses instead (``e.proof.binding.ward-dates.f``, hostile pass on #43)."""
    routes: tuple[tuple[str, tuple[str, ...]], ...]


class _Head:
    def __repr__(self):
        return "HEAD"


HEAD = _Head()


class _AtAct:
    def __call__(self, *, said, near, entry):
        return entry

    def __repr__(self):
        return "AT_ACT"


class _Current:
    def __call__(self, *, said, near, entry):
        return HEAD

    def __repr__(self):
        return "CURRENT"


AT_ACT = _AtAct()
CURRENT = _Current()


@dataclass(frozen=True)
class LinkStanding:
    """One registry-backed link as judged at a recorded TEL event (@5lt7thzh).

    ``dt`` and the dates in ``subsequent`` are the issuer's own unverified claims. They are
    reported verbatim and never decide standing.
    """

    acdc: str
    registry: str
    sn: int
    said: str
    state: str | None
    dt: str
    subsequent: tuple[tuple[int, str, str | None, str | None, str], ...]
    """Each later presented event as ``(sn, said, target, state, dt)``. Every event is blinded,
    so ``target`` and ``state`` are always ``None``; the shape is kept so a caller reading it
    does not change with the retired public model (@52nmpc23)."""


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
    """The transaction state at the judged registry position — or ``"anchored"`` for the direct
    registry-less case, which has one state. Never ``"revoked"``: revoked is a refusal (F2)."""

    registry: str | None
    """The registry's SAID (its rip's ``d``), or ``None`` when the ACDC verified directly."""

    head_sn: int | None
    head_said: str | None
    """The judged TEL event's position, which is the presented head under ``CURRENT``;
    ``None`` for the direct case."""

    anchored_at: tuple[int, str]
    """The issuer-KEL ``(sn, said)`` couple carrying the decisive seal: the judged event's anchor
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

    unwalked_edges: str | None
    """The edge section as JSON, surfaced and never interpreted, or ``None`` where the credential
    carries no edges (@7glgxqpp).

    Named ``unwalked_edges`` rather than ``edges`` on purpose, because the name is the caveat and
    a caller who never reads this docstring still reads the attribute. **heti resolved no far
    node and applied no operator rule.** It did not fetch the credential this one points at, did
    not check that it exists, is unrevoked, or names the subject the operator claims, and did not
    look for a cycle. A credential whose edge names a forged or nonexistent far node verifies
    here exactly as one whose edge is sound — asserted rather than documented, by a row that
    presents an edge pointing nowhere and expects it to pass.

    Only ``E1E`` reaches this field. Every other operator, and every edge heti could not read,
    refuses (``EDGE_BEARING``), because they constrain the near ACDC's ISSUER — they assert
    delegated authority — and surfacing an unchecked claim of that is what heti's fail-closed
    line is about. Always ``None`` when far nodes were presented, because then the chain was
    walked (see ``walked``)."""

    walked: tuple[str, ...] | None = None
    """The far nodes heti verified and judged the edges against, in walk order, when the caller
    presented them (@7x58x34w); ``None`` when it did not, which is not the same as ``()``: an
    empty walk means the credential rests on nothing, ``None`` means nobody asked."""

    ward_authorization: WardAuthorizationEvidence | None = None
    """Guardian and AuthZ fields verified through a Ward AuthZ graph, or ``None`` for other
    credentials. The verifier's own policy maps a requested action to scope, route and capability
    and decides it against these facts; a graph verdict alone grants no action (@7fmmstlv)."""

    claims: Mapping[str, object] = field(default_factory=lambda: _ImmutableClaims({}),
                                         kw_only=True, compare=False, hash=False)
    """Only the top-level credential's disclosed, verified attribute values (@59m2mwe5).

    An expanded ``a`` maps its own labels to JSON values. An expanded aggregate ``A`` maps
    decimal wire indices to the disclosed blocks; withheld digest-only blocks are absent. A
    compact whole section leaves this mapping empty. Nested values are returned as copies so a
    caller cannot change a verdict after verification.
    """

    links: tuple[LinkStanding, ...] = ()
    """Registry-backed credentials judged, near first then far walk order. Each ``dt`` is the
    issuer's own unverified claim and never decides standing (@5lt7thzh)."""

    rule: object = CURRENT
    """The chain rule actually applied to each registry-backed link (@5lt7thzh)."""

    @property
    def as_of(self) -> Mapping[str, str]:
        """Event SAIDs at which the links stood, ready for a later judgment (@5lt7thzh)."""
        return MappingProxyType({link.acdc: link.said for link in self.links})


def _as_of_entries(as_of, rule):
    """Bound positions and check their types before parsing any presented artifact."""
    if as_of is not None and not isinstance(as_of, Mapping):
        raise TypeError("as_of must be a mapping or None")
    if as_of is not None and len(as_of) > FAR_LIMIT + 1:
        raise errors.TOO_MANY_AS_OF(count=len(as_of), limit=FAR_LIMIT + 1)
    entries = {} if as_of is None else dict(as_of)
    for said, position in entries.items():
        if not isinstance(said, str):
            raise TypeError("each as_of key must be a credential SAID string")
        _reject_time_addressing(position)
        if isinstance(position, bool):
            raise TypeError("an as_of position must be a sequence number or event SAID")
        if isinstance(position, int):
            if position < 0:
                raise ValueError("an as_of sequence number must be nonnegative")
            if position > _MAX_SN:
                raise ValueError("an as_of sequence number is larger than any TEL can reach")
        elif not isinstance(position, str):
            raise TypeError("an as_of position must be a sequence number or event SAID")
    chosen = rule if rule is not None else AT_ACT if as_of is not None else CURRENT
    if not callable(chosen):
        raise TypeError("rule must be callable")
    return entries, chosen


_MAX_SN = 2 ** 128 - 1
"""The largest sequence number CESR can carry (a 16-byte ``Seqner``); a position beyond it can
name no TEL event, and bounding it keeps an unbounded ``int`` out of every refusal's text."""


def _sn(event) -> int:
    """A presented TEL event's sequence number, or the coded refusal for one that is not hex.

    Positions are chosen before the fork vets the chain, so malformed evidence must be refused
    here by name rather than escape as a bare ``ValueError`` (hostile pass on bakobo/heti#42).
    """
    try:
        sn = int(event.sad["n"], 16)
    except (KeyError, TypeError, ValueError) as failure:
        raise errors.MALFORMED_REGISTRY(
            cause=f"a registry event's sequence number is not hex ({type(failure).__name__})",
        ) from failure
    if sn > _MAX_SN:
        # Presented bytes, so the same bound the caller's positions get (fix-diff review, ds).
        raise errors.MALFORMED_REGISTRY(
            cause="a registry event's sequence number is larger than CESR can carry")
    return sn


def _names_registry(serder) -> bool:
    """Whether a credential names its registry: an ``rd`` that is a non-empty string.

    An empty ``rd`` names nothing, and the fork treats it as a one-way binding, so it must not
    admit a sequence-number position any more than an absent one does (hostile pass on #42).
    """
    rd = serder.sad.get("rd")
    return isinstance(rd, str) and bool(rd)


def _positioned(said, near, chain, entries, rule, *, bound=True):
    """Choose a prefix of the presented TEL, and say whether it is the presented head; a missing
    event cannot become the head.

    ``bound`` says whether the credential names its registry (``rd``). A sequence number names a
    slot in some registry, so for a credential that does not say which, the presenter would pick
    the registry and with it the state; only an event SAID, which belongs to one registry, may
    position such a credential (security review of @5lt7thzh, finding 2).
    """
    rip, updates = chain
    events = (rip, *updates)
    head = max(_sn(event) for event in events)
    position = rule(said=said, near=near, entry=entries.get(said))
    if position is None:
        raise errors.AS_OF_MISSING(said=said)
    if position is HEAD:
        return updates, True
    if isinstance(position, bool):
        raise TypeError("a rule position must be HEAD, a sequence number, or an event SAID")
    if isinstance(position, int):
        if position < 0:
            raise ValueError("a rule sequence number must be nonnegative")
        if position > _MAX_SN:
            raise ValueError("a rule sequence number is larger than any TEL can reach")
        if not bound:
            raise errors.AS_OF_UNBOUND(said=said, position=position)
        if position > head:
            raise errors.AS_OF_BEYOND_EVIDENCE(position=position, said=said, head=head)
        return [event for event in updates if _sn(event) <= position], False
    if isinstance(position, str):
        _reject_time_addressing(position)
        match = next((event for event in events if event.said == position), None)
        if match is None:
            raise errors.AS_OF_BEYOND_EVIDENCE(position=position, said=said, head=head)
        return [event for event in updates
                if _sn(event) <= _sn(match)], False
    if isinstance(position, (date, datetime)):
        _reject_time_addressing(position)
    raise TypeError("a rule position must be HEAD, a sequence number, or an event SAID")


def _link(acdc, record, chain, *, database, fresh=False):
    """Report the vetted position and every presented event later in that TEL.

    The later events are reported only once the whole presented chain has vetted, so a
    ``subsequent`` entry is an event the issuer's KEL anchors, never bytes the presenter appended
    past the judged position. The tail is vetted as a chain and NOT bound to this credential, so
    a later event cannot overturn a judgment the selected prefix already bound (security review
    of @5lt7thzh, finding 1). Its events are blinded, so their target and state are not
    disclosed and are reported as ``None``. ``dt`` is read from the judged event itself, because
    the fork's record carries the stamp of the latest state-bearing event, which after blinded
    churn is an earlier one (finding 5).
    """
    rip, updates = chain
    events = {event.said: event for event in (rip, *updates)}
    later = sorted((event for event in updates if _sn(event) > record.sn),
                   key=lambda event: _sn(event))
    if later:
        try:
            regeventing.vet(rip, updates, db=database)
        except (kering.ValidationError, kering.InvalidValueError) as failure:
            raise _translated(failure, acdc, database=database, events=(rip, *updates),
                              fresh=fresh) from failure
    # A blinded event's target and state are not disclosed here, and no other kind remains.
    subsequent = tuple((_sn(event), event.said, None, None, event.sad["dt"]) for event in later)
    return LinkStanding(acdc=acdc.said, registry=record.regid, sn=record.sn, said=record.said,
                        state=record.state, dt=events[record.said].sad["dt"],
                        subsequent=subsequent)


async def verify(*, lockbox, acdc, tel, recency, timeout, far=None, blinders=None,
                 as_of=None, rule=None, strict_direct=True):
    """The body of :meth:`Lockbox.verify_acdc`, kept beside the types it returns."""
    _demand_strict_direct(strict_direct)
    entries, chosen = _as_of_entries(as_of, rule)
    lockbox._open_or_raise()
    if not isinstance(acdc, (bytes, bytearray)):
        raise TypeError(f"acdc must be bytes, not {type(acdc).__name__}")
    if tel is not None and not isinstance(tel, (bytes, bytearray)):
        raise TypeError(f"tel must be bytes or None, not {type(tel).__name__}")
    _demand_recency(recency)
    _demand_near_bounded(acdc, tel)
    presented = _presented(far)
    blinders = _disclosures(blinders)

    serder = _acdc(bytes(acdc))
    edges = _unwalked(serder) if presented is None else None
    schema = serder.sad["s"]
    schemer = lockbox._schema(schema)
    _fitted(schemer, serder)
    _demand_sedi_profile_pin(schema, schemer)
    _demand_sedi_age_binding(serder)
    _demand_sedi_guardians(serder)
    rules = _rules(serder)
    chain = _chain(bytes(tel)) if tel is not None else None
    prepared = _prepare_walk(lockbox, serder, presented)
    _reject_unneeded_as_of(entries, serder.said if chain is not None else None, prepared)

    issuer = serder.sad["i"]
    observation = await _observe(lockbox, issuer, recency, timeout)
    database = lockbox._hby.db
    couple = _direct_couple(database, serder, issuer, presented=chain is not None)

    if chain is None:
        if blinders is not None:
            raise errors.UNVERIFIED_BLIND(
                cause="a direct credential has no blinded registry head")
        couple = _direct(database, serder, schemer, issuer, couple, fresh=observation.fresh,
                         strict=strict_direct)
        walked, observed, ward, links = await _walked(lockbox, serder, prepared, observation,
                                                      recency=recency, timeout=timeout,
                                                      entries=entries, rule=chosen,
                                                      strict_direct=strict_direct)
        return AcdcVerdict(
            said=serder.said, schema=schema, state=ANCHORED, registry=None,
            head_sn=None, head_said=None, anchored_at=couple, binding=None,
            observed=observed, rules=rules, unwalked_edges=edges, walked=walked,
            ward_authorization=ward, claims=_verified_claims(serder, schemer),
            links=links, rule=chosen,
        )

    rip, _ = chain
    if couple is not None:
        raise errors.DIRECT_REGISTRY_CONFLICT(said=serder.said, regid=rip.said)
    judged, at_head = _positioned(serder.said, True, chain, entries, chosen,
                                  bound=_names_registry(serder))
    record = _vetted(rip, judged, database=database, acdc=serder,
                     fresh=observation.fresh, blinders=blinders)
    if record.state == REVOKED:  # a state neither issued nor revoked still passes: ~2lbg
        raise errors.ACDC_REVOKED(said=serder.said, regid=record.regid)
    if at_head:
        _demand_whole(database, issuer, serder, chain)
    walked, observed, ward, far_links = await _walked(lockbox, serder, prepared, observation,
                                                      recency=recency, timeout=timeout,
                                                      entries=entries, rule=chosen,
                                                      strict_direct=strict_direct)
    return AcdcVerdict(
        said=serder.said, schema=schema, state=record.state, registry=record.regid,
        head_sn=record.sn, head_said=record.said, anchored_at=record.anchors[-1],
        binding=record.binding, observed=observed, rules=rules,
        unwalked_edges=edges, walked=walked, ward_authorization=ward,
        claims=_verified_claims(serder, schemer),
        links=(_link(serder, record, chain, database=database,
                     fresh=observation.fresh), *far_links), rule=chosen,
    )


class _ImmutableClaims(Mapping):
    """An immutable top-level map whose nested reads are fresh plain JSON values."""

    __slots__ = ("_fields",)

    def __init__(self, fields):
        self._fields = MappingProxyType(copy.deepcopy(fields))

    def __getitem__(self, key):
        return copy.deepcopy(self._fields[key])

    def __iter__(self):
        return iter(self._fields)

    def __len__(self):
        return len(self._fields)


def _claim_shape(declared, value):
    """Find the expanded schema arm matching a disclosed object or array."""
    if not isinstance(declared, Mapping):
        return {}
    for choice in ("oneOf", "anyOf"):
        for arm in declared.get(choice, ()):
            found = _claim_shape(arm, value)
            if found:
                return found
    if isinstance(value, Mapping) and (declared.get("type") == "object"
                                       or declared.get("properties")):
        required = declared.get("required", ())
        if set(required) <= value.keys() and (declared.get("additionalProperties") is not False
                                              or value.keys() <= declared.get("properties", {}).keys()):
            return declared
    if isinstance(value, list) and declared.get("type") == "array":
        return declared
    return {}


def _claim_values(value, declared=None):
    """Copy disclosed JSON values without structural SAIDs at any declared depth."""
    if isinstance(value, Mapping):
        shape = _claim_shape(declared, value)
        properties = shape.get("properties", {})
        concealable = schemas._inner(shape)
        return {key: _claim_values(child, properties.get(key)) for key, child in value.items()
                if key != "d" and not (isinstance(child, str) and key in concealable)}
    if isinstance(value, list):
        shape = _claim_shape(declared, value)
        items = shape.get("items")
        prefix = shape.get("prefixItems", ())
        return [_claim_values(child, prefix[index] if index < len(prefix) else items)
                for index, child in enumerate(value)]
    return value


def _verified_claims(serder, schemer) -> Mapping[str, object]:
    """Read only disclosed fields after the caller has verified the credential."""
    attributes = serder.sad.get("a")
    if isinstance(attributes, Mapping):
        block = schemas._block(schemer.sed)
        return _ImmutableClaims(_claim_values(attributes, block))
    aggregate = serder.sad.get("A")
    if isinstance(aggregate, list):
        declared = schemer.sed.get("properties", {}).get("A")
        shape = _claim_shape(declared, aggregate)
        items = shape.get("items")
        prefix = shape.get("prefixItems", ())
        return _ImmutableClaims({"A": {str(index): _claim_values(
            block, prefix[index] if index < len(prefix) else items)
                                       for index, block in enumerate(aggregate)
                                       if index and isinstance(block, Mapping)}})
    return _ImmutableClaims({})


def _demand_near_bounded(acdc, tel) -> None:
    """The credential and its registry evidence, bounded before either is parsed (@7x58x34w)."""
    for part, value, limit in (("credential", acdc, ACDC_BYTES_LIMIT),
                               ("registry evidence", tel, TEL_BYTES_LIMIT)):
        if value is not None and len(value) > limit:
            raise errors.ACDC_OVERSIZE(part=part, size=len(value), limit=limit)


def _presented(far):
    """The far nodes as ``(acdc, tel, blinders)`` triples, bounded before any of them is read.

    Each arrives as an ``(acdc, tel)`` pair or an ``(acdc, tel, blinders)`` triple: a far node on
    a blinded registry needs its own disclosures, just as the near credential does (@2esspycr).
    The disclosures come back parsed, or ``None`` where none were given.
    """
    if far is None:
        return None
    if not isinstance(far, (list, tuple)):
        raise TypeError(f"far must be a list or tuple of (acdc, tel) pairs or (acdc, tel, "
                        f"blinders) triples, not {type(far).__name__}")
    if len(far) > FAR_LIMIT:
        raise errors.TOO_MANY_FAR_NODES(count=len(far), limit=FAR_LIMIT)
    for node in far:
        if (not isinstance(node, (list, tuple)) or len(node) not in (2, 3)
                or not isinstance(node[0], (bytes, bytearray))
                or not (node[1] is None or isinstance(node[1], (bytes, bytearray)))):
            raise TypeError("each far node is an (acdc, tel) pair or an (acdc, tel, blinders) "
                            "triple: the credential's bytes, its registry evidence as bytes or "
                            "None for a direct one, and optionally its disclosures")
    for index, (raw, evidence, *_) in enumerate(far):
        for part, value, limit in (("credential", raw, FAR_BYTES_LIMIT),
                                   ("registry evidence", evidence, TEL_BYTES_LIMIT)):
            if value is not None and len(value) > limit:
                raise errors.FAR_NODE_OVERSIZE(index=index, part=part, size=len(value),
                                               limit=limit)
    return [(bytes(raw), None if evidence is None else bytes(evidence),
             _disclosures(rest[0]) if rest else None)
            for raw, evidence, *rest in far]


def _prepare_walk(lockbox, serder, presented):
    """Discover reached far nodes before deciding any registry standing."""
    if presented is None:
        return None
    nodes = {}
    for raw, evidence, blinders in presented:
        far = _acdc(raw)
        far_schema = far.sad["s"]
        schemer = lockbox._schema(far_schema)
        _fitted(schemer, far)
        _demand_sedi_profile_pin(far_schema, schemer)
        _demand_sedi_age_binding(far)
        _demand_sedi_guardians(far)
        if far.said in nodes or far.said == serder.said:
            raise errors.FAR_NODE_UNNEEDED(said=serder.said, far=far.said,
                                           cause="it was presented twice")
        nodes[far.said] = (far, evidence, blinders)
    table = {said: far for said, (far, _, _) in nodes.items()}
    try:
        reached = edging.reach(serder, table)
    except edging.EdgeShapeError as failure:
        raise errors.EDGE_MALFORMED(said=serder.said, cause=str(failure)) from failure
    return nodes, table, reached


def _delegation(database, kevers):
    """DI2I's question, whether ``pre`` is ``delpre`` or delegated from it, answered by keripy's
    anchored climb over ``kevers``: the delegator's anchoring seal and DND at every hop, never
    the delegate's own ``di`` claim, which keripy accepts unanchored for a locally owned
    inception (@9l888c39). Returns the edging contract: "" for, a reason against, None pending."""
    return lambda pre, delpre: relating.delegationRefusal(kevers, database, pre, delpre)


def _reject_unneeded_as_of(entries, near, prepared):
    """Only links this verification actually judges may have supplied positions."""
    needed = {near} if near is not None else set()
    if prepared is not None:
        nodes, _, reached = prepared
        needed.update(said for said in reached if nodes[said][1] is not None)
    for said in entries:
        if said not in needed:
            raise errors.AS_OF_UNNEEDED(said=said)


async def _walked(lockbox, serder, prepared, observation, *, recency, timeout,
                  entries, rule, strict_direct=True):
    """Walk the chain through the presented far nodes, or do nothing when none were presented.

    Every far node an edge reaches is verified outright first — parsed, fitted to its own schema,
    its issuer's KEL observed within the same recency bound, and its registry evidence vetted by
    the fork at the position ``rule`` chooses (@5lt7thzh) or its direct seal found — and any
    failure there refuses with the far node's own error. Only then does the fork's
    ``edging.verifyEdges`` judge what the edges assert, and its verdict is translated into a
    named refusal or accepted (@7x58x34w).
    """
    if prepared is None:
        return None, (observation,), None, ()
    nodes, table, reached = prepared

    database = lockbox._hby.db
    observed, standings, links = [observation], {}, []
    aside, unseen = {}, {}  # far SAID, and issuer, -> the unresolved refusal set aside
    for said in reached:
        far, evidence, blinders = nodes[said]
        aid = far.sad["i"]
        try:
            if aid in unseen:
                raise unseen[aid]
            if aid not in {seen.aid for seen in observed}:
                try:
                    observed.append(await _observe(lockbox, aid, recency, timeout))
                except errors.BakoboError as failure:
                    unseen[aid] = failure
                    raise
            fresh = next(seen for seen in observed if seen.aid == aid).fresh
            standing, link = _standing(database, far, lockbox._schema(far.sad["s"]), evidence,
                                       blinders, entries=entries, rule=rule, fresh=fresh,
                                       strict_direct=strict_direct)
        except errors.BakoboError as failure:
            if not _unresolved(failure):
                raise
            aside[said] = failure
            standings[said] = chaining.unknown(f"far node {said} is not verified: {failure}",
                                               retryable=failure.retryable)
            continue
        standings[said] = standing
        if link is not None:
            links.append(link)
    for said, where in _concealed_defaults(serder, reached, table):
        standings[said] = chaining.reduceAnd([standings[said], chaining.unknown(
            f"far node {said} hides its issuee", retryable=False,
            cause=_IssueeConcealed(said, where))])
    if aside:
        _outranked(serder, reached, table, standings, aside, lockbox, unseen)
    _presentation_registry(lockbox, serder, table)
    ward = _ward_bindings(lockbox, serder, reached, table)

    verdict = _edges(serder, reached, table, standings, lockbox,
                     _delegation(database, database.kevers))
    _judged(serder, verdict)
    # After the fork's judgment, so a pin naming a schema heti does not hold keeps its own
    # refusal; before acceptance, so a lookalike far node never passes (@2zf2zue9).
    _far_schemas_named(serder, reached, table)

    unneeded = [said for said in nodes if said not in reached]
    if unneeded:
        raise errors.FAR_NODE_UNNEEDED(said=serder.said, far=unneeded[0],
                                       cause="no edge of it, or of any far node it rests on, "
                                             "reaches that credential")
    _presentation_claims(lockbox, serder, table)
    return reached, tuple(observed), ward, tuple(links)


def _ward_bindings(lockbox, serder, reached, table) -> WardAuthorizationEvidence | None:
    """Check SEDI ward equalities the edge operators do not express (@7fmmstlv, @4xtrpk5s).

    The ward's identity is Sam Smith's Core with a guardians edge group; each member reaches a
    guardianship that must name the Core's issuee as its ward.
    """
    for node in (serder, *(table[said] for said in reached)):
        if node.sad["s"] != _SAM_CORE_SAID:
            continue
        edge = node.sad.get("e")
        group = edge.get("guardians") if isinstance(edge, Mapping) else None
        for member in _member_edges(group):
            guardian = table.get(member.get("n"))
            if guardian is None:
                continue  # the fork names a missing far node
            attributes = guardian.sad.get("a")
            found = attributes.get("ward") if isinstance(attributes, Mapping) else None
            core_attrs = node.sad.get("a")
            expected = core_attrs.get("i") if isinstance(core_attrs, Mapping) else None
            if not isinstance(found, str) or not found or found != expected:
                raise errors.WARD_ISSUEE_MISMATCH(
                    core=node.said, found=found if found is not None else "no disclosed ward",
                    expected=expected if expected is not None else "no disclosed issuee")

    projection = None
    for node in (serder, *(table[said] for said in reached)):
        if node.sad["s"] != _WARD_AUTHZ_SAID:
            continue
        section = node.sad.get("e")
        authority = section.get("authority") if isinstance(section, Mapping) else None
        subject = section.get("subject") if isinstance(section, Mapping) else None
        if not isinstance(authority, Mapping) or not isinstance(subject, Mapping):
            continue  # the fork names a withheld or malformed edge
        core = table.get(subject.get("n"))
        if core is None:
            continue  # the fork names a missing far node
        core_edges = core.sad.get("e")
        if not isinstance(core_edges, Mapping):
            continue  # the fork names a withheld edge section
        # An absent group is a Core with no guardian at all, which authorizes no one. Sam's schema
        # offers no compact arm for the group, so it is never withheld on its own.
        linked = tuple(member.get("n") for member in _member_edges(core_edges.get("guardians")))
        named = authority.get("n")
        if named not in linked:
            raise errors.WARD_AUTHORITY_MISMATCH(
                authorization=node.said, named=named, core=core.said,
                linked=", ".join(str(said) for said in linked) or "no guardianship")
        if node is not serder:
            continue  # far evidence is checked, never projected as the root's action facts
        guardian = table.get(named)
        guardian_attrs = guardian.sad.get("a") if guardian is not None else None
        authz_attrs = node.sad.get("a")
        if not isinstance(guardian_attrs, Mapping) or not isinstance(authz_attrs, Mapping):
            continue  # the graph may verify, but no action facts were disclosed
        issued = _block_value(guardian_attrs.get("issuedDate"))
        dated = "expirationDate" not in guardian_attrs
        expires = None if dated else _block_value(guardian_attrs["expirationDate"])
        if issued is None or (not dated and expires is None):
            raise errors.WARD_GUARDIANSHIP_UNDATED(
                guardian=guardian.said,
                missing="its issuedDate" if issued is None else "its expirationDate")
        projection = WardAuthorizationEvidence(
            guardian=guardian.said, ward_core=core.said,
            ward=core.sad["a"]["i"], role=guardian_attrs["role"], issued=issued, expires=expires,
            routes=tuple((row["route"], tuple(row["caps"]))
                         for row in authz_attrs["authz"]["rc"]),
        )
    return projection


def _block_value(block) -> str | None:
    """A disclosed Sam Smith date block's value, or None when it is withheld as its SAID or is
    not an RFC 3339 date-time with an offset: a window no caller could judge is no window
    (hostile pass on #43)."""
    value = block.get("value") if isinstance(block, Mapping) else None
    if not isinstance(value, str) or not _RFC3339.fullmatch(value):
        return None
    try:
        datetime.fromisoformat(value)  # the shape is RFC 3339; the calendar must be real too
    except ValueError:
        return None
    return value


_RFC3339 = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,9})?(Z|[+-]\d{2}:\d{2})",
                      re.ASCII)
"""RFC 3339's date-time, offset required. ``fromisoformat`` alone is wider: it takes any
separator character in place of ``T`` and offsets with seconds (hostile pass on #43)."""


def _presentation_registry(lockbox, serder, table) -> None:
    """Bind a holder's presentation registry to each identity source it directly edges to."""
    profile = _PRESENTATION_IDENTITY_EDGES.get(serder.sad["s"])
    if profile is None:
        return
    try:
        targets = tuple(serder.sad["e"][label]["n"] for label in profile)
    except (KeyError, TypeError):
        # The fork will name a malformed or withheld edge. No identity source can be bound
        # until the presentation discloses that edge's target.
        return
    if any(target not in table for target in targets):
        # The fork reports the missing node by SAID; never turn it into a KeyError here.
        return
    expected = serder.sad["rd"]
    for target in targets:
        far = table[target]
        attributes = far.sad.get("a")
        found = attributes.get("rd") if isinstance(attributes, Mapping) else None
        if found != expected:
            raise errors.PRESENTATION_REGISTRY_MISMATCH(
                far=far.said, found=found if found is not None else "no registry",
                expected=expected)


def _presentation_claims(lockbox, serder, table) -> None:
    """Require a holder's summary to equal the value disclosed by its verified source edge."""
    profile = _PRESENTATION_CLAIMS.get(serder.sad["s"])
    if profile is None:
        return
    edge, field = profile
    attributes = serder.sad["a"]
    claim = attributes.get(field) if isinstance(attributes, Mapping) else None
    if claim is None:
        raise errors.EDGE_UNSATISFIED(
            said=serder.said, cause=f"the presentation has no disclosed a.{field} claim")

    # The edge has already been judged valid, so its target is a verified far node.
    source = table[serder.sad["e"][edge]["n"]]
    if field == "county":
        block = source.sad["a"]["county"]
        counterpart = block.get("value") if isinstance(block, Mapping) else None
    else:
        # Sam Smith's Age (keripy 9a8b7aa7 and 80f77b73, @9jr6c2s9) names its block over21; the
        # presentation's own summary keeps the name ageOver21.
        counterparts = [block["over21"] for block in source.sad["A"]
                        if isinstance(block, Mapping) and "over21" in block]
        counterpart = counterparts[0] if len(counterparts) == 1 else None
    if counterpart is None:
        raise errors.EDGE_UNSATISFIED(
            said=serder.said,
            cause=f"a.{field} has no disclosed counterpart in source {source.said}")
    if counterpart != claim:
        raise errors.EDGE_UNSATISFIED(
            said=serder.said,
            cause=f"a.{field} disagrees with the disclosed value in source {source.said}")


def _standing(database, far, schemer, evidence, blinders, *, entries, rule, fresh,
              strict_direct):
    """A far node's own standing, as the fork's lattice reads it: a direct seal, or its registry.

    A far node heti cannot verify at all refuses here, with the code the near credential would
    raise, and so does one whose registry verifies but establishes no standing. Only issued
    and revoked enter the lattice, so an ``OR`` over a revoked and an issued far node is still
    carried by the issued one, and nothing unverified is ever outvoted (@7x58x34w). The registry
    is judged exactly as the near credential's is, through its own disclosures, so a blinded far
    node reads its state through any churn (@2esspycr).
    """
    issuer = far.sad["i"]
    couple = _direct_couple(database, far, issuer, presented=evidence is not None)
    if evidence is None:
        _direct(database, far, schemer, issuer, couple, fresh=fresh, strict=strict_direct)
        return chaining.valid(f"{far.said} is sealed directly in its issuer's KEL"), None
    chain = _chain(evidence)
    rip, updates = chain
    if couple is not None:
        raise errors.DIRECT_REGISTRY_CONFLICT(said=far.said, regid=rip.said)
    judged, at_head = _positioned(far.said, False, chain, entries, rule,
                                  bound=_names_registry(far))
    record = _vetted(rip, judged, database=database, acdc=far, fresh=fresh, blinders=blinders)
    if at_head and record.state != REVOKED:
        _demand_whole(database, issuer, far, chain)
    if record.state == REVOKED:
        verdict = chaining.invalid(f"registry {record.regid} says {far.said} is revoked",
                                   cause=record)
    elif record.state in edging.AcceptedStates:
        verdict = chaining.valid(f"registry {record.regid} says {far.said} is "
                                 f"{record.state!r}", cause=record)
    else:
        # A state neither issued nor revoked is not a truth value an OR may outvote: the far
        # node has not verified, so it refuses here.
        raise errors.FAR_NODE_INDETERMINATE(
            far=far.said, regid=record.regid,
            cause=f"its registry says {record.state!r}, which is neither good standing nor "
                  f"revoked")
    return verdict, _link(far, record, chain, database=database, fresh=fresh)


def _reduce_or(verdicts):
    """sedi-1's OR: valid when any member is, else invalid when any member failed, and only
    then undecided. The fork's Kleene OR lets an undecided member outrank a failed one, and
    failure-precedence says a failure outranks what cannot be evaluated (@48sfwh2p)."""
    failed = [verdict for verdict in verdicts if verdict.verdict == chaining.Verdicts.invalid]
    if failed and not any(verdict.verdict == chaining.Verdicts.valid for verdict in verdicts):
        return chaining.reduceOr(failed)
    return chaining.reduceOr(verdicts)


_REDUCERS = dict(chaining.MAryReducers, OR=_reduce_or)
"""The m-ary table heti reduces edge groups under: the fork's AND, sedi-1's OR."""


_IssueeConcealed = namedtuple("_IssueeConcealed", "said where")
"""The cause on a far node whose issuee a default operator needed and the bytes conceal."""


class _Unseen(Exception):
    """A DI2I's climb reached an identifier whose key state was set aside."""


class _SetAside:
    """Key state as the delegation climb reads it, except that an identifier whose KEL was set
    aside is not an answer of any kind: reading it raises, so the walker makes the edge
    undecided rather than letting the climb call it pending or, worse, not delegated
    (@48sfwh2p). Only ``in`` and ``[]``, which is all the climb uses and both of which keripy's
    statedict reads through to the database on."""

    def __init__(self, kevers, unseen):
        self._kevers, self._unseen = kevers, unseen

    def _check(self, aid):
        if aid in self._unseen:
            raise _Unseen(aid)

    def __contains__(self, aid):
        self._check(aid)
        return aid in self._kevers

    def __getitem__(self, aid):
        self._check(aid)
        return self._kevers[aid]


class _Walker(edging._Walker):
    """The fork's walker, but a DI2I that needs the delegation of an issuer whose key state was
    set aside is undecided rather than failed: answering "not delegated" from missing evidence
    would manufacture a failure, and an undecided relation is what the lattice can combine. And
    an undecided edge still has its schema pins judged, since the fork reads them only after a
    decided relation and a failing pin is a failure all the same (@48sfwh2p, tick 4wjx)."""

    def leaf(self, edge, *, near, pins):
        verdict = super().leaf(edge, near=near, pins=pins)
        far = self.nodes.get(edge["n"])
        if verdict.verdict != chaining.Verdicts.unknown or far is None:
            return verdict
        # One pin at a time: the fork's pinned() stops at the first it cannot resolve, and a
        # pin heti cannot resolve is unresolved, which must not hide a later one that fails.
        for pin in pins + ((edge["s"],) if "s" in edge else ()):
            try:
                pinned = self.pinned([edging._pin(pin)], far=far)
            except errors.BakoboError:
                continue
            if pinned is not None and pinned.verdict == chaining.Verdicts.invalid:
                return pinned
        return verdict

    def relation(self, ops, dop, *, near, far):
        try:
            return super().relation(ops, dop, near=near, far=far)
        except _Unseen as unseen:
            return chaining.unknown(f"{dop} edge to node {far.said} turns on the key state of "
                                    f"{unseen.args[0]}, which is not verified",
                                    retryable=True)


_UNRESOLVED = ("e.input.missing.", "e.feature.unsupported.")


def _unresolved(failure) -> bool:
    """Whether a refusal says something could not be evaluated, rather than that it failed: it
    may clear on retry, or it names missing input or a rule heti does not evaluate."""
    return failure.retryable or failure.code.startswith(_UNRESOLVED)


def _concealed_issuee(sad) -> str | None:
    """Where an ACDC's bytes conceal the position its issuee would be named in, or None.

    ``iseaid`` reads None both for a credential that names nobody and for one whose issuee
    position travels as a SAID, so every reader that turns on the difference asks here first:
    admit's presenter-binding (@2zj4n54h) and the default edge operator (@48sfwh2p).
    """
    if isinstance(sad.get("a"), str):
        return "attribute section"
    aggregate = sad.get("A")
    if isinstance(aggregate, str):
        return "aggregate section"
    if isinstance(aggregate, list) and len(aggregate) > 1 and not isinstance(aggregate[1], Mapping):
        return "aggregate's issuee block (element 1)"
    return None


def _defaulted(section):
    """Yield the far-node SAID of every edge in a section whose operator the default decides:
    none of I2I, NI2I, DI2I or E1E, and nothing the fork refuses to read before choosing.
    Shapes are the fork's to refuse, so anything unreadable is passed over here."""
    groups = [block for block in (section if isinstance(section, list) else [section])
              if isinstance(block, Mapping)]
    while groups:
        group = groups.pop()
        if "n" not in group:
            groups.extend(member for label, member in group.items()
                          if label not in edging.EdgeSectionLabels and isinstance(member, Mapping))
            continue
        op = group.get("o")
        ops = [] if op is None else [op] if isinstance(op, str) else op
        if (isinstance(ops, list) and all(isinstance(cand, str) and cand in edging.UnaryOps
                                          for cand in ops)
                and not any(cand in edging.DefaultSuppressingOps for cand in ops)):
            yield group["n"]


def _concealed_defaults(serder, reached, table):
    """Each reached far node a default operator reads the issuee of, where its bytes hide it."""
    found = {}
    for node in (serder, *(table[said] for said in reached)):
        for said in _defaulted(node.sad.get("e")):
            where = _concealed_issuee(table[said].sad) if said in table else None
            if where is not None:
                found[said] = where
    return found.items()


def _edges(serder, reached, table, standings, lockbox, delegation):
    """The verdict over the edges: the fork's walker (``edging.verifyEdges`` minus its key
    check, which ``table`` keyed by SAID already satisfies), under heti's reducer table."""
    walker = _Walker(nodes={said: table[said] for said in reached},
                     standing=lambda far: standings[far.said],
                     schemas=lambda said: lockbox._schema(said),
                     delegation=delegation, reducers=_REDUCERS)
    try:
        return walker.section(serder)
    except edging.EdgeShapeError as failure:
        raise errors.EDGE_MALFORMED(said=serder.said, cause=str(failure)) from failure


def _outranked(serder, reached, table, standings, aside, lockbox, unseen) -> None:
    """Refuse with what the edges decide when a far node was set aside: a failure the lattice
    reaches with that node unknown outranks it (sedi-1 failure-precedence, @48sfwh2p), and
    otherwise the set-aside refusal stands, so nothing unverified is outvoted (@7x58x34w).
    A DI2I that needs the delegation of an issuer set aside is undecided, never failed.
    """
    database = lockbox._hby.db
    verdict = _edges(serder, reached, table, standings, lockbox,
                     _delegation(database, _SetAside(database.kevers, unseen)))
    if verdict.verdict == chaining.Verdicts.invalid:
        _judged(serder, verdict)
    raise next(iter(aside.values()))


def _judged(serder, verdict) -> None:
    """Accept a valid section verdict, or refuse by what decided it."""
    if verdict.verdict == chaining.Verdicts.valid:
        return
    if verdict.verdict == chaining.Verdicts.invalid:
        revoked = [cause for cause in verdict.causes
                   if isinstance(cause, regeventing.RegStateRecord) and cause.state == REVOKED]
        if revoked:
            raise errors.FAR_NODE_REVOKED(said=serder.said, far=revoked[0].acdc,
                                          regid=revoked[0].regid)
        raise errors.EDGE_UNSATISFIED(said=serder.said, cause=verdict.reason)
    missing = [cause.said for cause in verdict.causes
               if isinstance(cause, edging.FarNodeAbsent)]
    if missing:
        raise errors.FAR_NODE_MISSING(said=serder.said, missing=", ".join(missing))
    concealed = [cause for cause in verdict.causes if isinstance(cause, _IssueeConcealed)]
    if concealed:
        raise errors.FAR_ISSUEE_UNDISCLOSED(said=serder.said, far=concealed[0].said,
                                            where=concealed[0].where)
    # Only while the verdict is retryable: beside an operator nobody evaluates, a pending
    # delegation is part of an unknown no seal can settle (heti#72's hostile pass).
    if verdict.retryable and any(isinstance(cause, edging.DelegationPending)
                                 for cause in verdict.causes):
        raise errors.DELEGATION_PENDING(said=serder.said, cause=verdict.reason)
    raise errors.EDGE_UNDECIDABLE(said=serder.said, cause=verdict.reason)


def read_acdc(*, raw: bytes) -> dict:
    """The body of one ACDC, as a plain mapping the caller owns (@4z85jxhl).

    The same parse every verify starts with, so it refuses what they refuse, with
    :data:`errors.NOT_AN_ACDC`: bytes that are not one ACDC, bytes trailing it, a message whose
    ilk is not an ACDC's, and a credential that does not name its schema by SAID. It reads; it
    does not verify. Nothing here checks a signature, an anchor or a registry, so the body is what
    the bytes claim and no more — a caller that needs the claim to be true asks
    :meth:`Lockbox.verify_acdc`. Each call parses afresh, so the mapping is the caller's to change.

    Bytes over :data:`ACDC_BYTES_LIMIT` are refused with :data:`errors.ACDC_OVERSIZE` before
    anything is parsed, as every verify bounds them, since this is a door untrusted bytes reach.
    """
    if not isinstance(raw, (bytes, bytearray)):
        raise TypeError(f"raw is the credential's bytes, not {type(raw).__name__}")
    # A view measures the real buffer, which a subclass's __len__ or __bytes__ cannot misstate,
    # and while it is held a bytearray cannot be resized, so what was bounded is what is copied.
    # Bounded before the copy, so an oversized bytearray is never doubled.
    with memoryview(raw) as view:
        _demand_near_bounded(view, None)
        copied = bytes(view)
    body = _acdc(copied).sad
    if not _whole_said(body["s"]):
        raise errors.NOT_AN_ACDC(cause="the ACDC does not name its schema by SAID")
    return body


def _whole_said(value: str) -> bool:
    """Whether ``value`` is one qb64 digest and nothing after it."""
    try:
        return Diger(qb64=value).qb64 == value
    except (kering.KeriError, ValueError):
        return False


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
    _aggregated(serder)
    # No issuer check: SerderACDC's own verification refuses an ACDC whose `i` is absent or
    # malformed before it ever parses (measured 2026-08-15), so a branch here would be dead.
    named = serder.sad.get("s")
    if not isinstance(named, str) or not named:
        raise errors.NOT_AN_ACDC(
            cause="the ACDC does not name its schema by SAID — heti's schema section is "
                  "identifier-only",
        )
    return serder


def _said_blocks(serder) -> None:
    """Check stated section and disclosed block SAIDs in the artifact's own encoding."""
    def mismatch(path, declared, derived):
        if path.startswith("r"):
            raise errors.MISSAIDED_RULES(declared=str(declared), derived=derived)
        if path.startswith("e"):
            raise errors.MISFIT_ACDC(said=serder.sad["s"],
                                    cause=f"the edge block at {path} carries {declared} "
                                          f"but derives {derived}")
        raise errors.MISSAIDED_ATTRIBUTES(path=path, declared=str(declared),
                                          derived=derived)

    def check(value, path):
        if isinstance(value, Mapping):
            if "d" in value:
                derived = Compactor(mad=copy.deepcopy(value), makify=True, kind=serder.kind)
                derived.compact()
                if value["d"] != derived.said:
                    mismatch(path, value["d"], derived.said)
            for name, child in value.items():
                check(child, f"{path}/{name}")
        elif isinstance(value, list):
            for index, child in enumerate(value):
                check(child, f"{path}/{index}")

    for section in ("a", "e", "r"):
        if section in serder.sad:
            check(serder.sad[section], section)
    aggregate = serder.sad.get("A")
    if isinstance(aggregate, list):
        for index, block in enumerate(aggregate[1:], start=1):
            if isinstance(block, Mapping):
                if "d" in block:
                    derived = Mapper(mad=copy.deepcopy(block), makify=True, saidive=True,
                                     kind=serder.kind).said
                    if block["d"] != derived:
                        mismatch(f"A/{index}", block["d"], derived)
                for name, child in block.items():
                    check(child, f"A/{index}/{name}")


def _fitted(schemer, serder) -> None:
    """Validate the ACDC against the schema it names, whatever kind it arrived in.

    ``Schemer.verify`` reads JSON, so a non-JSON kind is re-serialized from the parsed field
    map — the same fields the SAID committed to, checked by the same checker (@2ce9tr0y).
    """
    raw = serder.raw if serder.kind == kering.Kinds.json else json.dumps(serder.sad).encode()
    fitness.fit(schemer, raw, misfit=errors.MISFIT_ACDC)
    _said_blocks(serder)


def _aggregated(serder) -> None:
    """An aggregate must derive the identifier it presents itself under (~26iw).

    **heti makes this check because keripy does not, measured rather than assumed.** An expanded
    aggregate whose zeroth element — the AGID — has been altered parses cleanly, keeps the altered
    value in ``sad["A"][0]``, and carries a SAID byte-identical to the honest credential's. That
    is not a defect in the SAID: an ACDC's SAID is computed over its most compact form, where the
    aggregate section *is* the agid recomputed from the blocks, so the label a disclosure presents
    is simply not covered by it. keripy enforces the other direction for a disclosed block's
    content: changing a value breaks the round-trip in ``SerderACDC._verify``. It does not
    compare a block's stated ``d`` with the digest it derives; ``_said_blocks`` checks that label.

    Only the disclosed form is checkable and only it needs checking. A compact aggregate is the
    agid as a bare string, with no blocks to re-derive it from, and keripy already refuses a
    compact form whose agid disagrees with the ACDC's SAID.
    """
    section = serder.sad.get("A")
    if not isinstance(section, list) or not section:
        return  # compact, empty, or an attribute-bearing ACDC: nothing disclosed to re-derive
    declared = section[0]
    # No guard around the aggregation, for the reason the missing issuer check above has: the
    # parse already ran ``Aggor`` over this same list, with this same kind, inside ``_compute``,
    # and raised if it would not aggregate — so an element list that reaches here is one keripy
    # has aggregated once already, and a branch for the failure would be dead. Measured
    # 2026-08-28: a malformed aggregate section is refused before this function is entered.
    # The deep copy is because ``makify`` fills the agid slot in the list it is handed, and this
    # one belongs to the caller's parsed ACDC.
    derived = Aggor(ael=copy.deepcopy(section), makify=True, kind=serder.kind).agid
    if derived != declared:
        raise errors.MISAGGREGATED(said=serder.said, declared=str(declared), derived=derived)


_RESERVED = ("d", "u")
"""The edge section's own members: its SAID and its nonce, both strings on anything well-formed.

Everything else in the section is an edge. heti and keripy do not agree on this set — keripy's
walker skips ``d`` and ``o`` — so membership here decides only what heti declines to read as an
edge, and each member's SHAPE is asserted rather than assumed, because the disagreement is
exploitable in exactly one direction: a ``u`` heti skips is a ``u`` keripy reads.
"""

_SURFACED_OP = "E1E"
_SURFACED_PAIRS = (["E1E", "NI2I"], ["NI2I", "E1E"])
"""Sam Smith's Age operator pair, surfaced as E1E is: its one delegative operator, NI2I, asserts
no authority, so there is no latest-wins resolution to reimplement (@7us89sk5)."""
"""The one edge operator heti will accept without walking the chain (@7glgxqpp).

keripy declares ``UnaryOps = ('I2I', 'NI2I', 'DI2I', 'E1E', 'NOT')`` and a ``DelegativeOps``
subset of ``('I2I', 'NI2I', 'DI2I')`` — "each constrains the near ACDC's issuer relative to the
far node's issuee" (vdr/verifying.py:41, :47). Every member of that subset asserts something
about AUTHORITY, and heti has checked none of it, so every member refuses. ``E1E`` constrains
the issuee instead, which is why it is the one that can be surfaced honestly; ``NOT`` is a
logical combinator heti does not evaluate. The set is the fork's classification and not heti's
reading of it: deciding that ``NI2I`` "asserts nothing" would be heti holding a second opinion
about the fork's own grouping, which @4zqk7d rules out.
"""


def _unwalked(serder) -> str | None:
    """The edge section heti will surface, or a refusal naming why it will not (@7glgxqpp).

    Not a chain check. heti resolves no far node and applies no operator rule here; what this
    decides is only whether the section can be handed to a caller as text without heti appearing
    to have judged it. It runs only when the caller presented no far nodes: with ``far=`` the
    chain is walked instead (@7x58x34w).

    Present-and-non-empty, never merely present. A fixed-field ACDC (``act``, ``acg``) requires
    every field, so an edge-FREE credential in those forms still carries ``e`` as an empty map —
    the spec spells emptiness that way (spec-body.md:3018) — and asking whether the key exists
    refused every ``act`` and every ``acg`` on a section that says nothing (@4czy0v2y).

    Everything opaque refuses, because an operator heti cannot read is not an operator heti has
    checked: a section compacted to its SAID, an edge withheld as its SAID inside an expanded
    section, an edge declaring no operator, and a list-valued ``o``, which keripy resolves
    latest-wins among the delegative ops and heti would have to reimplement that rule to answer. The one list surfaced is
    Sam Smith's E1E-with-NI2I pair, whose only delegative op asserts nothing (@7us89sk5).
    """
    section = serder.sad.get("e")
    if not section:
        return None
    if not isinstance(section, Mapping):
        raise errors.EDGE_BEARING(
            said=serder.said,
            cause="the edge section arrived compacted to a SAID, so heti cannot read what its "
                  "edges assert",
        )
    for name, edge in section.items():
        if name in _RESERVED:
            # Skipped by SHAPE, never by name alone. keripy's own edge walker skips `d` and `o`
            # and treats every other member as an edge, reading `node["n"]` from it
            # (vdr/verifying.py) — so a `u` holding an edge-shaped map is one heti would wave
            # through while keripy reads a delegative operator out of the same bytes. A
            # name-based skip with no type assertion is a sanctuary for exactly the edge this
            # function exists to refuse. Found by the adversarial panel, 2026-09-15.
            if isinstance(edge, str):
                continue
            raise errors.EDGE_BEARING(
                said=serder.said,
                cause=f"the reserved member {name!r} is a string on every well-formed edge "
                      "section, and this one holds a "
                      f"{type(edge).__name__} — which keripy's own walker would read as an edge",
            )
        if not isinstance(edge, Mapping):
            raise errors.EDGE_BEARING(
                said=serder.said,
                cause=f"the edge {name!r} arrived withheld as a SAID, so heti cannot read what "
                      "it asserts",
            )
        operator = edge.get("o")
        # Compared as whole sequences, never sorted: a list mixing types would raise (Codex).
        surfaced = operator == _SURFACED_OP or operator in _SURFACED_PAIRS
        if not surfaced:
            raise errors.EDGE_BEARING(
                said=serder.said,
                cause=f"the edge {name!r} declares the operator {operator!r}, and heti surfaces "
                      f"only {_SURFACED_OP}",
            )
    return json.dumps(section)


def _rules(serder) -> str | None:
    """The rules section as text: surfaced, never interpreted (@3pszqp).

    SAID verification costs nothing here because the parse already paid it: a tampered expanded
    section fails the ACDC's own most-compact SAID check (measured 2026-08-15), so text that
    reaches this function is exactly what the credential's SAID committed to.
    """
    section = serder.sad.get("r")
    if not section:
        return None  # absent, or present and empty: a fixed-field ACDC always carries the key
    return section if isinstance(section, str) else json.dumps(section)


def _chain(pinned: bytes):
    """The presented registry events: the inception and its updates, parsed and nothing more.

    Structure only — every judgment about the chain belongs to ``vet()``. A second rip among
    the updates, a wrong prior, a gap: all of that is the core's to refuse, not this parser's.

    The one exception is ``upd``, refused here by name (@52nmpc23). Upstream keripy refuses it
    too, but the fork heti pins still accepts it, and asking here keeps the verdict the same on
    either keripy.
    """
    body = pinned[len(_GENUS):] if pinned.startswith(_GENUS) else pinned
    events, rest = [], body
    while rest:  # re-slicing the remainder per event is quadratic in event count: ~2uyl
        try:
            serder = serdering.SerderACDC(raw=rest)
        except Exception as failure:
            raise errors.MALFORMED_REGISTRY(
                cause=f"the registry evidence does not parse as ACDC events "
                      f"({type(failure).__name__})",
            ) from failure
        if serder.ilk == Ilks.upd:
            raise errors.MALFORMED_REGISTRY(
                cause=f"registry event {serder.said} is an upd, the public-state update heti "
                      f"retired and keripy deprecated; only rip and bup are accepted",
            )
        events.append(serder)
        rest = rest[serder.size:]
    inceptions = [serder for serder in events if serder.ilk == Ilks.rip]
    if not inceptions:
        raise errors.MALFORMED_REGISTRY(
            cause="no registry inception among the presented events",
        )
    return inceptions[0], [serder for serder in events if serder is not inceptions[0]]


_PLANNED: ContextVar = ContextVar("heti_key_state_plan", default=None)
"""A plan that overrides the lockbox's policy for the verifies under it. Only the offline admit
sets it, to :class:`~.keystate.UseHeld` alone, because offline nothing may be asked (@4y3slxc2)."""


async def _observe(lockbox, aid: str, recency, timeout) -> Observation:
    """Learn ``aid``'s key state as the lockbox's key-state policy plans, bounded by ``recency``.

    The policy chooses where to look and heti does the looking (@58m9nwx0): each step either
    yields an observation within recency or ends, and how it ends decides whether the plan goes
    on. A step that cannot help with this identifier, or fails in a way more asking may clear,
    passes to the next; a plan that runs out raises the last refusal. A failure that no other
    source can clear, duplicity or a forged watcher answer above all, surfaces unchanged, because
    trying another source past it, or dressing it as staleness, would fail open. The instants are
    heti's own: a caller-asserted observation time is provenance, never a claim (@3t2th0fp).
    """
    if aid in lockbox._hby.habs:
        return Observation(aid=aid, age=0.0, silent=(), fresh=True)
    planned = _PLANNED.get()
    steps = keystate.checked(lockbox._key_state.plan(aid=aid) if planned is None else planned)
    from .lockbox import OOBI_FIELD

    if not lockbox._contacts.get(aid, OOBI_FIELD):
        raise errors.MISSING_KEL(aid=aid)
    last = None
    for step in steps:
        try:
            return await _step(lockbox, step, aid, recency, timeout, last)
        except errors.BakoboError as failure:
            if not (failure.retryable or failure.code == UNWATCHED.code):
                raise
            last = failure
    raise last


async def _step(lockbox, step, aid, recency, timeout, last) -> Observation:
    """One step of a plan: an observation within ``recency``, or a refusal saying why not."""
    if isinstance(step, keystate.AskWitnesses):
        await lockbox._resolve_other(aid=aid, timeout=10.0 if timeout is None else timeout)
        return Observation(aid=aid, age=0.0, silent=lockbox._silence.get(aid, ()), fresh=True)
    if isinstance(step, keystate.AskWatcher):
        segment = await _read_watcher(step.watcher, aid, 10.0 if timeout is None else timeout)
        received = lockbox._now()
        if segment.age > recency:
            # Refused, so it must not change what the lockbox holds: absorbed, its events would
            # be dated by some other observation's instant when a later step falls back to them.
            # A fork it proves is still a fork, so it is checked against what is held in a
            # scratch replay that does not outlive this check (hostile passes on heti#57).
            lockbox._refuse_if_forked(aid, segment)
            _within(aid, segment.age, recency)
        vouches = lockbox._take_watched(aid, segment, received=received)
        # The age of what is now held, judged after replay so the time it took counts too. An
        # answer that ended before the held head leaves that head its own, older instant.
        instant = lockbox._observed.get(aid)
        if instant is None:
            # A head held from before this process, which nothing here has dated.
            raise errors.STALE_OBSERVATION(aid=aid, age="unknown", recency=recency)
        age = lockbox._now() - instant
        _within(aid, age, recency)
        # Fresh enough to refuse permanently only when this answer reached the held head and the
        # watcher's latest attempt succeeded: an attempt newer than the success means a poll has
        # failed since (@79mnwny6 redrawn).
        return Observation(aid=aid, age=age, silent=(),
                           fresh=vouches and segment.attempt_age >= segment.age)
    instant = lockbox._observed.get(aid)
    if instant is None:
        # Nothing held was ever dated, so there is nothing to judge: the step before says why.
        raise last if last is not None else errors.MISSING_KEL(aid=aid)
    age = lockbox._now() - instant
    try:
        _within(aid, age, recency)
    except errors.BakoboError as stale:
        if last is not None:
            raise stale from last
        raise
    return Observation(aid=aid, age=age, silent=lockbox._silence.get(aid, ()))


async def _read_watcher(watcher, aid, limit):
    """One watcher's answer within ``limit`` seconds of asking, or WATCHER_TIMEOUT.

    The deadline bounds the whole read, not each socket operation, and it is kept even against a
    watcher that swallows its cancellation: ``asyncio.wait`` returns at the deadline without
    waiting for the cancelled read to finish, where ``wait_for`` would wait for it and could then
    hand back the answer it produced late (hostile passes on heti#57).
    """
    task = asyncio.ensure_future(watcher.key_state(aid=aid))
    try:
        done, _ = await asyncio.wait({task}, timeout=limit)
    finally:
        if not task.done():
            # At the deadline, or because the verify itself was cancelled: either way the read
            # is nobody's now, so it is cancelled rather than left running.
            task.cancel()
        # Whatever it ended or ends with is retrieved, so a read that failed in the same pass as
        # the verify's cancellation is never reported as an exception that went unread.
        task.add_done_callback(lambda read: read.cancelled() or read.exception())
    if not done:
        raise WATCHER_TIMEOUT(source=watcher.aid, timeout=limit)
    return task.result()


def _within(aid, age, recency) -> None:
    if age > recency:
        raise errors.STALE_OBSERVATION(aid=aid, age=round(age, 3), recency=recency)


def _direct_couple(database, serder, issuer: str, *, presented: bool):
    """Where the issuer's KEL seals the ACDC's own SAID, through the fork's ``vetAnchor``.

    This is the direct-versus-indirect discrimination input (@89kk7cft): a seal found while
    registry evidence was also presented is the F10 conflict, decided by the caller above. A
    seal found only in somebody *else's* KEL is an endorsement — for the direct path that is
    the refusal ``vetAnchor`` names; alongside presented registry evidence it is merely a third
    party's noise, and proves and poisons nothing.
    """
    try:
        return regeventing.vetAnchor(serder, db=database, issuer=issuer, told=(serder.said,))
    except kering.MissingAnchorError:
        return None
    except kering.MisanchorError as failure:
        if presented:
            return None
        raise errors.MISANCHORED(cause=str(failure)) from failure


def _direct(database, serder, schemer, issuer, couple, *, fresh, strict):
    """Where a credential presented with no registry evidence is committed, or its refusal.

    Under the strict rule, the default, only a credential whose schema forbids ``rd`` is issued
    directly, and only the digest seal ``{d}`` of its SAID in a standing event of the issuer's
    KEL commits it (@8k0xerwm). The schema is judged first, as sedi-1 does, so a credential that
    could have named a registry is refused whatever its seals say. ``couple`` is the fork's loose
    reading, any seal whose digest is the SAID, and is all ACDC v1.0's rule asks when the caller
    passed ``strict_direct=False``.
    """
    if strict and not fitness.forbids_rd(schemer):
        raise errors.DIRECT_REGISTRY_ADMITTED(said=serder.said, schema=serder.sad["s"])
    if couple is None:
        raise _unanchored(database, issuer, serder, [serder.said], fresh=fresh)
    if not strict:
        return couple
    shapes = []
    standing = ((sn, event) for sn, event, stands in _kel(database, issuer) if stands)
    for sn, event in standing:
        for seal in event.sad.get("a") or ():
            if isinstance(seal, Mapping) and seal.get("d") == serder.said:
                if set(seal) == {"d"}:
                    return sn, event.said
                shapes.append("{" + ", ".join(seal) + "}")
            elif seal == serder.said:
                shapes.append("a bare digest")
    # The fork found a seal naming the SAID in this same walk, so some shape was seen.
    raise errors.DIRECT_SEAL_SHAPE(said=serder.said, shape=shapes[0])


def _disclosures(value):
    """The conveyed disclosures as keripy Blinders, or None — bounded, then parsed.

    Accepts one ``Blinder``, an iterable of them, or their CESR text or bytes, one or several
    concatenated. A value that does not parse refuses as an unverifiable blind rather than
    leaking keripy's parse error.
    """
    from . import blinding

    if value is None:
        return None
    if isinstance(value, (Blinder, str, bytes, bytearray)):
        value = [value]
    try:
        stream = iter(value)
    except TypeError:
        raise TypeError("blinders are Blinders or their CESR text or bytes.") from None
    items, size = [], 0
    # Measured while drawn, never materialized first, and every item costs at least a byte, so
    # an endless or empty-padded iterable is refused at the bound rather than read to the end
    # (the hostile pass on #38).
    for item in stream:
        if isinstance(item, Blinder):
            cost = len(item.qb64b)
        elif isinstance(item, str):
            # Code points first, so a huge str is refused before it is encoded.
            cost = len(item) if len(item) > BLINDER_BYTES_LIMIT else len(item.encode("utf-8"))
        elif isinstance(item, (bytes, bytearray)):
            cost = len(item)
        else:
            raise TypeError("blinders are Blinders or their CESR text or bytes.")
        size += max(cost, 1)
        if size > BLINDER_BYTES_LIMIT:
            raise errors.BLINDER_OVERSIZE(size=size, limit=BLINDER_BYTES_LIMIT)
        items.append(item)
    try:
        return [one for item in items for one in blinding.parsed(item)]
    except Exception as failure:
        raise errors.UNVERIFIED_BLIND(cause=f"a disclosure does not parse: {failure}") from None


def _vetted(rip, updates, *, database, acdc, fresh, blinders=None):
    """The registry judgment, which is the fork's and only the fork's (@6sky0f0s, @7wd9j4m4).

    The translation preserves the standard's line between establishing nothing retryably and
    refusing permanently: a missing anchor may be in flight (the maes posture), everything else
    the core refuses is refused here by the leaf that carries its meaning, with the core's own
    sentence as the cause.

    With disclosures the judgment is ``vetBinds``, which reads a blinded registry's state through
    any churn back to the latest update that binds the credential (tick 7vhf). Without them it is
    ``vet``, which leaves a blinded head unread and so refuses for want of a disclosure.
    """
    try:
        if blinders is not None:
            if not updates or updates[-1].ilk != Ilks.bup:
                raise errors.UNVERIFIED_BLIND(
                    cause="the registry has no blinded update to disclose")
            record = regeventing.vetBinds(rip, updates, db=database, blinders=blinders,
                                          target=acdc.said, acdc=acdc)
            if record.state is None:
                # Fail closed should the fork ever return a binding with no state.
                raise errors.UNVERIFIED_BLIND(cause="the disclosed state could not be verified")
            return record
        # Without disclosures the core binds nothing: a bup head refuses as undisclosed and a
        # bare inception as binding no credential, so a record never comes back stateless.
        return regeventing.vet(rip, updates, db=database, acdc=acdc)
    except kering.UnverifiedBlindError as failure:
        if blinders is None:
            raise errors.MISSING_BLINDER() from failure
        raise errors.UNVERIFIED_BLIND(cause=str(failure)) from failure
    except (kering.ValidationError, kering.InvalidValueError) as failure:
        raise _translated(failure, acdc, database=database, events=(rip, *updates),
                          fresh=fresh) from failure


def _seals(database, issuer):
    """Every seal digest in the issuer's key history, split by whether its event still stands.

    One walk of the stored KEL, whatever a presenter supplied, so a refusal costs one pass rather
    than one per presented event (hostile pass on @79mnwny6). An entry stands when it is the last
    at its sequence number and that number is not beyond the current head; every other entry was
    superseded, including a superseded run's later interactions, which keripy leaves in the index
    above the recovered head. The first superseded event carrying a digest is the one reported.
    """
    standing, superseded = set(), {}
    for sn, event, stands in _kel(database, issuer):
        # A seal's ``d`` is the issuer's to write and KERI does not type it; only a string can
        # name an event (hostile pass on bakobo/heti#44).
        digests = [digest for digest in regeventing.sealDigests(event)
                   if isinstance(digest, str)]
        if stands:
            standing.update(digests)
        else:
            for digest in digests:
                superseded.setdefault(digest, (sn, event.said))
    return frozenset(standing), superseded


def _kel(database, issuer):
    """Each stored event of the issuer's KEL as ``(sn, event, stands)``, one walk of the store.

    An entry stands when it is the last at its sequence number and that number is not beyond the
    current head; every other entry was superseded. An index entry without its event body is
    skipped, since it seals nothing.
    """
    try:
        # Read through keripy's kever cache as the fork does; ``get`` would skip the store.
        kever = database.kevers[issuer]
    except KeyError:
        return
    for _, sn, dig in database.kels.getAllItemIter(keys=issuer):
        event = database.evts.get(keys=(issuer, dig))
        if event is None:
            continue
        yield sn, event, sn <= kever.sn and dig == database.kels.getLast(keys=issuer, on=sn)


def _registry_seals(database, issuer, regid):
    """The digests standing events of the issuer's KEL seal as events of registry ``regid``.

    Only a mapping seal whose ``i`` names the registry counts, which is the ``{i, s, d}`` shape
    heti anchors every registry event in (@7wd9j4m4). A bare digest, or a seal without ``i``,
    cannot be tied to any registry and is not counted (@3rgwvpsj).
    """
    return [seal["d"] for _, event, stands in _kel(database, issuer) if stands
            for seal in event.sad.get("a") or ()
            if isinstance(seal, Mapping) and seal.get("i") == regid
            and isinstance(seal.get("d"), str)]


def _demand_whole(database, issuer, acdc, chain):
    """Refuse a chain judged at its presented head while the issuer's KEL seals events of its
    registry that were not presented, any of which could be a revocation (@3rgwvpsj).

    That reading needs the issuer to name the registry in its seals. One that anchors a presented
    event any other way, a bare digest say, could anchor a revocation the same way and leave
    nothing here to find, so the chain's completeness cannot be judged and it refuses.
    """
    rip, updates = chain
    presented = {rip.said, *(event.said for event in updates)}
    sealed = _registry_seals(database, issuer, rip.said)
    untied = [said for said in (rip.said, *(event.said for event in updates))
              if said not in sealed]
    if untied:
        raise errors.REGISTRY_SEALS_UNTIED(said=acdc.said, regid=rip.said, event=untied[0])
    withheld = [said for said in sealed if said not in presented]
    if withheld:
        raise errors.REGISTRY_WITHHELD(said=acdc.said, regid=rip.said, count=len(withheld),
                                       event=withheld[0])


def _unanchored(database, issuer, acdc, saids, *, fresh):
    """The refusal for a missing anchor: superseded and permanent, or pending and retryable.

    Permanent only when no standing event seals one of ``saids`` and a superseded one does, and
    only on a fresh gather: from stored evidence the issuer may since have anchored the same
    event again in its current history, which another gather would find (hostile pass on
    @79mnwny6), so a stale view says only what it always said.
    """
    if fresh:
        standing, superseded = _seals(database, issuer)
        for said in saids:
            if said not in standing and said in superseded:
                sn, kel = superseded[said]
                return errors.ANCHOR_SUPERSEDED(said=acdc.said, event=said, sn=sn, kel=kel)
    return errors.UNANCHORED(said=acdc.said)


def _translated(failure, acdc, *, database=None, events=(), fresh=False):
    """The heti leaf for one refusal from the fork's registry core, about ``acdc``."""
    if isinstance(failure, kering.MisbindingError):
        return errors.MISBOUND(cause=str(failure))
    if isinstance(failure, kering.MisanchorError):
        return errors.MISANCHORED(cause=str(failure))
    if isinstance(failure, kering.MissingAnchorError):
        # The issuer is read only on a fresh gather; the Observer passes no events at all.
        return _unanchored(database, events[0].sad["i"] if fresh else None, acdc,
                           [event.said for event in events], fresh=fresh)
    if isinstance(failure, kering.DuplicitousRegistryError):
        return errors.REGISTRY_CONFLICT(cause=str(failure))
    return errors.MALFORMED_REGISTRY(cause=str(failure))
