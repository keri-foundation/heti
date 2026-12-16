"""The IPEX ceremony: grant, admit and spurn as facet verbs over bytes (@8ht325vx).

heti's IPEX is the subset @6me0wc5r ships — issuance and direct presentation, grant then admit,
spurn as the refusal — and it carries no transport: every verb takes and returns genus-pinned
bytes the caller conveys, exactly the delegation ceremony's shape. The negotiation verbs are
deferred on tick 3fyx and refused by name, so the deferral is a behavior rather than an absence.

Admitting IS verifying. ``admit`` runs the same registry judgment and gathering as
``verify_acdc`` — literally :func:`heti.anchored.produce.verifying.verify`, never a second
implementation — and then the check the bytes path cannot make: the grant's signature against
the **current** key state of its sender, gathered under the same recency discipline. The pinned
keripy ``Exchanger`` verifies an exn against whatever establishment event the signer *names*
(peer/exchanging.py:107-108), which admits keys the issuee has rotated away — the superseded-key
window recorded upstream as upstream-ledger 5lnt (@8sgnrd8g).

**Who makes that check moved when admit learned to wait (@029hw48g).** heti used to verify the
sender's signatures itself, against key state it had just gathered. It cannot any more, because a
grant that completes across two deliveries is satisfied by signatures that were never on one
artifact: the last delivery carries one member's endorsement and the threshold is met by it plus
what is already escrowed. So the threshold check is now the cache's, which does the same thing
against the same key state — ``Kramer`` requires the attached group to name the sender's current
establishment event and verifies against its current verfers. What heti keeps doing is the half
the cache cannot: gathering that key state under the caller's recency **before** the cache sees
the message, since ``Kramer`` reads whatever ``db.kevers`` happens to hold. The accepted cost is
that two implementations of "satisfies the threshold" now exist, heti's in the consume half and
keripy's in ``Kramer``, where before there was one.

One wire-shape consequence of carrying honest evidence (@9su7b26h, @2ezf0mns, @rhiwlxp4). heti's grant is
the fork's grant shape — ``a.o`` naming the origin as a one-item list, one nested CESR substream
per artifact — widened by ``a.tel`` and, when far nodes are conveyed, ``a.far``: the SAIDs of
every near and far registry event in order. Upstream #1643
made ``ipexing.grant`` refuse anything but ACDC nodes as artifacts, so heti builds the same
message from the parts that builder is made of (``exchange``, the two nest normalizers, ``_sign``),
as the joint grant in ``grouping`` already did. ``a.tel`` is what the signature cannot reach
without it. ``_sign`` covers the exn body and nothing else, and #1643's closed-DAG walk binds node
nests through their edge SAIDs but never sees a chain event — so a chain conveyed without it rides
with an unsigned tail an intermediary can truncate. So ``_carried`` matches every nest against
``a.o`` plus ``a.tel`` before anything is gathered. A registered credential carrying no chain
refuses by name; a direct credential carries no ``a.tel`` and must verify through the issuer's
KEL seal. This is what lets a revoked credential be called *revoked* rather than *malformed* — the
plausible-but-wrong verdict @wrhnq3's taxonomy exists to prevent. The cost is stock interop: a
#1643 receiver refuses a heti grant (@2ezf0mns).
"""

from __future__ import annotations

import dataclasses
import json
from collections.abc import Mapping
from dataclasses import dataclass

from keri.acdc import ipexing
from keri.core import Counter, Diger, Noncer, Parser, exchange
from keri.kering import Ilks, Version, Vrsn_2_0

from heti.anchored.consume.resolve import (meets_threshold, read_key_state,
                                           satisfied_by)

from . import credentials, errors, escrow, external, verifying
from .registries import ISSUED
from . import lockbox as boxing

__all__ = ["AdmitResult", "HeldGrant"]

_GENUS = bytes(Counter.makeGVC(version=Version))
"""The genus pin heti's own artifacts open with — accepted on the way in, never demanded,
because the presenter chooses the wire form (@2ce9tr0y, @4ixjgb)."""

_DEFERRED = ("apply", "offer", "agree")
"""The negotiation verbs, refused by name (tick 3fyx, @6me0wc5r)."""

_EXN_BODY_LIMIT = 64 ** 4 - 1
"""The most bytes one KERI v2 message body can be: its version string spends four base64
characters on the size. Past it keripy fails with an uncoded round-trip error, so heti refuses
first (tick 44qa)."""

_EXN_FIXED_FIELDS = 1024
"""Headroom for the exchange body's fields other than ``a`` — version, ilk, SAIDs, timestamp and
route run to a few hundred bytes — so the estimate errs toward refusing."""

_SEALED_LIMIT = 64
"""The most sealed copies of a salt one grant may carry: one per issuee key, and no KEL heti has
seen comes near it. Bounded because each is a decryption attempt before anything is verified."""

_CHALLENGE_LIMIT = 128
"""The longest verifier challenge a grant signs. An engagement's is 24 qb64 characters; the bound
keeps a caller-chosen field from growing the signed body without limit."""

_GRANT_BYTES_LIMIT = boxing.FETCH_CAP
"""An envelope bound before Parser sees nests: the largest single answer any heti fetch door
accepts, so a grant at the ceiling is one a caller could have received (@rhiwlxp4, tick 44qa)."""


@dataclass(frozen=True)
class HeldGrant:
    """A grant taken in and waiting for the rest of its sender's signatures (@029hw48g).

    The receiving mirror of :class:`~heti.anchored.produce.grouping.JointGrant`, and a separate
    type from :class:`AdmitResult` rather than an ``AdmitResult`` with everything optional,
    because a held grant genuinely cannot answer what that promises: nothing has been judged, no
    presenter proven, and no receipt signed. What it can say is what it is waiting for.
    """

    said: str
    """The grant's SAID, which is what the escrow is keyed by — hand the same message back with
    another member's endorsement on it and the two accumulate."""

    signed: tuple[str, ...]
    """Whose endorsements are on file. For a group that is the group's own AID however many
    members are behind it, because the group is the sender and its threshold is what is short."""


@dataclass(frozen=True)
class AdmitResult:
    """What admitting a grant produced: the receipt, the verdict, and the cargo.

    ``verdict`` is the same :class:`~heti.anchored.produce.verifying.AcdcVerdict` the bytes
    path returns — it still carries no presenter field of its own, so a verdict handed onward
    never smuggles a presenter claim (@5j6lwe52). The presenter claim lives here, where the
    ceremony that can make it lives.
    """

    admit: bytes
    """The signed admit exn, genus-pinned: the non-repudiable receipt, chained by SAID to the
    grant it answers, for the caller to convey back."""

    verdict: verifying.AcdcVerdict
    """The registry judgment, exactly as ``verify_acdc`` would have rendered it, with the
    sender's KEL observation appended when one was separately consulted."""

    presenter: str | None
    """Who conveyed the credential, proven against that party's **current** key state — by
    construction the issuee or the issuer for a targeted ACDC, a stranger having been refused.
    ``None`` for an untargeted ACDC, which is an affidavit: it binds to no presenter, and this
    shape is how admit says so (@8wgrc4ld)."""

    acdc: bytes
    tel: bytes | None
    """The conveyed credential and its registry chain, if any, exactly as verified —
    what a holder keeps, and what a re-grant takes (@8ht325vx's bytes-are-the-artifact shape)."""

    blinders: bytes | None = None
    """The disclosures the credential's blinded registry state was verified with, as one CESR
    stream, or ``None`` where there were none (@9zc89rwz). Hand them to ``verify_acdc`` or
    ``verify_current_acdc`` as ``blinders=`` to judge the credential again: a verifier is not
    retained as its holder, so this is the only copy it has. They read the chain admit saw and
    nothing later, so a newer update needs newer disclosures."""

    far: tuple[tuple[bytes, bytes | None, bytes | None], ...] = ()
    """The verified far nodes as ``(acdc, tel, blinders)``, ready for a holder to regrant:
    each node's registry evidence, and the disclosures it was verified with as a CESR stream,
    or ``None`` for either where there were none (@2esspycr)."""

    issuer: str = ""
    """The admitted credential's issuer, as admit judged it (@2lkvruwz)."""

    issuee: str | None = None
    """The admitted credential's issuee as the fork reads it, ``None`` for an untargeted one."""

    grant_said: str = ""
    """The admitted grant's own SAID, read from the exn whose signature was checked (@2lkvruwz)."""

    recipient: str = ""
    """The AID the grant is addressed to (its ``ri``). It is always the admitting facet, since a
    grant addressed to any other AID is refused by name before anything is gathered (@2lkvruwz)."""

    message: str | None = None
    """The grant's ``a.m`` exactly as signed, for a caller that binds it to a challenge, or
    ``None`` when the signed grant carries no text message, which is never the same as ``""``."""


def grant(*, facet, **given) -> bytes:
    """The body of :meth:`OwnFacet.grant`: build and sign the grant exn, return the bytes."""
    exn, nests = _grant_exn(facet=facet, **given)
    return _granted(ipexing._sign(hab=facet._lockbox._hab(facet.aid), serder=exn, nests=nests))


async def grant_external(*, facet, **given) -> bytes:
    """:func:`grant` for a facet whose keys an external signer holds (@57vqcqh6).

    The same exn, built by the same code; only the signature is awaited, holding no lock.
    """
    exn, nests = _grant_exn(facet=facet, **given)
    return _granted(await external.signed_exn(facet._lockbox, facet.aid, exn, nests=nests))


def _granted(signed) -> bytes:
    wire = _GENUS + bytes(signed)
    if len(wire) > _GRANT_BYTES_LIMIT:
        raise errors.GRANT_OVERSIZE(size=len(wire), limit=_GRANT_BYTES_LIMIT)
    return wire


def _grant_exn(*, facet, recipient, issuance, acdc, tel, message, far=None, blinders=None,
               challenge=None, prior=None):
    """The grant exn and the nested substreams it carries, checked and built but not signed."""
    from .exchanging import prior_said

    lockbox = facet._lockbox
    lockbox._open_or_raise()
    prior = prior_said(prior)
    if issuance is not None:
        if acdc is not None or tel is not None:
            raise TypeError(
                "pass issuance= alone, or acdc= and tel= together — an issuance already "
                "carries both, and mixing the two invites conveying mismatched halves."
            )
        acdc, tel = issuance.acdc, issuance.chain
    elif acdc is None:
        raise TypeError(
            "a grant conveys a credential: pass issuance= or acdc=, with tel= for a "
            "registered credential."
        )
    if not isinstance(acdc, (bytes, bytearray)) or not (tel is None or isinstance(tel, (bytes, bytearray))):
        raise TypeError("acdc and any tel are conveyed as bytes, the way they arrived.")
    if not isinstance(recipient, str):
        raise TypeError(f"recipient is an AID, a str, not {type(recipient).__name__}")
    if not recipient:
        raise TypeError("recipient is an AID and a grant is addressed to somebody: it cannot "
                        "be the empty string.")
    # Nothing downstream checks it: keripy's exchange takes any string as `ri` (@7hhr06c9).
    from .registries import _demand_aid

    _demand_aid(recipient, role="recipient")
    if not isinstance(message, str):
        raise TypeError(f"message must be a str, not {type(message).__name__}")
    if challenge is not None and (not isinstance(challenge, str) or not challenge or
                                  len(challenge) > _CHALLENGE_LIMIT):
        raise TypeError("a challenge is the verifier's nonce as a non-empty str of at most "
                        f"{_CHALLENGE_LIMIT} characters, or None.")
    if len(message) > _GRANT_BYTES_LIMIT:
        raise errors.GRANT_OVERSIZE(size=len(message), limit=_GRANT_BYTES_LIMIT)
    message_size = len(message.encode("utf-8"))
    if message_size > _GRANT_BYTES_LIMIT:
        raise errors.GRANT_OVERSIZE(size=message_size, limit=_GRANT_BYTES_LIMIT)
    from . import blinding

    presented = verifying._presented(far)
    facet._demand_approved()

    serder = verifying._acdc(bytes(acdc))
    if tel is None and "rd" in serder.sad:
        raise TypeError("a registered credential needs its tel= chain in the grant.")
    if tel is not None and "rd" not in serder.sad:
        raise TypeError("a direct credential travels without a tel= chain in the grant.")
    if tel is None:
        events = []
    else:
        rip, updates = verifying._chain(bytes(tel))
        events = [rip] + updates
    sealed = _handoff(facet, serder=verifying._acdc(bytes(acdc)), recipient=recipient, tel=tel)
    disclosed = credentials.disclosures(lockbox=lockbox, aid=facet.aid, acdc=bytes(acdc),
                                        tel=None if tel is None else bytes(tel),
                                        kept=blinders,
                                        # What heti kept when it issued this credential, never a
                                        # value the caller handed in (@2tr6lhe0).
                                        held=credentials.kept_blinders(
                                            lockbox=lockbox, aid=facet.aid, said=serder.said))
    if disclosed is not None:
        disclosed = [blinder.qb64 for blinder in verifying._disclosures(disclosed)]
    hab = lockbox._hab(facet.aid)
    # ipexing.grant's own recipe, with the chain nested the way grouping nests it (@2ezf0mns):
    # #1643's builder refuses a registry event as an artifact, so it cannot carry heti's chain.
    attributes = {"m": message, "o": [serder.said]}
    if challenge is not None:
        # The verifier's nonce, signed with the rest, so a recorded presentation cannot be
        # replayed to another verifier or later (@8wvrnmd3).
        attributes["challenge"] = challenge
    if events:
        attributes["tel"] = [event.said for event in events]
    if disclosed:
        # What a recipient needs to read a blinded registry's state, signed with the rest
        # (tick 7vhf): derived from the salt this facet holds, or as the caller supplied them.
        attributes["blinders"] = disclosed
    if sealed:
        # The registry's salt, sealed to each of the issuee's keys: the one-time handoff that
        # makes the issuee the designated discloser (@7dcltme4).
        attributes["sealed"] = list(sealed)
    far_nests = []
    if presented is not None:
        attributes["far"] = []
        for raw, evidence, given in presented:
            node = verifying._acdc(raw)
            if evidence is None and "rd" in node.sad:
                raise TypeError("a registered far credential needs its tel= chain in the grant.")
            if evidence is not None and "rd" not in node.sad:
                raise TypeError("a direct far credential travels without a tel= chain in the grant.")
            chain = verifying._chain(evidence) if evidence is not None else None
            far_events = [] if chain is None else [chain[0], *chain[1]]
            entry = {"acdc": node.said,
                     "tel": None if chain is None else [event.said for event in far_events]}
            # A far node on a blinded registry travels with its own disclosures (@2esspycr):
            # the caller's, or derived from this facet's salt when it issued that credential.
            far_disclosed = credentials.disclosures(
                lockbox=lockbox, aid=facet.aid, acdc=raw, tel=evidence,
                kept=None if given is None else blinding.stream(given))
            if far_disclosed:
                entry["blinders"] = [one.qb64 for one in verifying._disclosures(far_disclosed)]
            attributes["far"].append(entry)
            far_nests.append(ipexing._normalizeNodeStream(bytes(node.raw)))
            far_nests.extend(ipexing._normalizeNestedStream(bytes(event.raw))
                             for event in far_events)
    # The recipient is the one other caller-chosen field in the body (Copilot on #25).
    body_size = (len(json.dumps(attributes, separators=(",", ":"), ensure_ascii=False).encode())
                 + len(json.dumps(recipient, ensure_ascii=False).encode()))
    if body_size + _EXN_FIXED_FIELDS > _EXN_BODY_LIMIT:
        raise errors.GRANT_BODY_OVERSIZE(size=body_size + _EXN_FIXED_FIELDS,
                                         limit=_EXN_BODY_LIMIT)
    exn = exchange(
        sender=hab.pre, receiver=recipient, xid=Diger(ser=Noncer().qb64b).qb64, prior=prior,
        route="/ipex/grant", pvrsn=Vrsn_2_0, gvrsn=Vrsn_2_0, kind=hab.kever.serder.kind,
        attributes=attributes,
    )
    nests = [ipexing._normalizeNodeStream(bytes(serder.raw))]
    nests += [ipexing._normalizeNestedStream(bytes(event.raw)) for event in events]
    nests += far_nests
    return exn, nests


async def admit(*, facet, grant, recency, timeout, message,
                retention=None, blinders=None) -> AdmitResult | HeldGrant:
    """The body of :meth:`OwnFacet.admit`: verify the grant end to end, then sign the receipt.

    The order is the contract. Substream integrity first, before any gathering (I9); then the
    whole ``verify_acdc`` judgment, where a revoked credential refuses (I4); then presenter-
    binding against the current key state of the sender (I2/I3/I5). Only a grant that survives
    all of it is signed for — a refusal leaves nothing signed, because an admit is a
    non-repudiable receipt and heti does not receipt what it refused.
    """
    lockbox = facet._lockbox
    lockbox._open_or_raise()
    if not isinstance(grant, (bytes, bytearray)):
        raise TypeError(f"grant must be bytes, not {type(grant).__name__}")
    if not isinstance(message, str):
        raise TypeError(f"message must be a str, not {type(message).__name__}")

    dom = _exn(bytes(grant))
    acdc, tel, far = _carried(dom)
    recipient = dom.serder.sad.get("ri", "")
    if recipient != facet.aid:
        # After substream integrity (I9) and before any gather (@2lkvruwz): keripy's admit
        # builder would refuse this too, but only after the whole verification, and with a bare
        # ValueError.
        raise errors.GRANT_MISADDRESSED(recipient=recipient, aid=facet.aid)
    sender = dom.serder.sad["i"]

    # The sender's key state under the caller's recency, before anything is judged against it
    # (@8sgnrd8g). Also before the escrow sees the message (@029hw48g): `Kramer` verifies against
    # `db.kevers`, which is whatever this lockbox happens to hold, so handing it the check without
    # gathering first would quietly drop the freshness discipline.
    observed = await verifying._observe(lockbox, sender, recency, timeout)
    state = read_key_state(lockbox._hby.kevers[sender].state())
    signed = _signatures(dom, sender)
    satisfied = satisfied_by(state, bytes(dom.serder.raw), [siger.qb64 for siger in signed])
    if not satisfied:
        # Nobody the sender's current key state knows about signed this, so it is a forgery
        # rather than an unfinished ceremony, and it never reaches the escrow.
        raise errors.GRANT_SIG_MISMATCH(aid=sender)

    if not meets_threshold(state, satisfied):
        # Short of the threshold: hold it and accumulate (@029hw48g). Only this path touches the
        # cache. A grant that arrives whole is judged and receipted without any state being kept,
        # which is what keeps re-admitting one a verifier already holds an ordinary act rather
        # than a replay the cache would refuse.
        offered = escrow.offer(lockbox=lockbox, dom=dom, sender=sender,
                               retention=lockbox._retention if retention is None else retention)
        if not offered.complete:
            return HeldGrant(said=dom.serder.said, signed=offered.signed)

    credential = verifying._acdc(acdc)
    salt, blinders = _blinding(dom, facet=facet, credential=credential, tel=tel,
                               blinders=blinders)
    # Parsed once, and the parsed disclosures are what is verified and what is kept.
    blinders = verifying._disclosures(blinders)
    verdict = await verifying.verify(lockbox=lockbox, acdc=acdc, tel=tel,
                                     recency=recency, timeout=timeout, far=far,
                                     blinders=blinders)

    issuer, issuee = credential.sad["i"], bound_issuee(credential)
    if issuee is not None and sender not in (issuee, issuer):
        raise errors.STRANGER_PRESENTER(presenter=sender, issuee=issuee, issuer=issuer)

    _demand_issued(credential, verdict, sender=sender, issuee=issuee, aid=facet.aid)

    if all(observation.aid != sender for observation in verdict.observed):
        verdict = dataclasses.replace(verdict, observed=verdict.observed + (observed,))

    # Only what the chain commits to is kept or returned (@00f7u87n), so the retained copy and
    # the result agree and neither passes on a disclosure that verified nothing.
    blinders = _committed(blinders, tel)
    facet._demand_approved()
    admitted = await _admit_exn(facet, message=message, grant=dom.serder)
    if issuee == facet.aid:
        # Retention is for what a facet HOLDS or issued (@368skmjs), and holding is being the
        # issuee. A credential merely presented to this facet — the verifier's case, and the
        # untargeted affidavit's — is admitted, verified, and not remembered: a log of
        # presentations received is a correlation store aimed at other people, and Daniel
        # deferred it on 2026-08-16 rather than refusing it. Nothing is kept on a refusal
        # either, because every refusal above leaves through a raise.
        if salt is not None:
            from . import blinding

            blinding.keep(lockbox=lockbox, aid=facet.aid, regid=credential.sad["rd"], salt=salt)
        credentials.keep(lockbox=lockbox, aid=facet.aid, role=credentials.HELD,
                         acdc=acdc, tel=tel, blinders=blinders)
    return AdmitResult(admit=admitted, verdict=verdict,
                       presenter=sender if issuee is not None else None,
                       acdc=acdc, tel=tel, blinders=_streamed(blinders),
                       far=() if far is None else tuple(
                           (raw, evidence, _streamed(_committed(given, evidence)))
                           for raw, evidence, given in far),
                       issuer=issuer, issuee=issuee,
                       grant_said=dom.serder.said, recipient=recipient,
                       message=_signed_message(dom.serder.sad["a"]))


async def _admit_exn(facet, *, message, grant) -> bytes:
    """The signed admit exn, from the keystore or awaited from an external signer (@57vqcqh6).

    The body is built once, by :func:`admit_body`, and the keystore or the external signer signs
    those bytes. A grant asking for an anchored admit is refused for an external signer, because
    the anchor would be written through the keystore, synchronously; heti's own grants never ask
    for one.
    """
    hab = facet._lockbox._hab(facet.aid)
    external_signer = external.is_external(hab)
    if external_signer and _anchor_requested(grant):
        raise errors.EXTERNAL_SIGNER_UNSUPPORTED(aid=facet.aid, act="an anchored admit")
    body, anchored = admit_body(hab, message=message, grant=grant)
    if not external_signer:
        return _GENUS + bytes(ipexing._sign(hab=hab, serder=body, anchor=anchored))
    return _GENUS + await external.signed_exn(facet._lockbox, facet.aid, body)


def admit_body(hab, *, message, grant):
    """The unsigned admit answering ``grant``, and whether the grant asked for it anchored.

    Built from the parts the fork's ``ipexing.admit`` is made of, the way :func:`grant` is built
    (@2m3mrq04), because that builder now refuses a grant keripy's own ``IpexHandler`` did not
    accept, and a stock handler refuses every heti grant (I11). heti's own verification stands
    in for that acceptance, and it runs on the very grant this answers, in the same call: the
    sender's signatures against its current key state, every nest matched to the SAIDs the grant
    signs, the registry judgment, presenter binding, and the builder's rule that an issuance must
    be issued (:func:`_demand_issued`). What is left is the builder's own recipe, copied exactly: the receiver is the grant's sender, the flow id is the
    grant's SAID when the grant opened its flow as a ``xip`` and the grant's ``x`` otherwise, the
    prior is the grant, and ``a.ax`` is carried forward when the grant asked for an anchor.
    """
    anchored = _anchor_requested(grant)
    data = dict(m=message)
    if anchored:
        data["ax"] = [True]
    xid = grant.said if grant.sad.get("t") == Ilks.xip else grant.sad.get("x", "")
    body = exchange(sender=hab.pre, receiver=grant.sad["i"], xid=xid, prior=grant.said,
                    route="/ipex/admit", attributes=data, pvrsn=Vrsn_2_0, gvrsn=Vrsn_2_0,
                    kind=hab.kever.serder.kind)
    return body, anchored


def _anchor_requested(grant) -> bool:
    """Whether the grant's ``a.ax`` asks for an anchored admit, or the refusal naming why it is
    malformed: keripy's builder reads ``a.ax[0]`` unchecked."""
    attributes = grant.sad.get("a", {})
    ax = attributes.get("ax", [False]) if isinstance(attributes, Mapping) else None
    if not (isinstance(ax, list) and len(ax) == 1 and type(ax[0]) is bool):
        raise errors.MALFORMED_GRANT(cause="its anchor request a.ax is not one boolean in a list")
    return ax[0]


def _demand_issued(credential, verdict, *, sender, issuee, aid) -> None:
    """Refuse an issuance whose registry does not show the credential issued (@2m3mrq04).

    An issuance is the issuer granting its own credential to its issuee, who is the one
    admitting. keripy's admit builder refuses to sign one in any other state, and heti builds its
    admit itself, so it makes the check itself. A presentation is left to the verdict, which
    surfaces whatever state the chain verifies to (@3pszqp), and a direct credential has no
    registry to ask. Upstream also checks every far node the issuer issued to the same holder;
    heti checks the origin only, which leaves one case open (~2gkq).
    """
    if (verdict.registry is not None and sender == credential.sad["i"] and issuee == aid
            and verdict.state != ISSUED):
        raise errors.ISSUANCE_NOT_ISSUED(said=credential.said, regid=verdict.registry,
                                         state=verdict.state)


def bound_issuee(credential) -> str | None:
    """The issuee presenter-binding holds a sender to, or ``None`` for an affidavit; refused by
    name when the presented bytes hide which of the two the credential is (@2zj4n54h).

    The answer is the fork's own, never a hand-read of ``a`` (@u75gb3uv): an aggregate has no
    attribute section at all and names its issuee in a blinded block inside ``A``, which
    ``iseaid`` reads and a lookup here would miss. But ``iseaid`` also reads ``None`` where the
    position it reads is concealed, and a credential whose issuee was withheld is not an
    affidavit: taking it for one let anybody present a stolen credential. So a concealed
    position refuses before the fork is asked.
    """
    where = verifying._concealed_issuee(credential.sad)
    if where is not None:
        raise errors.ISSUEE_UNDISCLOSED(said=credential.said, where=where)
    return credential.iseaid


def _handoff(facet, *, serder, recipient, tel) -> tuple[str, ...]:
    """The registry's salt sealed to the recipient's current keys, when this facet issued the
    credential and the recipient is its issuee; otherwise nothing (@7dcltme4).

    Sealed at grant time rather than at issuance, so the keys are the issuee's current ones and
    any grant the issuer makes of its own credential to its issuee hands the salt over.
    """
    from . import blinding

    if tel is None or serder.iseaid != recipient:
        return ()
    # Decided by this facet's own records, never by what the bytes say about themselves: only a
    # credential this facet issued and retains, under this exact SAID, releases its registry's
    # salt. A crafted credential naming this facet as issuer has another SAID (GLM on the slice).
    lockbox = facet._lockbox
    if credentials.retained(lockbox=lockbox, aid=facet.aid, role=credentials.ISSUED,
                            said=serder.said) is None:
        return ()
    salt = blinding.held(lockbox=lockbox, aid=facet.aid, regid=serder.sad["rd"])
    if salt is None:
        return ()
    kever = lockbox._hby.kevers.get(recipient)
    if kever is None:
        # An issuee this lockbox holds no key history for, whether a contact or a party it has
        # never met, has no current keys to seal to (@24n8tv37). The grant still carries the
        # disclosures, so the issuee can verify and present; the salt waits for a grant made
        # once its key history is known. Conveying needs no address-book entry.
        return ()
    return blinding.sealed(keys=tuple(verfer.qb64 for verfer in kever.verfers), salt=salt)


def _blinding(dom, *, facet, credential, tel, blinders):
    """The salt the grant hands this facet, if any, and the disclosures to verify with.

    A salt sealed to this facet's keys is opened only when this facet is the credential's
    issuee, and when it opens, the disclosures are derived from it rather than taken from the
    grant — a holder reads its own registry with its own salt. Otherwise the caller's
    disclosures win over the grant's, and neither is trusted further than ``vetBinds`` checks
    them against the updates that committed to them.
    """
    from . import blinding

    attributes = dom.serder.sad["a"]
    sealed = attributes.get("sealed", [])
    conveyed = attributes.get("blinders")
    if not isinstance(sealed, list) or not all(isinstance(each, str) for each in sealed):
        raise errors.MALFORMED_GRANT(cause="a.sealed is not a list of sealed salts")
    if len(sealed) > _SEALED_LIMIT:
        raise errors.MALFORMED_GRANT(
            cause=f"a.sealed carries {len(sealed)} copies of a salt; the limit is {_SEALED_LIMIT}")
    if conveyed is not None and (not isinstance(conveyed, list)
                                 or not all(isinstance(each, str) for each in conveyed)):
        raise errors.MALFORMED_GRANT(cause="a.blinders is not a list of disclosures")
    salt = None
    if sealed and tel is not None and credential.iseaid == facet.aid:
        salt = blinding.opened(lockbox=facet._lockbox, aid=facet.aid, sealed=sealed)
    if salt is not None:
        _, updates = verifying._chain(bytes(tel))
        derived = blinding.disclosed(salt=salt, said=credential.said, updates=updates)
        if len(derived) == sum(update.ilk == Ilks.bup for update in updates):
            return salt, blinding.needed(derived)
        # A salt that does not reproduce every update on the chain is not this registry's,
        # whoever sealed it, so it is neither used nor kept.
    return None, blinders if blinders is not None else conveyed


def _signed_message(attributes) -> str | None:
    """A grant's signed ``a.m`` if it is text, else ``None`` (@2lkvruwz; Codex on #27)."""
    message = attributes.get("m")
    return message if isinstance(message, str) else None


def spurn(*, facet, grant, message) -> bytes:
    """The body of :meth:`OwnFacet.spurn`: a signed refusal that asserts nothing.

    The grant is parsed only far enough to know what is being refused — its SAID and its
    sender — and judged not at all: substreams are not checked, nothing is gathered, no
    signature is verified. A spurn of a forged grant and a spurn of a sound one are the same
    act, which is what lets a caller refuse on policy without heti holding any (@3pszqp).
    """
    lockbox = facet._lockbox
    lockbox._open_or_raise()
    if not isinstance(grant, (bytes, bytearray)):
        raise TypeError(f"grant must be bytes, not {type(grant).__name__}")
    if not isinstance(message, str):
        raise TypeError(f"message must be a str, not {type(message).__name__}")

    dom = _exn(bytes(grant))
    facet._demand_approved()
    exn, atc = ipexing.spurn(hab=lockbox._hab(facet.aid), message=message, spurned=dom.serder)
    return _GENUS + bytes(exn.raw) + bytes(atc)


def _exn(wire: bytes):
    """One signed IPEX grant out of the conveyed bytes, or the refusal that names why not.

    The parser runs framed over the whole stream, because an unframed parse of a truncated
    stream waits forever for bytes that are never coming (measured 2026-08-15); a stream the
    parser cannot finish returns nothing and is refused rather than retried.
    """
    if len(wire) > _GRANT_BYTES_LIMIT:
        raise errors.GRANT_OVERSIZE(size=len(wire), limit=_GRANT_BYTES_LIMIT)
    body = wire[len(_GENUS):] if wire.startswith(_GENUS) else wire
    doms = Parser(version=Vrsn_2_0).parse(ims=bytearray(body), framed=True, processive=False)
    if not doms:
        raise errors.MALFORMED_GRANT(
            cause="the bytes do not parse as one signed exchange message",
        )
    dom = doms[0]
    # Either ilk, because upstream now opens an IPEX flow with an exchange inception (xip) and
    # continues it with exchanges (exn); which one a message is says where it sits in a flow, not
    # whether it is an IPEX message, and the route check below is what decides that (@7l4vz4t7).
    if dom.serder.sad.get("t") not in (Ilks.exn, Ilks.xip):
        raise errors.MALFORMED_GRANT(
            cause=f"the message is a {dom.serder.sad.get('t')}, not an exchange",
        )
    route = dom.serder.sad.get("r") or ""
    parts = route.split("/")
    verb = parts[2] if len(parts) == 3 and parts[:2] == ["", "ipex"] else None
    if verb in _DEFERRED:
        raise errors.NEGOTIATION_DEFERRED(verb=verb)
    if verb != "grant":
        raise errors.MALFORMED_GRANT(cause=f"the route {route!r} is not an IPEX grant")
    return dom


def _carried(dom):
    """The credential and chain the grant carries, once every substream matches its name.

    The outer signature covers only the exn body, so the nested artifacts are bound to the
    exchange purely by the SAIDs its ``a`` section committed to — which is why a mismatch is
    refused here, before any gathering, as malformed rather than judged (I9). The artifacts
    themselves are re-verified downstream from these bytes, so nothing leans on the parse.

    ``a.o`` names the credential and ``a.tel`` the chain behind it, so the zeroth arm of the loop
    below is literally the check a stock receiver runs (``IpexHandler.verify``'s ``compare``) and
    the rest is the part stock leaves uncovered (@9su7b26h). ``a.o`` is read only in #1643's
    single-DAG form, a one-item list of one SAID; the bare string heti wrote before that is
    refused rather than read as a second name for the same fact (@2ezf0mns).
    """
    attributes = dom.serder.sad.get("a")
    if not isinstance(attributes, Mapping):
        raise errors.MALFORMED_GRANT(cause="the a section is not a field map")
    said = _origin(attributes)
    chain = attributes.get("tel")
    if said is None or ("tel" in attributes and chain is None) or (chain is not None and
                        (not isinstance(chain, list) or not chain or
                         not all(isinstance(item, str) for item in chain))):
        raise errors.MALFORMED_GRANT(
            cause="the a section lacks `o` as a one-item list or has invalid `tel` names",
        )
    named = [said] + (chain or [])
    far_names = attributes.get("far")
    if far_names is not None:
        if not isinstance(far_names, list):
            raise errors.MALFORMED_GRANT(cause="the a.far section is not a list")
        if len(far_names) > verifying.FAR_LIMIT:
            raise errors.TOO_MANY_FAR_NODES(count=len(far_names), limit=verifying.FAR_LIMIT)
        for entry in far_names:
            if (not isinstance(entry, Mapping)
                    or set(entry) not in ({"acdc", "tel"}, {"acdc", "tel", "blinders"})
                    or not isinstance(entry["acdc"], str)
                    or not (entry["tel"] is None or
                            isinstance(entry["tel"], list) and entry["tel"] and
                            all(isinstance(item, str) for item in entry["tel"]))
                    or not (isinstance(entry.get("blinders", []), list) and
                            all(isinstance(item, str) for item in entry.get("blinders", [])))):
                raise errors.MALFORMED_GRANT(cause="an a.far entry is not an ACDC SAID, "
                                                   "ordered TEL SAIDs or null, and optionally "
                                                   "a list of disclosures")
            named.append(entry["acdc"])
            if entry["tel"] is not None:
                named.extend(entry["tel"])
    if len(dom.nests) != len(named):
        raise errors.MALFORMED_GRANT(
            cause=f"{len(dom.nests)} nested substreams for {len(named)} named artifacts",
        )
    for expected, nest in zip(named, dom.nests):
        nested = nest["serder"] if isinstance(nest, Mapping) else nest.serder
        if nested.said != expected:
            raise errors.MALFORMED_GRANT(
                cause=f"a nested substream's SAID ({nested.said}) does not match the a "
                      f"section's ({expected})",
            )
    events = [nest["serder"] if isinstance(nest, Mapping) else nest.serder
              for nest in dom.nests]
    if chain is None and "rd" in events[0].sad:
        raise errors.MALFORMED_GRANT(
            cause="the registered credential has no `tel` names or chain artifacts",
        )
    near_end = 1 + len(chain or ())
    carried = []
    index = near_end
    for entry in far_names or ():
        size = 0 if entry["tel"] is None else len(entry["tel"])
        evidence = (None if entry["tel"] is None else
                    _GENUS + b"".join(bytes(event.raw)
                                      for event in events[index + 1:index + 1 + size]))
        carried.append((_GENUS + bytes(events[index].raw), evidence, entry.get("blinders")))
        index += 1 + size
    far = verifying._presented(carried) if far_names is not None else None
    return (_GENUS + bytes(events[0].raw),
            None if chain is None else
            _GENUS + b"".join(bytes(event.raw) for event in events[1:near_end]), far)


def _committed(blinders, tel):
    """The verified disclosures a blinded update on ``tel`` commits to, in the order given, or
    ``None`` where there were none or there is no chain to commit to them (@00f7u87n).

    ``vetBinds`` ignores a disclosure it does not need, and a direct credential, near or far,
    reads none at all, so a disclosure that rode along verified nothing, and a holder regranting
    from the result or from its retained copy must not pass it on.
    """
    if blinders is None or tel is None:
        return None
    _, updates = verifying._chain(bytes(tel))
    committed = {update.sad["b"] for update in updates if update.ilk == Ilks.bup}
    return [one for one in blinders if one.said in committed]


def _streamed(blinders) -> bytes | None:
    """Disclosures as one CESR stream, or ``None`` for none."""
    return None if blinders is None else _stream(blinders)


def _stream(blinders) -> bytes:
    """Parsed disclosures as the CESR stream a holder keeps and regrants with."""
    from . import blinding

    return blinding.stream(blinders)


def _origin(attributes: Mapping) -> str | None:
    """The one SAID a grant's ``a.o`` names, or ``None`` when it is not #1643's one-item list.

    Shared with ``grouping``, which reads the same field when it describes a joint grant, so the
    two readers cannot disagree about what counts as a named origin (@2ezf0mns).
    """
    origin = attributes.get("o")
    if isinstance(origin, list) and len(origin) == 1 and isinstance(origin[0], str):
        return origin[0]
    return None


def _signatures(dom, sender: str):
    """Every indexed signature the artifact carries for its own sender, in wire order.

    A grant with none is not short of a threshold; it is a message whose sender did not sign it,
    which is a different fault and reads as one.
    """
    signed = [siger for prefixer, _, _, sigers in dom.tsgs
              if prefixer.qb64 == sender for siger in sigers]
    if not signed:
        raise errors.MALFORMED_GRANT(
            cause="no indexed signature group by the grant's own sender — whoever signed "
                  "this, it was not who it says sent it",
        )
    return signed
