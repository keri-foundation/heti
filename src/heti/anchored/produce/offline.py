"""Admitting a grant presented face to face, with no network (@8wvrnmd3, @4y3slxc2).

The online admit gathers the presenter's KEL and reads the holder's TEL; neither is possible here.
So this is the online admit with two sources swapped and one check added. The presenter's key
history comes from the presentation itself and is replayed into this lockbox like any gathered
KEL, with the honest caveat that nothing offline shows it is current. The credential's registry
state comes from the verifier's own Observer, under the caller's freshness bound, exactly as
``verify_current_acdc`` takes it (@347crmn4). And the grant must sign the challenge the verifier's
engagement showed, so a recorded presentation cannot be replayed.

Everything else is the online path's own code, called rather than copied: the grant parse and
substream matching (``ipex._exn``, ``ipex._carried``), the signature check against the sender's
current key state, the verify itself, and the presenter-binding check. The issuer's KEL is what
the verifier last learned within ``recency``, from a gather or its watcher: whatever the lockbox's
key-state policy says, the offline admit plans ``UseHeld`` alone, so it asks nobody (@58m9nwx0).

Nothing is retained. A verifier is not the issuee, and a log of presentations received is the
correlation store the online admit declines to keep for the same reason.
"""

from __future__ import annotations

import hmac
import time
from dataclasses import dataclass

from keri.acdc import ipexing
from keri.core import Parser
from keri.kering import Ilks, Vrsn_2_0

from heti.anchored.consume.resolve import meets_threshold, read_key_state, satisfied_by

from . import errors, ipex, keystate, verifying
from . import lockbox as boxing
from .observed import current_age

__all__ = ["OfflineAdmitResult", "PRESENTED"]

PRESENTED = "presented"
"""The presenter's key state as an offline admit knows it: from the KEL the presenter supplied,
self-certifying but not shown current. A rotation the presenter made after a key compromise is
invisible until the verifier is next online (@8wvrnmd3)."""

_KEL_LIMIT = boxing.FETCH_CAP
"""The largest presenter KEL read: the bound any heti fetch door puts on a KEL it gathers."""

_ESTABLISHING = (Ilks.icp, Ilks.rot, Ilks.ixn)
"""The events a presenter's own KEL may hold offline. Delegated inception and rotation are
refused by name: verifying them needs the delegator's KEL too, which v1 does not carry."""


@dataclass(frozen=True)
class OfflineAdmitResult:
    """What an offline admit produced: the online result's facts, plus the two it qualifies."""

    admit: bytes
    """The signed admit exn, genus-pinned: the receipt, for the caller to convey or keep."""

    verdict: object
    """The :class:`~heti.anchored.produce.AcdcVerdict`, judged on the Observer's registry state."""

    presenter: str | None
    """The AID proven to have presented a targeted credential, or None for an affidavit."""

    presenter_key_state: str
    """Always :data:`PRESENTED`: where the presenter's key state came from, said rather than
    implied, so no caller mistakes it for a gathered observation."""

    registry_age: float
    """Seconds since the verifier's Observer last heard from the Registrar, at admit time."""

    acdc: bytes
    blinders: bytes | None
    """The disclosures the credential was verified with, as one CESR stream, or ``None`` where
    there were none — the online result's field of the same name (@9zc89rwz)."""

    issuer: str
    issuee: str | None
    grant_said: str
    recipient: str


async def admit_offline(*, facet, grant, kel, challenge, source, freshness, recency, timeout,
                        message, now=time.time) -> OfflineAdmitResult:
    """The body of :meth:`OwnFacet.admit_offline`."""
    lockbox = facet._lockbox
    lockbox._open_or_raise()
    if not isinstance(grant, (bytes, bytearray)) or not isinstance(kel, (bytes, bytearray)):
        raise TypeError("grant and kel are conveyed as bytes, the way they arrived.")
    if not isinstance(challenge, str) or not challenge:
        raise TypeError("challenge is the engagement's nonce, a non-empty str.")
    if not isinstance(message, str):
        raise TypeError(f"message must be a str, not {type(message).__name__}")
    if isinstance(freshness, bool) or not isinstance(freshness, (int, float)) or \
            not 0 < freshness < float("inf"):
        raise TypeError("freshness is required: a positive, finite number of seconds")

    # Integrity and addressing first, before anything is replayed or read (I9, @2lkvruwz).
    dom = ipex._exn(bytes(grant))
    acdc, tel, far = ipex._carried(dom)
    recipient = dom.serder.sad.get("ri", "")
    if recipient != facet.aid:
        raise errors.GRANT_MISADDRESSED(recipient=recipient, aid=facet.aid)
    answered = dom.serder.sad["a"].get("challenge")
    if not isinstance(answered, str) or \
            not hmac.compare_digest(answered.encode(), challenge.encode()):
        raise errors.GRANT_CHALLENGE_MISMATCH()
    sender = dom.serder.sad["i"]

    _replay_presenter(lockbox, sender, bytes(kel))
    state = read_key_state(lockbox._hby.kevers[sender].state())
    signed = ipex._signatures(dom, sender)
    satisfied = satisfied_by(state, bytes(dom.serder.raw), [siger.qb64 for siger in signed])
    if not satisfied:
        raise errors.GRANT_SIG_MISMATCH(aid=sender)
    if not meets_threshold(state, satisfied):
        raise errors.GRANT_SHORT_OFFLINE(aid=sender)

    credential = verifying._acdc(acdc)
    regid = credential.sad.get("rd")
    if not regid:
        raise errors.NO_REGISTRY(said=credential.said)
    observed = await source.read(regid=regid)
    if observed.gap:
        raise errors.OBSERVER_GAP()
    age = current_age(observed, freshness=freshness, now=now(), url=source.url)

    _, blinders = ipex._blinding(dom, facet=facet, credential=credential, tel=tel, blinders=None)
    blinders = verifying._disclosures(blinders)
    held = verifying._PLANNED.set((keystate.UseHeld(),))
    try:
        verdict = await verifying.verify(lockbox=lockbox, acdc=acdc, tel=observed.chain,
                                         recency=recency, timeout=timeout, far=far,
                                         blinders=blinders)
    finally:
        verifying._PLANNED.reset(held)
    issuer, issuee = credential.sad["i"], ipex.bound_issuee(credential)
    if issuee is not None and sender not in (issuee, issuer):
        raise errors.STRANGER_PRESENTER(presenter=sender, issuee=issuee, issuer=issuer)

    ipex._demand_issued(credential, verdict, sender=sender, issuee=issuee, aid=facet.aid)

    facet._demand_approved()
    hab = lockbox._hab(facet.aid)
    body, anchored = ipex.admit_body(hab, message=message, grant=dom.serder)
    return OfflineAdmitResult(
        admit=ipex._GENUS + bytes(ipexing._sign(hab=hab, serder=body, anchor=anchored)),
        verdict=verdict,
        presenter=sender if issuee is not None else None, presenter_key_state=PRESENTED,
        registry_age=age, acdc=acdc,
        blinders=ipex._streamed(ipex._committed(blinders, observed.chain)),
        issuer=issuer, issuee=issuee,
        grant_said=dom.serder.said, recipient=recipient,
    )


def _replay_presenter(lockbox, sender: str, kel: bytes) -> None:
    """Replay the presenter's KEL into this lockbox, or refuse the presentation by name.

    Every event is checked to be the sender's own before any of it is replayed: a presentation
    that could plant events for other identifiers in the verifier's store — a duplicitous issuer
    rotation, say — would turn a face-to-face exchange into a way to poison it.
    """
    if len(kel) > _KEL_LIMIT:
        raise errors.PRESENTER_KEL_UNVERIFIED(
            aid=sender, cause=f"it is {len(kel)} bytes, over the {_KEL_LIMIT}-byte bound")
    body = kel[len(ipex._GENUS):] if kel.startswith(ipex._GENUS) else kel
    doms = Parser(version=Vrsn_2_0).parse(ims=bytearray(body), framed=True, processive=False)
    if not doms:
        raise errors.PRESENTER_KEL_UNVERIFIED(aid=sender, cause="it does not parse as key events")
    for dom in doms:
        sad = dom.serder.sad
        if sad.get("t") in (Ilks.dip, Ilks.drt):
            raise errors.PRESENTER_KEL_UNVERIFIED(
                aid=sender, cause="the presenter is delegated, which offline does not support yet")
        if sad.get("t") not in _ESTABLISHING or sad.get("i") != sender:
            raise errors.PRESENTER_KEL_UNVERIFIED(
                aid=sender, cause=f"it carries a {sad.get('t')} event for {sad.get('i')}")
    with lockbox._locks.environment:
        boxing._absorb_replies(lockbox._hby.db, kel)
        try:
            lockbox._established(sender)
        except errors.BakoboError as failure:
            if failure.code != errors.MISSING_KEL.code:
                raise
            raise errors.PRESENTER_KEL_UNVERIFIED(
                aid=sender, cause="no event in it verified") from None
