"""Offline face-to-face presentation: an engagement, a sealed answer, and an admit with no network.

why-acdc G18 (tick 6u32), answering Utah SEDI-SDI-06: a presentation in person must not depend on
any other network service. The decisions are @8wvrnmd3 (the bundle is a challenged IPEX grant and
the holder's KEL), @4y3slxc2 (freshness is the verifier's own Observer and KEL gathers) and
@0d2clccd (heti's own engagement, sealed to a one-time key). This package is the transport-facing
half; the admit itself is :meth:`heti.anchored.produce.OwnFacet.admit_offline`.

The flow, verifier first::

    engagement = Engagement.create(verifier=verifier.aid)      # show engagement.encode() as a QR
    offer = Offer.decode(text)                                 # the holder reads it
    sealed = present(holder, offer=offer, acdc=acdc, tel=tel)  # and answers, by QR or BLE
    result = await admit(verifier, presentation=sealed, engagement=engagement,
                         source=observer, freshness=..., recency=...)
"""

from __future__ import annotations

from . import errors, qr
from .engagement import Engagement, Offer, pack, seal, unpack

__all__ = ["Engagement", "Offer", "admit", "errors", "pack", "present", "qr", "seal", "unpack"]


def present(facet, *, offer: Offer, acdc: bytes, tel: bytes | None, far=None, blinders=None,
            message: str = "") -> bytes:
    """The holder's answer to ``offer``: a grant signing its challenge, with this facet's KEL,
    sealed to its one-time key. Local signing only; nothing here touches a network."""
    grant = facet.grant(acdc=acdc, tel=tel, recipient=offer.verifier, far=far,
                        message=message, blinders=blinders, challenge=offer.challenge)
    return seal(pack(grant=grant, kel=facet.kel()), key=offer.key)


async def admit(facet, *, presentation: bytes, engagement: Engagement, source, freshness,
                recency, timeout: float | None = None, message: str = ""):
    """The verifier's side: open the presentation with ``engagement`` and admit what is inside."""
    with engagement.answering():
        grant, kel = engagement.open(presentation)
        return await facet.admit_offline(grant=grant, kel=kel, challenge=engagement.challenge,
                                         source=source, freshness=freshness, recency=recency,
                                         timeout=timeout, message=message)
