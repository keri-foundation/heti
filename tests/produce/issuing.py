"""What a test needs now that every registry is one credential's own, its state blinded.

The public registry a person created and issued many credentials into is retired (@7dcltme4,
@52nmpc23): ``OwnFacet.issue`` incepts a registry per credential and commits its state only as
blinded ``bup`` updates, and a verifier reads that state through a disclosure. These are the few
moves the suite keeps reaching for — a hand-built registry to grow chains on, the seal heti
anchors registry events with, and the disclosures an issuer can give for what it issued.
"""

from keri.acdc import messaging
from keri.core.signing import Salter
from keri.help import nowIso8601

from heti.anchored.produce import credentials


def tel_seal(event) -> dict:
    """The ``{i, s, d}`` seal heti anchors a registry event with, ``i`` naming its registry."""
    regid = event.said if event.ilk == "rip" else event.sad["rd"]
    return {"i": regid, "s": event.sad["n"], "d": event.said}


async def raw_registry(facet, *, stamp=None):
    """A registry inception anchored in ``facet``'s KEL, ingested nowhere.

    For a test that builds its chain by hand — a malformed update, a fork, a retired ``upd`` —
    where heti's own issuer would refuse to produce the bytes. A verifier needs only the anchors
    in the issuer's KEL, so nothing here touches the lockbox's registry store.
    """
    rip = messaging.regcept(israid=facet.aid, uuid=Salter().qb64, stamp=stamp or nowIso8601())
    await facet.anchor(seals=(tel_seal(rip),))
    return rip


def disclosures(facet, said: str) -> bytes | None:
    """What ``facet``, the credential's issuer, can disclose about its state right now.

    Derived from the salt the issuer keeps, so a chain grown by a revocation or a churn is
    covered without anybody having conveyed a disclosure.
    """
    (kept,) = [entry for entry in facet.credentials(role="issued") if entry.said == said]
    return credentials.disclosures(lockbox=facet._lockbox, aid=facet.aid, acdc=kept.acdc,
                                   tel=kept.tel, kept=kept.blinders)
