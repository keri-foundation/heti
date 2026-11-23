"""Building, signing and submitting the events of an identifier an external signer holds.

keripy's ``Hab`` builds, signs and stores an event in one synchronous call with the keystore inside
it, so an awaited signer cannot sit in the middle (@0kzj6lfu). An identifier with an external
signer is therefore keripy's ``SignifyHab``, whose ``incept``, ``interact`` and ``rotate`` take an
event that is already built and signed, and heti does the building the way signify-ts does: read
the key state, build the event on it, await the signature holding no lock, verify it, and submit
under the identifier's lock, refusing if the key history moved meanwhile.

Nothing here falls back to a key in the keystore, because there is none: ``SignifyHab.sign``
raises, and that is the backstop under every refusal (@57vqcqh6).
"""

from __future__ import annotations

import asyncio
import secrets
from dataclasses import dataclass

from keri.app import habbing
from keri.core import Diger, MtrDex, Number, Siger, Verfer, eventing, messagize
from keri.core.indexing import IdrDex
from keri.kering import Ilks, Kinds, TraitDex, Vrsn_2_0

from . import errors, signers

_SIGNATURE_CODES = {
    MtrDex.Ed25519: IdrDex.Ed25519_Sig,
    MtrDex.ECDSA_256r1: IdrDex.ECDSA_256r1_Sig,
}
"""The transferable key codes heti accepts from a signer, and the indexed signature each makes.

One key per identifier in v1 (@5t0f8uuy); multi-key signers are ~4u3u."""


@dataclass(frozen=True)
class Binding:
    """A signer, bound to one identifier for the life of one open lockbox (@5t0f8uuy)."""

    signer: signers.ExternalSigner
    timeout: float | None


def bind(signer, timeout) -> Binding:
    """Check what a caller passed as a signer and its deadline, and bind them."""
    if not isinstance(signer, signers.ExternalSigner):
        raise TypeError(f"signer must implement heti's Signer protocol, not be a "
                        f"{type(signer).__name__}")
    if timeout is not None and (not isinstance(timeout, (int, float))
                                or isinstance(timeout, bool) or timeout <= 0):
        raise ValueError(f"signer_timeout must be a positive number of seconds or None, "
                         f"not {timeout!r}")
    return Binding(signer=signer, timeout=None if timeout is None else float(timeout))


def is_external(hab) -> bool:
    """Whether an identifier's keys are held outside this lockbox."""
    return isinstance(hab, habbing.SignifyHab)


def bound(box, aid: str) -> Binding:
    """The signer attached for ``aid`` in this session, refused by name when there is none."""
    binding = box._signers.get(aid)
    if binding is None:
        raise errors.SIGNER_DETACHED(aid=aid)
    return binding


async def _ask(binding: Binding, call):
    """Await one signer operation, under its deadline, with every failure carrying a code.

    A ``BakoboError`` is the signer's own word and passes through. Anything else is the signer
    failing in a way heti cannot classify, which a caller may retry; cancellation is the caller's
    and is never swallowed.
    """
    try:
        if binding.timeout is None:
            return await call()
        return await asyncio.wait_for(call(), binding.timeout)
    except errors.BakoboError:
        raise
    except TimeoutError:
        raise errors.SIGNER_TIMEOUT() from None
    except Exception as failure:
        raise errors.SIGNER_UNAVAILABLE(cause=f"{type(failure).__name__}: {failure}") from failure


def _verfer(verkey) -> Verfer:
    """A signer's public key, refused unless it is one heti can commit an identifier to."""
    try:
        verfer = Verfer(qb64=verkey)
    except Exception:
        raise errors.SIGNER_KEYS_MISMATCH(cause="its current key is not a public key") from None
    if verfer.code not in _SIGNATURE_CODES:
        raise errors.SIGNER_KEYS_MISMATCH(
            cause="its current key is not a transferable Ed25519 or P-256 key")
    return verfer


async def _keys(binding: Binding, call, *, none: bool = False):
    """One of the signer's reports of its keys, refused unless it is one heti can build on.

    The signer is outside heti, so what it returns is checked as carefully as what it raises: a
    reply of the wrong shape is a coded refusal, never an ``AttributeError`` from deeper in.
    ``none`` admits ``keys()``'s answer before inception.
    """
    held = await _ask(binding, call)
    if held is None and none:
        return None
    if not isinstance(held, signers.SignerKeys):
        raise errors.SIGNER_KEYS_MISMATCH(
            cause=f"it answered with a {type(held).__name__}, not SignerKeys")
    # Canonical, and a plain str, since a subclass could answer the comparison itself. CESR
    # parsing reads a valid prefix and ignores what trails it, and the key history stores the
    # parsed value, so anything else would commit the identifier to a value the signer never
    # reports again and strand it at its first rotation.
    if type(held.verkey) is not str or _verfer(held.verkey).qb64 != held.verkey:
        raise errors.SIGNER_KEYS_MISMATCH(cause="its current key is not a canonical public key")
    if held.next_digest is not None:
        try:
            diger = Diger(qb64=held.next_digest) if type(held.next_digest) is str else None
        except Exception:
            diger = None
        if (diger is None or diger.qb64 != held.next_digest
                or diger.code != signers.NEXT_DIGEST_CODE):
            raise errors.SIGNER_KEYS_MISMATCH(
                cause="its next-key commitment is not a canonical Blake3-256 digest")
    return held


async def signature(binding: Binding, verkey: str, data: bytes) -> Siger:
    """The signer's signature over ``data``, verified against ``verkey`` before anyone sees it."""
    raw = await _ask(binding, lambda: binding.signer.sign(data=bytes(data)))
    verfer = _verfer(verkey)
    # keripy's verify answers False for a signature of any length rather than raising.
    if not (isinstance(raw, (bytes, bytearray)) and verfer.verify(sig=bytes(raw), ser=data)):
        raise errors.SIGNER_SIGNATURE(verkey=verkey)
    return Siger(raw=bytes(raw), code=_SIGNATURE_CODES[verfer.code], index=0, verfer=verfer)


async def current(box, aid: str, data: bytes):
    """The signer's signature over ``data`` by the current key, and the establishment it names.

    Refused with ``KEL_MOVED`` if an establishment event changed the key while the signer was
    signing: the signature would name an event the key history has moved past, and a verifier
    reading current key state would refuse it (@57vqcqh6).
    """
    hab = box._hab(aid)
    last = hab.kever.lastEst
    try:
        siger = await signature(bound(box, aid), hab.kever.verfers[0].qb64, data)
    except errors.BakoboError as failure:
        # A signer that rotated meanwhile signs with its new key, which fails against the old one;
        # that is the race, which a retry resolves, not a signer that cannot sign.
        if failure.code == errors.SIGNER_SIGNATURE.code and hab.kever.lastEst.d != last.d:
            raise errors.KEL_MOVED(aid=aid, sn=last.s) from None
        raise
    if hab.kever.lastEst.d != last.d:
        raise errors.KEL_MOVED(aid=aid, sn=last.s)
    return siger, last


async def signed_exn(box, aid: str, serder, *, nests=None) -> bytes:
    """An exn signed by the external signer, messagized as keripy's ``ipexing._sign`` does it.

    Only the signature differs from the keystore path: a transferable signature group naming the
    establishment event that holds the signing key, and the nested substreams after it.
    """
    siger, last = await current(box, aid, bytes(serder.raw))
    kever = box._hab(aid).kever
    return bytes(messagize(serder=serder,
                           tsgs=[(kever.prefixer, Number(sn=last.s), Diger(qb64=last.d), [siger])],
                           nests=nests or None, framed=False, gvrsn=Vrsn_2_0))


def _demand_unmoved(hab, sn: int, prior: str) -> None:
    if hab.kever.sner.num != sn or hab.kever.serder.said != prior:
        raise errors.KEL_MOVED(aid=hab.pre, sn=sn)


# --- inception ---

async def incept(box, *, binding: Binding, wits, toad: int, establishment_only: bool,
                 do_not_delegate: bool, delegator: str | None = None) -> str:
    """Make a new identifier from the signer's keys, and return its prefix.

    With a ``delegator`` the event is a ``dip`` naming it, which keripy accepts locally because a
    SignifyHab is locally owned, so the identifier exists unapproved as @8vhr5458 says it should.
    The signer is asked nothing different: delegation is in the event, not the key (@02wuqkny).

    JSON, as keripy's own ``Hab`` makes it: the fork's ``eventing.incept`` defaults a v2 event to
    native CESR, which heti's witnesses refuse to read as a message, and every later event of the
    identifier inherits the kind its inception chose.
    """
    if await _keys(binding, binding.signer.keys, none=True) is not None:
        raise errors.SIGNER_KEYS_MISMATCH(
            cause="it already holds keys, and a new identifier's keys must be new")
    made = await _keys(binding, binding.signer.incept)
    if made.next_digest is None:
        raise errors.SIGNER_KEYS_MISMATCH(cause="it committed to no next key")
    cnfg = []
    if establishment_only:
        cnfg.append(TraitDex.EstOnly)
    if do_not_delegate:
        cnfg.append(TraitDex.DoNotDelegate)
    serder = eventing.incept(keys=[made.verkey], isith="1", ndigs=[made.next_digest], nsith="1",
                             toad=toad, wits=list(wits), cnfg=cnfg, code=MtrDex.Blake3_256,
                             kind=Kinds.json, delpre=delegator)
    siger = await signature(binding, made.verkey, serder.raw)
    with box._locks.environment:
        hab = box._hby.makeSignifyHab(name=secrets.token_urlsafe(9), serder=serder,
                                      sigers=[siger])
    return hab.pre


# --- attaching a signer to an identifier that already exists ---

def _committed(kever) -> tuple[str, ...]:
    return tuple(diger.qb64 for diger in kever.ndigers)


def _in_step(held, kever) -> bool:
    """The signer stands exactly where the key history does."""
    upcoming = () if held.next_digest is None else (held.next_digest,)
    return held.verkey == kever.verfers[0].qb64 and upcoming == _committed(kever)


def _ahead(held, kever) -> bool:
    """The signer promoted the committed next key, and the rotation revealing it never landed."""
    return signers.digest_of(held.verkey) in _committed(kever)


async def demand_matches(hab, binding: Binding) -> None:
    """Refuse a signer that is neither in step with the key history nor one rotation ahead."""
    held = await _keys(binding, binding.signer.keys, none=True)
    if held is None:
        raise errors.SIGNER_KEYS_MISMATCH(cause="it holds no keys yet")
    if not (_in_step(held, hab.kever) or _ahead(held, hab.kever)):
        raise errors.SIGNER_KEYS_MISMATCH(
            cause="neither its current key nor the one it promoted is in this key history")


# --- interaction ---

async def interact(box, aid: str, anchored) -> int:
    """Write one interaction event carrying ``anchored``, signed by the attached signer.

    Returns its sn once the event is in the local key history, before any witness has seen it.
    This is the one place an external identifier's interaction event is written, so the coalescing
    leader (@69ln7vtw) reaches it once per batch through ``OwnFacet._write_interaction``.
    """
    binding = bound(box, aid)
    hab = box._hab(aid)
    kever = hab.kever
    sn, prior = kever.sner.num, kever.serder.said
    serder = eventing.interact(pre=aid, dig=prior, sn=sn + 1, data=list(anchored),
                               version=kever.serder.pvrsn, kind=kever.serder.kind)
    siger = await signature(binding, kever.verfers[0].qb64, serder.raw)
    with box._locks.for_aid(aid):
        _demand_unmoved(hab, sn, prior)
        hab.interact(serder=serder, sigers=[siger])
        return hab.kever.sner.num


# --- rotation, and abandonment, which is a rotation to nothing ---

async def rotate(box, aid: str, *, toad: int, cuts=(), adds=(), last: bool = False) -> None:
    """Rotate to the signer's committed next key, or finish a rotation it already promoted.

    A signer that promoted but whose event never landed is recognized by its current key hashing
    to the committed digest, and the rotation is finished without promoting again (@5t0f8uuy).
    The promotion names the key it replaces, so a signer asked twice from the same state (two
    rotations at once, or a retry racing one a deadline abandoned) promotes once and refuses the
    other, which then finds the signer one rotation ahead and finishes from there.

    A delegated identifier's rotation is a ``drt``, which its delegator must seal (@02wuqkny).
    """
    binding = bound(box, aid)
    hab = box._hab(aid)
    kever = hab.kever
    sn, prior = kever.sner.num, kever.serder.said
    current = kever.verfers[0].qb64
    held = await _keys(binding, binding.signer.keys, none=True)
    if held is not None and _ahead(held, kever) and (held.next_digest is None) == last:
        promoted = held
    elif held is not None and _in_step(held, kever):
        promoted = await _keys(binding,
                               lambda: binding.signer.rotate(current=current, last=last))
        if not _ahead(promoted, kever) or (promoted.next_digest is None) != last:
            raise errors.SIGNER_KEYS_MISMATCH(
                cause="the key it promoted is not the one this key history committed to")
    else:
        raise errors.SIGNER_KEYS_MISMATCH(
            cause="it stands neither where this key history does nor one rotation ahead")
    upcoming = [] if last else [promoted.next_digest]
    serder = eventing.rotate(pre=aid, keys=[promoted.verkey], dig=prior, sn=sn + 1, isith="1",
                             ndigs=upcoming, nsith="0" if last else "1", toad=toad,
                             wits=list(kever.wits), cuts=list(cuts or ()), adds=list(adds or ()),
                             version=kever.serder.pvrsn, kind=kever.serder.kind,
                             ilk=Ilks.rot if kever.delpre is None else Ilks.drt)
    siger = await signature(binding, promoted.verkey, serder.raw)
    with box._locks.for_aid(aid):
        _demand_unmoved(hab, sn, prior)
        hab.rotate(serder=serder, sigers=[siger])
