"""A credential registry's salt: held by the issuer, handed to the issuee, used to blind state.

Every registry heti issues is one credential's, and its state is committed only as blinded
updates (``bup``), each a ``Blinder`` derived from the registry's salt with the event's sequence
number as the path (keri/core/structing.py ``Blinder.blind``). The decision is in ``this.i``
beneath @895yr58n (tick 7vhf).

The salt is the one secret here. The issuer holds it encrypted under the keystore's own encrypter,
as keripy holds its salts, and no API returns it in plaintext. The issuee is the designated
discloser and receives it once, sealed to each of its current keys, so it can derive any blinder on
its own registry without asking the issuer per event.
"""

from __future__ import annotations

from dataclasses import dataclass

from keri.core import Blinder, MtrDex
from keri.core.signing import Encrypter, Salter

from . import errors
from .credentials import _Blobs


@dataclass(frozen=True)
class _Salts:
    salts: _Blobs


def store(*, reger) -> _Salts:
    """The salt sub-db, beside the registry events it blinds: keyed by registry SAID, holding
    the salt as an X25519 cipher under the keystore's own encryption key."""
    return _Salts(salts=_Blobs(db=reger, subkey="ksal."))


def mint() -> str:
    """A fresh registry salt, qb64."""
    return Salter().qb64


def keep(*, lockbox, regid: str, salt: str) -> None:
    """Hold ``salt`` for ``regid``, encrypted. Pinned, so keeping it twice keeps one copy."""
    encrypter = lockbox._hby.mgr.encrypter
    cipher = encrypter.encrypt(ser=salt, code=MtrDex.X25519_Cipher_Salt)
    store(reger=lockbox._reger).salts.pin(keys=(regid,), val=cipher.qb64b)


def salt(*, lockbox, regid: str) -> str:
    """The salt this lockbox holds for ``regid``, decrypted for the moment it is used."""
    held = store(reger=lockbox._reger).salts.get(keys=(regid,))
    if held is None:
        raise errors.NO_REGISTRY_SALT(regid=regid)
    return lockbox._hby.mgr.decrypter.decrypt(qb64=bytes(held)).qb64


def blind(*, salt: str, sn: int, acdc: str = "", state: str = "") -> Blinder:
    """The blinder for one update: keripy's own derivation, with the sequence number as path."""
    return Blinder.blind(salt=salt, sn=sn, acdc=acdc, state=state)


def sealed(*, keys, salt: str) -> tuple[str, ...]:
    """``salt`` sealed to each of an issuee's current keys, as X25519 sealed-box ciphers.

    Each key's holder alone can open its copy. A key with no X25519 form — anything but
    Ed25519 — is refused by name, since the handoff cannot be made to it.
    """
    ciphers = []
    for key in keys:
        try:
            encrypter = Encrypter(verkey=key)
        except Exception:
            raise errors.UNSEALABLE_ISSUEE(key=key) from None
        ciphers.append(encrypter.encrypt(ser=salt, code=MtrDex.X25519_Cipher_Salt).qb64)
    return tuple(ciphers)


def disclosed(*, salt: str, said: str, updates) -> list[Blinder]:
    """The disclosure for every blinded update in ``updates``, rebuilt from the registry's salt.

    Each update commits to one blinder, derived at its own sequence number from one of the
    states a credential's registry can be in: ``said`` issued, ``said`` revoked, or nothing at
    all (churn). The candidate whose SAID matches the update's ``b`` is its disclosure. An update
    none of them reproduces is left out, and a verifier then refuses for want of it, which is the
    fail-closed outcome rather than a guessed state.
    """
    from keri.kering import Ilks

    from .registries import ISSUED, REVOKED

    blinders = []
    for update in updates:
        if update.ilk != Ilks.bup:
            continue
        sn = int(update.sad["n"], 16)
        for acdc, state in ((said, ISSUED), (said, REVOKED), ("", "")):
            candidate = blind(salt=salt, sn=sn, acdc=acdc, state=state)
            if candidate.said == update.sad["b"]:
                blinders.append(candidate)
                break
    return blinders


def standing(*, salt: str, said: str, updates) -> str | None:
    """The state the latest non-vacuous update commits ``said`` to, read through churn, or
    None when no update binds it."""
    for blinder in reversed(disclosed(salt=salt, said=said, updates=updates)):
        if blinder.crew.td:
            return blinder.crew.ts
    return None
