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

import asyncio
import concurrent.futures
import functools
import os
import threading
from dataclasses import dataclass

from keri.core import Blinder, BlindState, MtrDex
from keri.core.signing import Decrypter, Encrypter, Salter

from . import errors, external
from .credentials import _Blobs


@dataclass(frozen=True)
class _Salts:
    salts: _Blobs
    pending: _Blobs


def store(*, reger) -> _Salts:
    """The salt sub-db, beside the registry events it blinds: keyed by the facet that holds it
    and the registry SAID, holding the salt as an X25519 cipher under the keystore's own
    encryption key. Keyed by facet because an issuer and its issuee may share a lockbox, and
    each holds its copy by its own right."""
    return _Salts(salts=_Blobs(db=reger, subkey="ksal."),
                  pending=_Blobs(db=reger, subkey="kpis."))


def begin(*, lockbox, aid: str, said: str) -> None:
    """Mark ``said`` as an issue ``aid`` has in flight, until :func:`finish` clears it.

    Keyed by the credential as well as the facet, so concurrent issues on one facet each keep a
    marker of their own (@6x3jtpzh)."""
    store(reger=lockbox._reger).pending.pin(keys=(aid, said), val=said.encode())


def finish(*, lockbox, aid: str, said: str) -> None:
    """Clear ``aid``'s in-flight issue of ``said``, and no other."""
    store(reger=lockbox._reger).pending.rem(keys=(aid, said))


def in_flight(*, lockbox, aid: str) -> tuple[str, ...]:
    """The SAIDs of every issue ``aid`` has in flight, running or left by an interrupted call.

    A marker an earlier build pinned under ``aid`` alone is re-keyed the first time it is read, so
    an issue a crash interrupted under that build is still reconciled (@6x3jtpzh)."""
    pending = store(reger=lockbox._reger).pending
    legacy = pending.get(keys=(aid,))
    if legacy is not None:
        pending.pin(keys=(aid, legacy.decode()), val=legacy)
        pending.rem(keys=(aid,))
    return tuple(said.decode() for _, said in pending.getTopItemIter(keys=(aid,), topive=True))


def mint() -> str:
    """A fresh registry salt, qb64."""
    return Salter().qb64


def keep(*, lockbox, aid: str, regid: str, salt: str) -> None:
    """Hold ``salt`` for ``regid`` on behalf of ``aid``, encrypted. Pinned, so keeping it twice
    keeps one copy."""
    encrypter = lockbox._hby.mgr.encrypter
    cipher = encrypter.encrypt(ser=salt, code=MtrDex.X25519_Cipher_Salt)
    store(reger=lockbox._reger).salts.pin(keys=(aid, regid), val=cipher.qb64b)


def held(*, lockbox, aid: str, regid: str) -> str | None:
    """The salt ``aid`` holds for ``regid``, decrypted for the moment it is used, or None."""
    cipher = store(reger=lockbox._reger).salts.get(keys=(aid, regid))
    if cipher is None:
        return None
    return lockbox._hby.mgr.decrypter.decrypt(qb64=bytes(cipher)).qb64


def salt(*, lockbox, aid: str, regid: str) -> str:
    """The salt ``aid`` holds for ``regid``, refused by name when it holds none."""
    found = held(lockbox=lockbox, aid=aid, regid=regid)
    if found is None:
        raise errors.NO_REGISTRY_SALT(regid=regid)
    return found


BLIND_WORKERS = 4
"""How many derivations run at once in this process (@8nxxzgxj): argon2 holds 64 MiB a call, so
four bounds it at 256 MiB, and lets a busy home blind on about four cores without one home taking
a whole box."""

_POOL: list = []
_POOL_LOCK = threading.Lock()


def _forget_pool() -> None:
    """In a forked child: the parent's pool object survives the fork and its threads do not, so a
    job sent to it would wait forever. The child makes its own on first use (hostile pass on
    heti#75)."""
    global _POOL_LOCK
    _POOL.clear()
    _POOL_LOCK = threading.Lock()


os.register_at_fork(after_in_child=_forget_pool)


def _pool():
    """The process-wide pool, made on first use; its idle threads wait on a queue at no CPU."""
    with _POOL_LOCK:
        if not _POOL:
            _POOL.append(concurrent.futures.ThreadPoolExecutor(
                max_workers=BLIND_WORKERS, thread_name_prefix="heti-blind"))
        return _POOL[0]


async def blind_async(*, salt: str, sn: int, acdc: str = "", state: str = "") -> Blinder:
    """:func:`blind` on the bounded pool, so argon2, which releases the GIL, leaves the loop free.

    Looked up by name when called, so whatever ``blind`` is at that moment is what runs.
    """
    loop = asyncio.get_running_loop()
    return await loop.run_in_executor(
        _pool(), functools.partial(blind, salt=salt, sn=sn, acdc=acdc, state=state))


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


def opened(*, lockbox, aid: str, sealed) -> str | None:
    """The salt in ``sealed``, opened with one of ``aid``'s current private keys, or None.

    Every cipher is tried against every current key, because the issuer sealed to the keys it
    saw and the issuee may since have reordered or rotated some of them; a cipher none of them
    opens is simply not this facet's to read.

    An identifier an external signer holds has no private key here, and is refused by name rather
    than answered from whatever key the keystore might hold under its public key (@0kzj6lfu).
    """
    hab = lockbox._hab(aid)
    if external.is_external(hab):
        raise errors.EXTERNAL_SIGNER_UNSUPPORTED(aid=aid, act="opening a sealed registry salt")
    for verfer in hab.kever.verfers:
        signer = hab.ks.pris.get(verfer.qb64, decrypter=hab.mgr.decrypter)
        if signer is None:
            continue
        decrypter = Decrypter(seed=signer.qb64b)
        for cipher in sealed:
            try:
                # Re-read as a salt, so a sealed value of any other kind opens to nothing.
                return Salter(qb64=decrypter.decrypt(qb64=cipher).qb64).qb64
            except Exception:
                continue
    return None


def _committed(held, said: str) -> dict:
    """The held disclosures keyed by their SAID as recomputed from their fields (@2tr6lhe0).

    A blinder parsed from storage is not verified, so its claimed ``d`` proves nothing about the
    fields beside it; one whose fields do not reproduce its ``d`` is left out. So is one that does
    not name this credential issued. Only heti's own values are held: the blinder it kept when it
    issued the credential, which it derived from this registry's salt at sequence number 1, so
    :func:`disclosed` uses one only for the update at sn 1. A blinder a caller conveys never
    spares a derivation, and neither does anything for a later update (churn, revocation).
    """
    from keri.kering import ValidationError

    from .registries import ISSUED

    verified = {}
    for blinder in held:
        try:
            checked = Blinder(clan=BlindState, qb64b=bytes(blinder.qb64b), saidive=True)
        except ValidationError:
            continue
        if (checked.crew.td, checked.crew.ts) == (said, ISSUED):
            verified[checked.said] = checked
    return verified


def disclosed(*, salt: str, said: str, updates, held=()) -> list[Blinder]:
    """The disclosure for every blinded update in ``updates``, rebuilt from the registry's salt.

    Each update commits to one blinder, derived at its own sequence number from one of the
    states a credential's registry can be in: ``said`` issued, ``said`` revoked, or nothing at
    all (churn). The candidate whose SAID matches the update's ``b`` is its disclosure. An update
    none of them reproduces is left out, and a verifier then refuses for want of it, which is the
    fail-closed outcome rather than a guessed state.

    ``held`` are disclosures already in hand; an update one of them answers, by its recomputed
    SAID, takes it rather than being derived again (@2tr6lhe0).
    """
    from keri.kering import Ilks

    from .registries import ISSUED, REVOKED

    blinders, known = [], _committed(held, said)
    for update in updates:
        if update.ilk != Ilks.bup:
            continue
        if update.sad["b"] in known and int(update.sad["n"], 16) == 1:
            # Already in hand and verified: the same bytes derivation would select, without
            # another argon2 pass (@2tr6lhe0).
            blinders.append(known[update.sad["b"]])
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


def needed(blinders) -> list[Blinder]:
    """The suffix of ``blinders``, oldest first, that a verifier needs: the latest non-vacuous
    disclosure and every churn after it (keripy ``vetBinds``). Earlier history stays private."""
    blinders = list(blinders)
    for index in range(len(blinders) - 1, -1, -1):
        if blinders[index].crew.td:
            return blinders[index:]
    return blinders


def stream(blinders) -> bytes:
    """Disclosures as one CESR stream, the form they are kept and conveyed in."""
    return b"".join(blinder.qb64b for blinder in blinders)


def parsed(value) -> list[Blinder]:
    """Disclosures out of a Blinder, an iterable of them, or their CESR text or bytes."""
    if isinstance(value, Blinder):
        return [value]
    if isinstance(value, (str, bytes, bytearray)):
        ims = bytearray(value.encode() if isinstance(value, str) else value)
        blinders = []
        while ims:
            blinders.append(Blinder(clan=BlindState, qb64b=ims, strip=True))
        return blinders
    return [one for each in value for one in parsed(each)]
