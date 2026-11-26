"""Quarantined KERI 1.x holder for a Signify-created identifier."""

from __future__ import annotations

import os
import pathlib
import re
import shutil
import threading
from contextlib import ExitStack
from dataclasses import dataclass
from typing import Self

from keri import kering
from keri.app import configing, habbing, keeping
from keri.core import coring, eventing, parsing, routing, scheming, serdering, signing
from keri.db import basing, subing
from keri.vc import protocoling
from keri.vdr import eventing as vdr_eventing
from keri.vdr import verifying

from heti.anchored import stores
from heti.anchored.produce import errors as holder_errors
from heti.errors import ErrorCode

MAX_STREAM = 1024 * 1024
_BRAN = re.compile(r"[A-Za-z0-9_-]{21}\Z")
_SXLT = re.compile(r"1AAH[A-Za-z0-9_-]{96}\Z")
_NAME = "holder"
_VERSION_2 = re.compile(rb'"v":"(?:KERI|ACDC)[A-Z]')
_OPENING = threading.Lock()

BRAN_MALFORMED = ErrorCode(
    "e.input.format.signify-bran.f",
    "I cannot derive Signify keys from a malformed recovery bran.",
)
SEALED_SALT_UNOPENED = ErrorCode(
    "e.proof.signify-salt.seal.f",
    "I cannot open the sealed AID salt with that recovery bran.",
)
KEL_UNVERIFIED = ErrorCode(
    "e.proof.signify-kel.f",
    "I cannot establish a transferable AID from that KERI 1.x key history.",
)
KEYS_DO_NOT_CONTROL = ErrorCode(
    "e.proof.signify-keys.control.f",
    "I cannot find an established AID controlled by the derived signing keys.",
    detail="I cannot find an established AID controlled by the derived signing keys among {prefixes}.",
    args=("prefixes",),
)
ROTATED_UNSUPPORTED = ErrorCode(
    "e.feature.unsupported.signify-rotation.f",
    "I cannot adopt a rotated Signify AID yet.",
)
STREAM_TOO_LARGE = ErrorCode(
    "e.input.range.signify-kel.f",
    "I cannot accept a KERI 1.x key history larger than one MiB.",
)
ISSUEE_MISMATCH = ErrorCode(
    "e.proof.credential.issuee.f",
    "I cannot hold a credential issued to a different AID.",
)
CREDENTIAL_UNVERIFIED = ErrorCode(
    "e.proof.credential.evidence.f",
    "I cannot verify that credential and its issuance evidence.",
)
SCHEMA_MISMATCH = ErrorCode(
    "e.proof.credential.schema-binding.f",
    "I cannot match that credential to a valid supplied schema.",
)
NOT_HELD = ErrorCode(
    "e.state.missing.adopted-aid.f",
    "I cannot hold a credential for an AID this holder has not adopted.",
)
CREDENTIAL_NOT_HELD = ErrorCode(
    "e.state.missing.adopted-credential.f",
    "I cannot grant a credential this AID does not hold.",
)
CREDENTIAL_REVOKED = ErrorCode(
    "e.state.conflict.adopted-credential.revoked.f",
    "I cannot grant a credential its issuer has revoked.",
)


@dataclass(frozen=True)
class SignifyKeys:
    """Plain public derivation results; private seeds stay inside this adapter."""

    salt: str
    current: tuple[str, ...]
    next_digests: tuple[str, ...]


def _signers(bran: str, sxlt: str):
    if not isinstance(bran, str) or _BRAN.fullmatch(bran) is None:
        raise BRAN_MALFORMED()
    if not isinstance(sxlt, str) or _SXLT.fullmatch(sxlt) is None:
        raise SEALED_SALT_UNOPENED()
    controller = signing.Salter(qb64="0AA" + bran).signer(
        path="", tier=signing.Tiers.low, transferable=True,
    )
    try:
        salt = signing.Decrypter(seed=controller.qb64).decrypt(qb64=sxlt)
    except (ValueError, TypeError, kering.KeriError) as failure:
        raise SEALED_SALT_UNOPENED() from failure
    current = salt.signer(path="signify:aid00", tier=signing.Tiers.low, transferable=True)
    following = salt.signer(path="signify:aid01", tier=signing.Tiers.low, transferable=True)
    return salt, current, following


def signify_keys(*, bran: str, sxlt: str) -> SignifyKeys:
    """Derive the first Signify salty AID key set from its recovery material."""
    salt, current, following = _signers(bran, sxlt)
    return SignifyKeys(
        salt=salt.qb64,
        current=(current.verfer.qb64,),
        next_digests=(coring.Diger(ser=following.verfer.qb64b).qb64,),
    )


def _paths(home: str) -> tuple[pathlib.Path, pathlib.Path, pathlib.Path, pathlib.Path]:
    root = pathlib.Path(home, "keri")
    return root / "ks" / _NAME, root / "db" / _NAME, root / "cf", root / "reg" / _NAME


def _unlinked(paths) -> bool:
    """Whether every path resolves to itself, ``home`` having been resolved already.

    A path that resolves elsewhere passes through a symlink, and keripy would write the store
    wherever it points."""
    return all(os.path.realpath(path) == str(path) for path in paths)


def _environment(home: str, passcode: str):
    """Prevent hio from relocating an unusable home outside the chosen path.

    ~3zvw — unlike a lockbox (@50ccwdj4), this never asks whether the home is on a network
    filesystem, which LMDB forbids."""
    ks, db, cf, reg = _paths(home)
    if not _unlinked((ks, db, cf, reg)):
        raise holder_errors.FILESYSTEM_REFUSED(
            path=home, cause="a holder store directory is a symbolic link",
        )
    try:
        for path in (ks, db, cf):
            os.makedirs(path, exist_ok=True)
    except OSError as failure:
        raise holder_errors.FILESYSTEM_REFUSED(
            path=home, cause=failure.strerror or str(failure),
        ) from failure
    with _OPENING, stores.opening(basing.Baser, keeping.Keeper, where=home) as size:
        classes = (basing.Baser, keeping.Keeper, configing.Configer)
        original = [(cls, cls.AltHeadDirPath, cls.AltTailDirPath) for cls in classes]
        try:
            for cls in classes:
                cls.AltHeadDirPath = home
                cls.AltTailDirPath = str(pathlib.PurePath(".relocated", cls.TailDirPath))
            config = configing.Configer(
                name=_NAME, base="", temp=False, reopen=True, headDirPath=home,
            )
            try:
                hby = habbing.Habery(
                    name=_NAME, base="", temp=False, headDirPath=home,
                    cf=config, bran=passcode, version=kering.Vrsn_1_0,
                )
            except (ValueError, kering.KeriError) as failure:
                config.close()
                raise holder_errors.BAD_PASSCODE() from failure
        finally:
            for cls, head, tail in original:
                cls.AltHeadDirPath, cls.AltTailDirPath = head, tail
    expected = (ks, db, cf / f"{_NAME}.json")
    actual = tuple(pathlib.Path(path) for path in (hby.ks.path, hby.db.path, hby.cf.path))
    # Checked again once open, since a directory can be swapped for a link after the first check.
    if actual != expected or not _unlinked(expected):
        hby.close()
        shutil.rmtree(pathlib.Path(home, ".relocated"), ignore_errors=True)
        raise holder_errors.FILESYSTEM_REFUSED(
            path=home, cause="a holder store was relocated or reached through a symbolic link",
        )
    stores.held(hby.db, size)
    stores.held(hby.ks, size)
    return hby


def _kevery(db):
    router = routing.Router()
    revery = routing.Revery(db=db, rtr=router, lax=False, local=False)
    kevery = eventing.Kevery(db=db, lax=False, local=False, rvy=revery)
    kevery.registerReplyRoutes(router=router)
    return kevery


def _parse(kel: bytes, kevery) -> dict[str, tuple[str, ...]]:
    """Parse ``kel`` as KERI 1.x, refusing it whole if any part of it did not verify.

    keripy's 1.x parser drops a message it cannot read, a 2.0 event for instance, without
    raising and goes on, and Kevery drops an event whose signatures fail after logging it. What
    is left is a valid prefix of the KEL, and adopting it would take an AID at a key state its
    controller may have rotated away from. So any fault the parser records refuses the stream,
    and a 2.0 version string anywhere in a 1.x stream refuses outright, since it can only have
    been dropped (~6mrl). Returns each AID's inception keys, as the stream stated them."""
    if _VERSION_2.search(kel):
        raise KEL_UNVERIFIED()
    incepted: dict[str, tuple[str, ...]] = {}
    process = kevery.processEvent

    def recording(serder, **kwa):
        if serder.sn == 0:
            incepted[serder.pre] = tuple(serder.ked.get("k", ()))
        return process(serder, **kwa)

    kevery.processEvent = recording
    faults: list = []
    parsing.Parser(version=kering.Vrsn_1_0).parse(
        ims=bytearray(kel), kvy=kevery, rvy=kevery.rvy,
        local=False, version=kering.Vrsn_1_0, faults=faults,
    )
    if faults:
        # A stream cut off inside an event parses what came before it, records the fault, and
        # returns without raising.
        raise KEL_UNVERIFIED()
    settled = None
    while settled != (reached := {pre: kever.sner.num for pre, kever in kevery.kevers.items()}):
        settled = reached
        kevery.processEscrows()
    return incepted


class Holder:
    """A separate persistent keripy home for adopted KERI 1.x identifiers."""

    def __init__(self, *, hby, home: str):
        self._hby = hby
        try:
            with stores.opening(vdr_eventing.Reger, where=home) as size:
                self._reger = vdr_eventing.Reger(name=_NAME, headDirPath=home, temp=False,
                                                 db=hby.db)
        except Exception:
            hby.close()
            raise
        registry = _paths(home)[3]
        if pathlib.Path(self._reger.path) != registry or not _unlinked((registry,)):
            self._reger.close()
            hby.close()
            raise holder_errors.FILESYSTEM_REFUSED(
                path=home, cause="a holder store was relocated or reached through a symbolic link",
            )
        stores.held(self._reger, size)  # only once it is known to be where heti asked
        self._held = subing.CesrSuber(db=self._reger, subkey="heti-held.", klas=coring.Saider)
        self._closed = False

    @classmethod
    def create(cls, *, path, passcode: str) -> Holder:
        if not isinstance(passcode, str):
            raise TypeError("passcode must be a str")
        if len(passcode) < 21:
            raise holder_errors.SHORT_PASSCODE(floor=21, length=len(passcode))
        home = os.path.realpath(os.fspath(path))
        parent = pathlib.Path(home).parent
        if not parent.is_dir():
            raise holder_errors.NO_PARENT(parent=str(parent))
        if _paths(home)[0].exists():
            raise holder_errors.LOCKBOX_EXISTS(path=home)
        return cls(hby=_environment(home, passcode), home=home)

    @classmethod
    def open(cls, *, path, passcode: str) -> Holder:
        if not isinstance(passcode, str):
            raise TypeError("passcode must be a str")
        home = os.path.realpath(os.fspath(path))
        if not _paths(home)[0].exists():
            raise holder_errors.NO_LOCKBOX(path=home, found="there is no holder keystore")
        return cls(hby=_environment(home, passcode), home=home)

    def close(self) -> None:
        if not self._closed:
            self._closed = True
            self._reger.close()
            self._hby.close()

    def __enter__(self) -> Self:
        return self

    def __exit__(self, kind, value, traceback) -> bool:
        self.close()
        return False

    def aids(self) -> tuple[str, ...]:
        return tuple(sorted(self._hby.habs))

    def adopt(self, *, bran: str, sxlt: str, kel: bytes) -> str:
        if len(kel) > MAX_STREAM:
            raise STREAM_TOO_LARGE()
        salt, current, following = _signers(bran, sxlt)
        del salt
        with basing.openDB(name="signify-adopt", temp=True) as db:
            kevery = _kevery(db)
            try:
                incepted = _parse(kel, kevery)
            except (ValueError, TypeError, kering.KeriError) as failure:
                raise KEL_UNVERIFIED() from failure
            established = {
                pre: kever for pre, kever in kevery.kevers.items()
                if kever.prefixer.transferable
            }
            if not established:
                raise KEL_UNVERIFIED()
            # Matched on the inception's keys, not the current ones: a rotated Signify AID's
            # current key is past kidx 0, and must be refused as rotated rather than as foreign.
            matches = [
                (pre, kever) for pre, kever in established.items()
                if incepted.get(pre) == (current.verfer.qb64,)
            ]
            if not matches:
                raise KEYS_DO_NOT_CONTROL(prefixes=", ".join(sorted(established)))
            pre, kever = matches[0]
            if kever.sn > 0:
                raise ROTATED_UNSUPPORTED()
            if pre in self._hby.habs:
                return pre
            ked = kever.serder.ked
            digest = coring.Diger(ser=following.verfer.qb64b).qb64
            if ked["n"] != [digest] or set(ked["c"]) - {"EO", "DND"}:
                raise KEYS_DO_NOT_CONTROL(prefixes=pre)
            hab = self._hby.makeHab(
                name=pre, secrecies=[[current.qb64], [following.qb64]],
                version=kering.Vrsn_1_0, wits=list(ked["b"]), toad=ked["bt"],
                isith=ked["kt"], nsith=ked["nt"],
                estOnly="EO" in ked["c"], DnD="DND" in ked["c"], data=ked["a"],
            )
            if hab.pre != pre:
                self._hby.deleteHab(name=pre)
                raise KEYS_DO_NOT_CONTROL(prefixes=pre)
            try:
                self._hby.psr.parse(ims=bytearray(kel), local=False)
                self._hby.kvy.processEscrows()
            except (ValueError, TypeError, kering.KeriError):
                self._hby.deleteHab(name=pre)
                raise KEL_UNVERIFIED() from None
            return pre

    def credentials(self, *, aid: str) -> tuple[str, ...]:
        """Return the verified credentials whose issuee is this adopted AID."""
        if aid not in self._hby.habs:
            return ()
        return tuple(sorted(
            said for (_, said), _ in self._held.getTopItemIter(keys=(aid,))
        ))

    def ingest(self, *, aid: str, credential: bytes, schema: bytes) -> str:
        """Verify a complete 1.x export before adding it to the persistent holder."""
        if len(credential) > MAX_STREAM or len(schema) > MAX_STREAM:
            raise STREAM_TOO_LARGE()
        if aid not in self._hby.habs:
            raise NOT_HELD()
        if _VERSION_2.search(credential):
            # The 1.x parser would drop it unseen, and a dropped rev reads as still issued.
            raise CREDENTIAL_UNVERIFIED()
        try:
            schemer = scheming.Schemer(raw=schema)
        except (ValueError, TypeError, kering.KeriError) as failure:
            raise SCHEMA_MISMATCH() from failure

        with habbing.openHby(name="credential-check", temp=True,
                             version=kering.Vrsn_1_0) as trial, ExitStack() as stack:
            pending = vdr_eventing.Reger(name="credential-check", temp=True,
                                         db=trial.db)
            stack.callback(pending.close, clear=True)
            trial.db.schema.pin(keys=(schemer.said,), val=schemer)
            verifier = verifying.Verifier(hby=trial, reger=pending)
            parser = parsing.Parser(version=kering.Vrsn_1_0)
            try:
                remainder = bytearray(credential)
                faults: list = []
                parser.parse(ims=remainder, kvy=trial.kvy, tvy=verifier.tvy,
                             vry=verifier, local=False, version=kering.Vrsn_1_0,
                             faults=faults)
                for _ in range(4):
                    trial.kvy.processEscrows()
                    verifier.tvy.processEscrows()
                    verifier.processEscrows()
            except (ValueError, TypeError, kering.KeriError) as failure:
                raise CREDENTIAL_UNVERIFIED() from failure
            for _, candidate in pending.creds.getTopItemIter():
                if candidate.schema != schemer.said:
                    raise SCHEMA_MISMATCH()
            saved = tuple(said for (said,), _ in pending.saved.getTopItemIter())
            # A fault is something keripy recovered from rather than verified, and it could have
            # hidden a later TEL event, so the stream is refused whole (~6mrl).
            if faults or remainder or len(saved) != 1:
                raise CREDENTIAL_UNVERIFIED()
            said = saved[0]
            creder = pending.creds.get(keys=(said,))
            if creder.iseaid != aid:
                raise ISSUEE_MISMATCH()
            state = pending.tevers[creder.regid].vcState(said)
            if state is None or state.et not in (kering.Ilks.iss, kering.Ilks.bis):
                raise CREDENTIAL_UNVERIFIED()

        if said in self.credentials(aid=aid):
            return said
        self._hby.db.schema.pin(keys=(schemer.said,), val=schemer)
        verifier = verifying.Verifier(hby=self._hby, reger=self._reger)
        try:
            remainder = bytearray(credential)
            parsing.Parser(version=kering.Vrsn_1_0).parse(
                ims=remainder, kvy=self._hby.kvy, tvy=verifier.tvy,
                vry=verifier, local=False, version=kering.Vrsn_1_0,
            )
            for _ in range(4):
                self._hby.kvy.processEscrows()
                verifier.tvy.processEscrows()
                verifier.processEscrows()
        except (ValueError, TypeError, kering.KeriError) as failure:
            raise CREDENTIAL_UNVERIFIED() from failure
        if remainder or self._reger.saved.get(keys=said) is None:
            raise CREDENTIAL_UNVERIFIED()
        self._held.pin(keys=(aid, said), val=coring.Saider(qb64=said))
        return said

    def grant(self, *, aid: str, said: str, recipient: str,
              message: str = "") -> bytes:
        """Sign a 1.x IPEX grant with the held AID and embed its evidence."""
        if said not in self.credentials(aid=aid):
            raise CREDENTIAL_NOT_HELD()
        creder, prefixer, number, saider = self._reger.cloneCred(said)
        acdc = eventing.messagize(
            creder, bonds=[eventing.SealEvent(i=prefixer, s=number, d=saider)],
            framed=True, gvrsn=kering.Vrsn_1_0,
        )
        try:
            # Indexed, not .get: the cache loads a registry from the store only on indexing.
            state = self._reger.tevers[creder.regid].vcState(said)
        except KeyError:
            state = None
        if state is None:
            raise CREDENTIAL_UNVERIFIED()
        if state.et not in (kering.Ilks.iss, kering.Ilks.bis):
            # Holding is decided once, at ingest; the issuer's registry can move on after that.
            raise CREDENTIAL_REVOKED()
        issue = serdering.SerderKERI(
            raw=self._reger.cloneTvtAt(pre=said, sn=0, gvrsn=kering.Vrsn_1_0),
        )
        iss = eventing.messagize(
            issue,
            bonds=[eventing.SealSource(
                s=coring.Number(num=state.a["s"]), d=coring.Diger(qb64=state.a["d"]),
            )],
            framed=True, gvrsn=kering.Vrsn_1_0,
        )
        anc = self._hby.db.cloneEvtMsg(
            pre=creder.israid, fn=state.a["s"], dig=state.a["d"],
            gvrsn=kering.Vrsn_1_0,
        )
        exn, atc = protocoling.ipexGrantExn(
            self._hby.habs[aid], recipient, message, acdc, iss=iss, anc=anc,
            pvrsn=kering.Vrsn_1_0, gvrsn=kering.Vrsn_1_0,
        )
        return bytes(exn.raw + atc)


stores.surface(Holder)  # a store error keripy re-raised as its own keeps its name (@023sxlw5)
