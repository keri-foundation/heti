"""No single place holds a signing key and the key committed to succeed it (tick 34is).

Pre-rotation is the property KERI exists to offer: a controller commits, in the current
establishment event, to the digest of the key that will sign the next one, so a thief who takes
the current key can sign but cannot rotate. That promise holds only if the committed key is
somewhere the thief did not reach. A lockbox that keeps both, or a backup that carries both, turns
"steal the keys" back into "own the identifier", which is the loss the spec calls unrecoverable.

So the oracle asks the question a thief would: from everything this artifact holds, decrypted
with the passcode that opens it, can anything be produced whose digest is a committed next-key
digest? "Anything" means both a stored private key and a key *derivable* from a stored salt,
because keripy's default key algorithm derives every key an identifier will ever have from one
salt, and stripping stored keys while leaving the salt would pass a check of the first kind and
change nothing.
"""

import pathlib
import re

import pytest
from keri.app.keeping import Algos, SaltyCreator
from keri.core import coring, signing

from heti.anchored import produce

NONE = dict(witnesses=(), toad=0)

LOOKAHEAD = 3
"""How many rotations past the current one a salt is probed for. A committed next key sits one
rotation ahead; the margin makes the probe insensitive to an off-by-one in how indices count."""


def producible(box) -> set[str]:
    """Every public key this open lockbox could sign with: stored, or derivable from a salt."""
    hby = box._hby
    mgr = hby.mgr
    found = set()
    for _key, cipher in mgr.ks.getTopItemIter(db=mgr.ks.pris.sdb):
        try:
            found.add(mgr.decrypter.decrypt(qb64=bytes(cipher), transferable=True).verfer.qb64)
            continue
        except Exception:  # noqa: BLE001 — not a cipher the passcode opens
            pass
        try:  # a seed stored in plain text, as keripy's ingest leaves one, needs no passcode
            found.add(signing.Signer(qb64b=bytes(cipher), transferable=True).verfer.qb64)
        except Exception:  # noqa: BLE001 — sealed under some other key: the passcode opens nothing
            continue
    for (pre,), prms in mgr.ks.prms.getTopItemIter():
        if prms.algo != Algos.salty or not prms.salt:
            continue
        salt = mgr.decrypter.decrypt(qb64=prms.salt).qb64 if mgr.decrypter else prms.salt
        kever = hby.kevers.get(pre)
        rotations = (kever.sner.num if kever else 0) + LOOKAHEAD
        width = max(len(kever.verfers), len(kever.ndigers)) if kever else 1
        creator = SaltyCreator(salt=salt, stem=prms.stem, tier=prms.tier)
        # keripy's path is stem + ridx + kidx, and kidx keeps counting across rotations, so both
        # indices are swept rather than assumed to move together.
        for ridx in range(rotations + 1):
            for kidx in range((rotations + 1) * width):
                for signer in creator.create(count=1, pidx=prms.pidx, ridx=ridx, kidx=kidx):
                    found.add(signer.verfer.qb64)
    return found


def committed_next(box, aid: str) -> set[str]:
    """The next-key digests the identifier's current establishment event commits to."""
    return {diger.qb64 for diger in box._hby.kevers[aid].ndigers}


def leaked(box, aid: str) -> set[str]:
    """The committed next-key digests this lockbox could satisfy. Empty is the only safe answer."""
    digests = committed_next(box, aid)
    return {coring.Diger(ser=coring.Verfer(qb64=pub).qb64b, code=coring.Diger(qb64=d).code).qb64
            for pub in producible(box) for d in digests} & digests


# --- the oracle: the lockbox itself, after each act that commits a next key ---

async def test_a_minted_identifier_leaves_its_next_key_outside_the_lockbox(home, passcode, recovery):
    with produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery) as box:
        facet = await box.mint(**NONE)
        assert committed_next(box, facet.aid), "the fixture must commit to a next key"
        assert leaked(box, facet.aid) == set()


async def test_a_rotation_leaves_its_new_next_key_outside_the_lockbox(home, passcode, recovery):
    with produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery) as box:
        facet = await box.mint(**NONE)
        await facet.rotate()
        assert leaked(box, facet.aid) == set()


# --- the backup: one artifact, restored and opened the way a thief with the passcode would ---

async def test_a_backup_archive_cannot_produce_a_committed_next_key(home, passcode, recovery, tmp_path):
    with produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery) as box:
        aid = (await box.mint(**NONE)).aid
    archive = str(tmp_path / "lockbox.zip")
    produce.Lockbox.back_up(path=home, passcode=passcode, archive=archive)

    elsewhere = str(tmp_path / "thief")
    produce.Lockbox.restore(archive=archive, path=elsewhere, secret=passcode)
    with produce.Lockbox.open(path=elsewhere, passcode=passcode, recovery=recovery) as stolen:
        assert leaked(stolen, aid) == set()


# --- the probe itself, so a pass above means "nothing leaks" rather than "the probe is blind" ---

async def test_the_probe_sees_a_committed_key_when_one_is_present(home, passcode, recovery):
    """Guards the oracle: a committed next key put back into the keystore in the clear is seen.

    The plant is exactly what a rotation does for an instant before keripy signs, so a probe that
    missed it would also miss a rotation that forgot to reseal.
    """
    from heti.anchored.produce import sealing
    with produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery) as box:
        facet = await box.mint(**NONE)
        sealing.unseal_into_keystore(box, facet.aid, recovery=recovery)
        assert leaked(box, facet.aid) == committed_next(box, facet.aid)


async def test_the_probe_sees_a_key_derivable_from_a_salt_with_no_key_stored(tmp_path, passcode):
    """Guards the oracle's second half: deleting every stored private key is not enough.

    Measured 2026-10-12. keripy's default (salty) algorithm keeps one salt per identifier and
    derives every key from it, so a lockbox emptied of stored keys still produces the committed
    next key. Run against a lockbox written before tick 34is, which is salty, because a probe
    blind to this would pass a fix that only moved stored keys out.
    """
    from .test_recovery_code import LEGACY
    home = str(tmp_path / "legacy")
    produce.Lockbox.restore(archive=str(LEGACY), path=home, secret=passcode)
    with produce.Lockbox.open(path=home, passcode=passcode) as box:
        facet = box.facet(alias="old")
        mgr = box._hby.mgr
        for (pub,), _signer in list(mgr.ks.pris.getTopItemIter(decrypter=mgr.decrypter)):
            mgr.ks.pris.rem(pub)
        assert leaked(box, facet.aid) == committed_next(box, facet.aid)


# --- the bytes on disk, not only the records: what a thief with a hex editor and the passcode gets ---

CIPHER_SEED = re.compile(rb"(?=(P[A-Za-z0-9_-]{123}))")
"""keripy stores a private seed as a 124-character X25519 sealed box whose code is ``P``. The
lookahead makes the scan overlapping, so a cipher is found whatever byte happens to precede it."""


def carvable(home: str, box) -> set[str]:
    """Every committed next-key digest recoverable by scanning the raw files under ``home`` for
    seed ciphers and opening each with the passcode's decrypter.

    The record view in :func:`leaked` asks what the store *holds*. This asks what its files
    *contain*: LMDB is copy-on-write and does not zero a freed page, so a value that was written
    and then deleted can still be read off the disk, and a backup copies every page verbatim.
    Measured 2026-10-12 — the first implementation sealed each next key after keripy had written
    it under the passcode, and the deleted copy was still in ``data.mdb``.
    """
    decrypter = box._hby.mgr.decrypter
    digests = {d for aid in box._hby.kevers for d in committed_next(box, aid)
               if aid in box._hby.habs}
    found = set()
    for path in pathlib.Path(home).rglob("*"):
        if not path.is_file():
            continue
        for match in CIPHER_SEED.finditer(path.read_bytes()):
            try:
                signer = decrypter.decrypt(qb64=match.group(1), transferable=True)
            except Exception:  # noqa: BLE001 — most matches are not ciphers at all
                continue
            for digest in digests:
                code = coring.Diger(qb64=digest).code
                if coring.Diger(ser=signer.verfer.qb64b, code=code).qb64 == digest:
                    found.add(digest)
    return found


async def test_no_file_in_the_home_holds_a_committed_next_key_after_a_mint(home, passcode,
                                                                          recovery):
    with produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery) as box:
        await box.mint(**NONE)
        assert carvable(home, box) == set()


async def test_no_file_in_the_home_holds_a_committed_next_key_after_rotations(home, passcode,
                                                                             recovery):
    with produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery) as box:
        facet = await box.mint(**NONE)
        await facet.rotate()
        await facet.rotate()
        assert carvable(home, box) == set()


async def test_no_file_in_a_backup_holds_a_committed_next_key(home, passcode, recovery,
                                                             tmp_path):
    with produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery) as box:
        facet = await box.mint(**NONE)
        await facet.rotate()
    archive = str(tmp_path / "lockbox.zip")
    produce.Lockbox.back_up(path=home, passcode=passcode, archive=archive)
    elsewhere = str(tmp_path / "thief")
    produce.Lockbox.restore(archive=archive, path=elsewhere, secret=passcode)
    with produce.Lockbox.open(path=elsewhere, passcode=passcode) as stolen:
        assert carvable(elsewhere, stolen) == set()


async def test_the_carver_sees_a_committed_key_left_in_a_file(home, passcode, recovery):
    """Guards the carver: the committed next key, encrypted under the passcode the way keripy
    writes it and dropped in a stray file under the home, is found."""
    from heti.anchored.produce import sealing
    with produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery) as box:
        facet = await box.mint(**NONE)
        sealing.unseal_into_keystore(box, facet.aid, recovery=recovery)
        mgr = box._hby.mgr
        pub = box._hby.mgr.ks.sits.get(facet.aid).nxt.pubs[0]
        signer = mgr.ks.pris.get(pub, decrypter=mgr.decrypter)
        stray = pathlib.Path(home) / "stray.bin"
        stray.write_bytes(b"\x00junk" + mgr.encrypter.encrypt(prim=signer).qb64b + b"junk")
        assert carvable(home, box) == committed_next(box, facet.aid)


async def test_a_next_key_unsealed_for_a_rotation_is_unreadable_with_the_passcode(home, passcode,
                                                                                 recovery):
    """The crash window: a process killed after unsealing and before resealing leaves the key
    in the keystore, so it must be there under the recovery code's key, not the passcode's."""
    from heti.anchored.produce import sealing
    with produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery) as box:
        facet = await box.mint(**NONE)
        with sealing.transient(box, box._sealing_key) as pair:
            sealing.unseal_into_keystore(box, facet.aid, encrypter=pair.encrypter)
        # As if the process died here: the record is present, but not under the passcode.
        assert leaked(box, facet.aid) == set()
        assert carvable(home, box) == set()
        sealing.repair(box, facet.aid, box._sealing_key)
        assert (await facet.rotate()).sn == 1
