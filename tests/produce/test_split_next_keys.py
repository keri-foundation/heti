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

import pytest
from keri.app.keeping import Algos, SaltyCreator
from keri.core import coring

from heti.anchored import produce

NONE = dict(witnesses=(), toad=0)

LOOKAHEAD = 3
"""How many rotations past the current one a salt is probed for. A committed next key sits one
rotation ahead; the margin makes the probe insensitive to an off-by-one in how indices count."""


def producible(box) -> set[str]:
    """Every public key this open lockbox could sign with: stored, or derivable from a salt."""
    hby = box._hby
    mgr = hby.mgr
    found = {pub for (pub,), _signer in mgr.ks.pris.getTopItemIter(decrypter=mgr.decrypter)}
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
