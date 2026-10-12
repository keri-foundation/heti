"""The harness cleans up after itself, and reports what a witness did.

Every keripy database type is an hio ``Filer`` whose path is a directory — ``Baser``, ``Keeper``,
``Configer``, ``Reger``, ``Mailboxer`` — and each one opened with ``temp=True`` gets its own
``mkdtemp`` root under ``/tmp``. A pool of two witnesses opens five of them per witness, and a suite
that stands a pool up per test opens them by the thousand. Stranding those roots is not a slow leak
in one run; it is inode exhaustion on the development box, which surfaces as ENOSPC for every
process on the machine while ``df -h`` still reports the disk half empty.

So the harness owns what it opens. ``Pool.stop`` already closed the ``Habery``, which clears the
keystore, database and config; what it could not reach was the ``Mailboxer`` that
``indirecting.setupWitness`` builds internally and never hands back. ``setupWitness`` takes ``mbx=``
for exactly this reason, so the pool passes one in and clears it itself.
"""

import os

from heti.anchored import produce

from .witnesses import Pool


def roots(pool):
    """Every mkdtemp root this pool owns, asked of the Filers rather than of the directory.

    Globbing for ``keri_*_test`` would be simpler and would be wrong. That is a namespace shared
    with every other process on the box, so under ``-n`` a sibling worker's live pool reads as this
    one's leak. Asking each Filer for the root it created names only our own.

    ``_tempDirPath`` is hio's, and private, and this test is the reason to reach for it anyway: the
    attribute *is* the fix (ioflo/hio#162), so a version that lost it should fail here loudly rather
    than silently stop proving anything.
    """
    filers = []
    for environment in pool._closers:
        filers.extend((environment.ks, environment.db, environment.cf))
    filers.extend(pool._mailboxes)
    return [filer._tempDirPath for filer in filers if filer._tempDirPath]


async def test_a_pool_strands_no_temp_directories_when_it_stops():
    running = await Pool(count=2).start()
    opened = roots(running)

    await running.stop()

    assert opened, "the pool opened no temp directories, so this proves nothing"
    assert [root for root in opened if os.path.exists(root)] == []


async def test_each_witness_reports_the_controller_events_it_accepted(home, passcode, recovery):
    """``receipts_seen_by`` is the harness's view from *outside* heti.

    ``witnessing.receipts`` counts the receipts a controller gathered onto its own KEL, which is
    heti reporting on heti; a test that wants to say "that witness receipted that event" has to
    ask the witness. Both arms are here because the count has to be scoped to one controller: the
    unwitnessed facet is in the same lockbox and in neither witness's database, so a helper that
    counted everything a witness first-saw — the shape this one used to have — would fail on it.
    """
    running = await Pool(count=2).start()
    try:
        with produce.Lockbox.create(path=home, passcode=passcode, timeout=8.0, recovery=recovery) as box:
            witnesses = tuple([await box.learn_witness(oobi=running.oobi(aid))
                               for aid in running.aids])
            witnessed = await box.mint(witnesses=witnesses, toad=2)
            alone = await box.mint(witnesses=(), toad=0)

            for witness in witnesses:
                assert running.receipts_seen_by(witness, controller=witnessed.aid) == 1
                assert running.receipts_seen_by(witness, controller=alone.aid) == 0

            await witnessed.rotate()

            for witness in witnesses:
                assert running.receipts_seen_by(witness, controller=witnessed.aid) == 2
    finally:
        await running.stop()
