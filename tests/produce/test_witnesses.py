"""The harness cleans up after itself.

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
