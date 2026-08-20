"""The demo's witnesses leave nothing of theirs on disk, which is what their stop() promises.

Same defect and same shape as the produce harness's (`tests/produce/test_witnesses.py`), but here
it is shipped code rather than test scaffolding: anyone who runs the demo pays it.
``indirecting.setupWitness`` builds a ``Mailboxer`` at ``temp=hby.temp`` when it is not given one,
keeps it behind a ``ForwardHandler`` and a ``Respondant``, and never returns it — so closing the
``Habery``, which is all ``stop()`` could reach, clears the keystore, database and config and
leaves the mailbox's ``mkdtemp`` root under ``/tmp`` for the life of the box.
"""

import os

from heti.demo.witnesses import Witnesses


def roots(witnesses):
    """Every mkdtemp root these witnesses own, asked of the Filers rather than of the directory.

    Globbing for ``keri_*_test`` would be simpler and would be wrong: that is a namespace shared
    with every other worker, so under ``-n`` a sibling's live witness reads as this one's leak.
    """
    filers = []
    for environment in witnesses._closers:
        filers.extend((environment.ks, environment.db, environment.cf))
    filers.extend(witnesses._mailboxes)
    return [filer._tempDirPath for filer in filers if filer._tempDirPath]


async def test_the_demos_witnesses_leave_nothing_of_theirs_on_disk():
    running = await Witnesses(count=2).start()
    opened = roots(running)

    await running.stop()

    assert opened, "no temp directories were opened, so this proves nothing"
    assert [root for root in opened if os.path.exists(root)] == []
