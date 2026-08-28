"""What serializes what, and why it is not one big lock.

Two scales live here, and they answer different questions.

**Inside one process, per AID.** @6gd83l6k measured the failure that exists to prevent: four
threads calling ``rotate()`` five times on one AID, thirty trials, and the keystore ends out of
sync with the KEL in seventeen of them — in every one of which the party can never rotate again
while still signing perfectly well. That is rotation authority lost, silently, which is the one
loss KERI calls unrecoverable.

The granularity is **per AID**, because key states do not interact: each AID has its own KEL, its
own key state and its own history, so operating on one is logically independent of operating on
another. keripy breaks that independence in exactly two places, both verified rather than assumed —
``Manager.incept`` reads and increments an environment-wide ``pidx``, and one ``Kevery`` with one
cues deck serves every hab in the environment. So mutators take a per-AID lock, and **inception
additionally takes an environment-wide one**.

A single environment-wide lock for everything would also be correct, and throws away parallelism
the domain actually has.

**Across processes, per home.** Those per-AID locks are ``threading`` objects and reach exactly as
far as one interpreter, so a second *program* is outside every guarantee they make. :class:`Claim`
is the guard at that scale (@43f5l56f): an in-process register of which homes this process has
open, and beneath it a kernel-released advisory lock the operating system takes back when the
holder dies, however it dies.
"""

from __future__ import annotations

import fcntl  # ~2aqj
import io
import os
import pathlib
import sys
import threading

from . import errors

RECORD = "holder"
"""The file a home's lock is taken on, at the top of the home beside the configuration copy.

Named for what it CONTAINS rather than for what it does. A file whose existence means locked is
exactly what @43f5l56f refuses — it needs a staleness policy, and a service killed outright leaves
a home nobody can open — so the mechanism is the ``flock`` and this file is only where the holder
writes down who it is.
"""

RECORD_CAP = 128
"""How much of that file is read before anything looks at it (@43yrwwmz).

A different KIND of bound from the two flood guards at heti's other doors, and deliberately a much
smaller number. Those admit anything up to far more than a real payload, because the answer's size
is not theirs to predict. This record has a shape heti fixed and writes itself, so its bound is
that shape's own size: something longer is not a long record, it is not a record. Bounded all the
same, because anything on the machine can write this file.
"""

NAME_CAP = 40
"""How much of a holder's name reaches a refusal. The same reasoning one layer in: a name past
this is not a program's name, and a refusal is not a place to print an arbitrary string."""

ANONYMOUS = "another program on this machine"
"""What a refusal says when the record is missing, empty, oversized or nonsense.

Best-effort is the honest posture and this is what it degrades to. The holder can die between the
lock heti failed to take and the record heti went on to read, and a holder that has just acquired
the lock has not written its record yet — so an unreadable record costs the refusal its name and
never its refusal.
"""

_HELD: dict[str, None] = {}
"""Which homes THIS process has open, so the in-process case keeps its own remedy."""

_HOLDING = threading.Lock()


class Locks:
    """One lock per AID, plus one for the environment, minted on first use.

    Every lock is an ``RLock``: a mutator that fails part-way through its own critical section may
    unwind through code that takes the same lock again, and re-entrancy is cheaper than proving it
    never happens.
    """

    def __init__(self) -> None:
        self.environment = threading.RLock()
        """Held for inception only, where keripy's shared prefix index forces it."""

        self._per_aid: dict[str, threading.RLock] = {}
        self._minting = threading.Lock()

    def for_aid(self, aid: str) -> threading.RLock:
        """The lock for one AID — the same object every time, and a different one per AID.

        Two facets therefore serialize independently, which is the property L3 asserts
        structurally rather than by racing threads and hoping.
        """
        with self._minting:
            if aid not in self._per_aid:
                self._per_aid[aid] = threading.RLock()
            return self._per_aid[aid]


class Claim:
    """Hold a home for one lockbox, in this process and on this machine, and give it back.

    **Two layers, asked in that order, because their remedies are opposites.** The in-process
    register comes first: a second handle in one interpreter is answered by sharing the first, and
    it is also the case LMDB's own caveats warn about in terms — "do not have open an LMDB database
    twice in the same process at the same time". Beneath it is an exclusive ``flock`` on
    :data:`RECORD`, which answers the case heti could not see before: another program. That one is
    answered by going and stopping it. ``flock`` alone would refuse both, since a lock belongs to an
    open file *description* and two descriptors in one process conflict — but a caller told to stop
    a program that is itself would be worse off than before.

    **The kernel is what releases it.** That is the whole reason for ``flock`` over a file whose
    existence means locked: a service killed with ``SIGKILL`` runs no cleanup, and its home must
    still open for the next program that asks.

    **And the record is never unlinked**, only emptied. A waiter holding a descriptor on a file
    heti deleted would hold a lock on an unreachable inode while the next opener created a fresh
    file and locked that — two programs inside one home, each believing itself alone.
    """

    def __init__(self, home: str, *, refusal=errors.LOCKBOX_OPEN, release: bool = False) -> None:
        self.home = home
        self.release_at_exit = release
        """Whether the claim ends with the block. It does not for ``create`` and ``open``, which
        hand it to the lockbox they return and get it back at ``close``; it does for ``back_up``,
        which finishes with the path rather than keeping it."""

        self.refusal = refusal
        """Which refusal a home THIS process already holds earns. Two acts want it to themselves
        for different reasons — opening, because a second handle can destroy keys, and backing up,
        because a store being written to cannot be copied coherently — and the remedies are
        opposites, so the code says which one the caller ran into. A home another PROGRAM holds
        needs no such split: the remedy is the same either way, so there is one code for it."""

        self._handle: int | None = None

    def __enter__(self) -> Claim:
        with _HOLDING:
            if self.home in _HELD:
                raise self.refusal(path=self.home)
            _HELD[self.home] = None
        try:
            self._take()
        except BaseException:
            self._forget()
            raise
        return self

    def __exit__(self, kind, value, traceback) -> bool:
        if kind is not None or self.release_at_exit:
            self.release()
        return False

    def release(self) -> None:
        """Give the home back, to this process and to the machine.

        **Idempotent, as a promise rather than as a consequence.** Today nothing calls it twice —
        :meth:`Lockbox.close` returns early on a lockbox already shut, so the guard below is not
        reached by any path the lockbox itself takes. It is a promise because the callers this was
        built for are the ones that will: a service holding a home for its own lifetime unwinds
        through signal handlers, ``finally`` blocks and teardown hooks that do not know about each
        other, and a second release that raised would turn an orderly shutdown into a traceback
        (@43f5l56f). The contract is tested directly for that reason, since no lockbox reaches it.
        """
        if self._handle is not None:
            self.anonymize()  # so a home nobody holds names nobody
            os.close(self._handle)  # the kernel drops the lock with the last descriptor
            self._handle = None
        self._forget()

    def anonymize(self) -> None:
        """Empty the record while keeping the hold.

        For the one act that reads the home's own files while holding it: a home copied into an
        archive is held by nobody once it is in there, so a copy that named the process which took
        it would be answering a question about the wrong machine at the wrong time. Safe to do
        mid-hold precisely because the hold is exclusive — nobody can be reading it — and a
        concurrent opener refused during the copy is told the path rather than the name, which is
        what :data:`ANONYMOUS` is for.
        """
        os.ftruncate(self._handle, 0)

    def _forget(self) -> None:
        with _HOLDING:
            _HELD.pop(self.home, None)

    def _take(self) -> None:
        """Take the machine-wide lock, or say who has it.

        Locking is not optional, so a home heti cannot open a descriptor in is a home heti will
        not open at all: the alternative is proceeding unlocked, which is the state this exists to
        prevent. That refusal is the operating system's and is reported in its own words.
        """
        try:
            handle = os.open(_record(self.home), os.O_RDWR | os.O_CREAT, 0o600)
        except OSError as failure:
            raise errors.FILESYSTEM_REFUSED(
                path=self.home, cause=failure.strerror or str(failure),
            ) from failure
        try:
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            # EWOULDBLOCK, or EACCES where a platform spells it that way. Either is somebody
            # else's hold; the record, if it can be read, says whose.
            os.close(handle)
            raise errors.LOCKBOX_HELD(path=self.home, holder=holder_of(self.home))
        os.ftruncate(handle, 0)
        os.pwrite(handle, f"{os.getpid()} {_program()}\n".encode(), 0)
        self._handle = handle


def holder_of(home: str) -> str:
    """Who a refusal says has this home, read from the record its holder left.

    Size, then shape, then meaning, and a failure at any of the three degrades to
    :data:`ANONYMOUS` rather than raising — this runs while heti is already refusing, and a
    courtesy that can turn a refusal into a crash is worse than no courtesy.
    """
    try:
        with io.open(_record(home), "rb") as source:
            raw = source.read(RECORD_CAP + 1)
    except OSError:
        return ANONYMOUS
    if len(raw) > RECORD_CAP:
        return ANONYMOUS
    pid, _, name = raw.decode("utf-8", "replace").strip().partition(" ")
    plain = "".join(letter for letter in name if letter.isprintable())[:NAME_CAP].strip()
    if not pid.isdigit() or not plain:
        return ANONYMOUS
    return f"{plain} (pid {pid})"


def _record(home: str) -> str:
    return os.path.join(home, RECORD)


def _program() -> str:
    """What this program is called, for a refusal to name it back to somebody.

    ``sys.argv[0]`` where that is a program's name, which is what a console script gives — ``heti``
    for the TUI, and imbu's own entry point for imbu's service. It is ``-c`` for an interpreter run
    inline and empty for one run interactively, and neither tells a reader anything, so the
    interpreter's own name stands in.
    """
    for candidate in (sys.argv[0] if sys.argv else "", sys.executable):
        name = pathlib.Path(candidate).name
        if name and not name.startswith("-"):
            return name
    return "an unnamed program"
