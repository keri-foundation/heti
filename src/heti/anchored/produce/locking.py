"""What serializes what, and why it is not one big lock.

@6gd83l6k measured the failure this exists to prevent: four threads calling ``rotate()`` five times
on one AID, thirty trials, and the keystore ends out of sync with the KEL in seventeen of them — in
every one of which the party can never rotate again while still signing perfectly well. That is
rotation authority lost, silently, which is the one loss KERI calls unrecoverable.

The granularity is **per AID**, because key states do not interact: each AID has its own KEL, its
own key state and its own history, so operating on one is logically independent of operating on
another. keripy breaks that independence in exactly two places, both verified rather than assumed —
``Manager.incept`` reads and increments an environment-wide ``pidx``, and one ``Kevery`` with one
cues deck serves every hab in the environment. So mutators take a per-AID lock, and **inception
additionally takes an environment-wide one**.

A single environment-wide lock for everything would also be correct, and throws away parallelism
the domain actually has.
"""

from __future__ import annotations

import threading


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
