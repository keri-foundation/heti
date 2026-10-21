"""Two keripy methods, replaced until heti's keripy pin can move (ticks 6ftf and the P2 row).

The decision and its reasoning are in ``this.i``, beneath @7z63w6ld. In brief: keripy's
``Kever.locallyContributedIndices`` — which ``valSigsWigsDel`` uses to drop a remotely supplied
signature claiming to be a LOCAL member's — takes the index of the local member's *current* key
and raises ``ValueError`` when it is not in the event's signing list. A member the others removed
is exactly that case, so its lockbox could never take in its own removal (tick 6sad).

The replacement answers with every key in the list that the local member has ever had. It drops
every signature keripy's would, plus those under an older key of a member that has since rotated
its own identifier, and it never crashes. ``tests/produce/test_keripatch.py`` carries the guard
that fails once keripy's own method stops raising, which is the signal to delete this module.
"""

from __future__ import annotations

from keri.core import coring, eventing, serdering

from . import readthrough

ORIGINAL = eventing.Kever.locallyContributedIndices
"""keripy's own method, kept so the guard test can ask whether it is still needed."""


def contributed(self, verfers) -> list[int]:
    """Indices of keys in ``verfers`` that this group's local member has ever held.

    Read off the member's own establishment events, so a key it has since rotated away from
    still identifies it in an older group event. Empty when it contributed nothing — a removed
    member's case — which is the answer keripy's version crashes on.
    """
    habord = self.db.habs.get(keys=(self.prefixer.qb64,))
    held = set()
    for message in self.db.clonePreIter(pre=habord.mid):
        held.update(serdering.SerderKERI(raw=bytes(message)).ked.get("k") or ())
    return [index for index, verfer in enumerate(verfers) if verfer.qb64 in held]


eventing.Kever.locallyContributedIndices = contributed


ORIGINAL_WITNESS_STATE = eventing.Kevery.fetchWitnessState
"""keripy's own walk, kept for what the replacement does not answer and for the equivalence test."""


def witness_state(self, pre, sn):
    """The witness list in force at ``sn``, read off key state when the walk would end there.

    keripy's ``fetchWitnessState`` walks the KEL backwards from ``sn`` to the last establishment
    event, and ``processReceipt`` calls it for every receipt — so on an identifier that anchors with
    interaction events each receipt costs a scan of everything since its last rotation (@3hdhgz66).
    For any ``sn`` at or after the kever's last establishment event that walk ends at that event,
    whose stored witness list is the kever's current one, so the answer is read straight off it.
    Anything earlier, or a prefix with no kever, goes to keripy's own method unchanged.
    """
    kever = readthrough.kever(self.kevers, pre)
    if kever is not None and sn >= kever.lastEst.s:
        return [coring.Prefixer(qb64=witness) for witness in kever.wits]
    return ORIGINAL_WITNESS_STATE(self, pre, sn)


eventing.Kevery.fetchWitnessState = witness_state
