"""Establish key state by replaying evidence locally.

heti always verifies (``this.i`` @lg5q7y). Nothing here accepts an answer from anywhere: the bytes
are replayed into a scratch keripy database and the verdict reports what that replay established,
which is what makes a third party's re-verification the same computation rather than a re-derivation
of heti's opinion.

Two properties of keripy shape the code more than they look like they should. Its ``Parser``
absorbs faults rather than raising, so a failure is judged by what the evidence *established* and
never by what it survived — which is the fail-closed direction anyway. And ``Kevery.kevers`` is the
database's own key-state map, so every replay here gets its own scratch environment and shares
nothing with any other (@vpttan).
"""

from __future__ import annotations

from keri.core import Kevery, Parser

from heti.anchored import errors

from .scratch import scratch
from .types import Agreement, AnchoredVerdict, KeyState


def resolve_key_state(*, aid: str, evidence, as_of=None, threshold: int | None = None):
    """Establish ``aid``'s key state from ``evidence``, or raise saying why it could not be.

    ``threshold`` is how many sources must independently establish the state before heti will
    report it. It governs confidence about duplicity and omission — never which state is current,
    which is decided by the evidence alone (@3j4skx).

    It defaults to **none required**, because the pure path exists for a caller replaying bytes it
    already holds — the third party re-verifying from public bytes that @wklziv keeps these
    functions public for, who has no watcher set and no provenance to offer. Requiring an
    attributable source by default would make that caller impossible to serve. Pooling defends
    omission, and a caller who wants that defence asks for it.
    """
    if not evidence.parts:
        raise errors.MISSING_EVIDENCE()

    state = _replay(part.stream for part in evidence.parts).get(aid)
    if state is None:
        raise errors.MISSING_KEL(aid=aid)

    key_state = _key_state(state)
    if key_state.delegator:
        raise errors.UNSUPPORTED_DELEG_AID(aid=aid)

    agreement = _agreement(aid, evidence, key_state, threshold)
    return AnchoredVerdict(
        aid=aid, key_state=key_state, evidence=evidence, agreement=agreement,
    )


def _replay(streams) -> dict:
    """Replay streams into one throwaway environment and return the key states they established."""
    with scratch() as db:
        kevery = Kevery(db=db, lax=False, local=False)
        for stream in streams:
            Parser().parse(ims=bytearray(stream), kvy=kevery, local=False)
        kevery.processEscrows()
        return {pre: kever.state() for pre, kever in kevery.kevers.items()}


def _key_state(record) -> KeyState:
    """Carry keripy's key-state record across the boundary as plain data (@tynop7)."""
    return KeyState(
        aid=record.i,
        sn=int(record.s, 16),
        said=record.d,
        keys=tuple(record.k),
        threshold=record.kt if isinstance(record.kt, str) else str(record.kt),
        next_keys=tuple(record.n),
        next_threshold=record.nt if isinstance(record.nt, str) else str(record.nt),
        witnesses=tuple(record.b),
        witness_threshold=int(record.bt, 16),
        traits=tuple(record.c),
        delegator=record.di or None,
        established_at=record.ee.d,
    )


def _agreement(aid, evidence, key_state, threshold) -> Agreement:
    """Compare what each source established against the state the evidence as a whole reached.

    A source counts only when something establishes who it is: heti observed the delivery itself,
    or the segment carries an endorsement that verifies (@4ixjgb, @hba6o7). An unattributed segment
    still contributes its bytes — they are the same bytes — but supports no threshold.
    """
    required = 0 if threshold is None else threshold
    agreed, lagging = [], []

    for part in evidence.parts:
        if part.source is None or not part.source.first_hand:
            continue  # nothing establishes who supplied this, so it counts for nobody
        reached = _replay([part.stream]).get(aid)
        if reached is not None and reached.d == key_state.said:
            agreed.append(part.source.aid)
        else:
            lagging.append(part.source.aid)

    if len(agreed) < required:
        raise errors.PENDING_AGREEMENT(count=len(agreed), threshold=required)

    return Agreement(
        threshold=required,
        agreed=tuple(agreed),
        lagging=tuple(lagging),
        duplicitous=(),
        silent=(),
    )
