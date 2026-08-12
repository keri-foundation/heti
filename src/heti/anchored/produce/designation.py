"""Who witnesses a facet, and how many of them have to answer — decided from the request alone.

heti has no default witness posture. The caller states the set and the threshold per AID and heti
chooses neither, because a security-relevant knob that degrades quietly is exactly how the weak
posture gets adopted by everyone who never thought about it (`this.i` @0wrjurj0). So the whole of
this module is judgment and none of it is invention: it says yes, or it says no and why, and the
one number it ever supplies is the nought that an empty witness set forces.

Everything it decides is decidable by looking at what the caller named — a derivation code, a
repetition, a count against a threshold — which is the standard's own boundary for ``e.input.``
and the reason these codes share the parent ``e.input.format.witness.`` (@60sgyvuq). Nothing here
touches the filesystem, the network or a keystore, so a bad designation costs a caller nothing and
is refused before any event exists to carry it. That matters most for the designation itself,
which goes into the event permanently and is far cheaper to fix now than afterwards (@6rhk39t8).

Mint and rotate share this code rather than each carrying a copy, because a witness arriving by
rotation is no more trustworthy than one arriving at inception, and two copies of a rule are two
places for it to drift.
"""

from __future__ import annotations

from keri.core import coring
from keri.kering import KeriError

from . import errors

__all__ = ["designate", "redesignate"]


def designate(*, witnesses, toad) -> tuple[tuple[str, ...], int]:
    """Judge a fresh designation, returning the witnesses and the threshold to incept with.

    ``toad`` may be ``None`` only over an empty set, where nought is the only answer arithmetic
    allows and heti is therefore not choosing anything. Over witnesses it is a ``TypeError``,
    because heti computes no threshold on a caller's behalf (@0wrjurj0) — and a caller who forgot
    to state one has made a mistake in the program rather than in the request (@cohnne).
    """
    designated = _judged(witnesses, seen=set())
    if toad is None:
        if designated:
            raise TypeError(
                "toad is required when witnesses are designated; heti computes no threshold for "
                "you, because it is a security decision",
            )
        return designated, 0
    return designated, _stated(toad, count=len(designated))


def redesignate(
    *, current, current_toad, cuts=None, adds=None, toad=None,
) -> tuple[tuple[str, ...], int]:
    """Judge a change to a designation a facet already has, returning what it should become.

    Every argument but the facet's own state is optional, and omitting all of them carries the set
    and the threshold forward untouched — a rotation that says nothing about witnesses is asking
    for new keys, not for a new posture.

    An omitted ``toad`` carries the facet's current one forward, and is refused rather than
    lowered where the resulting set can no longer meet it. Quietly weakening a threshold to make a
    caller's rotation succeed would be heti deciding a security question it has just spent this
    whole module refusing to decide.
    """
    cut = () if cuts is None else tuple(cuts)
    added = () if adds is None else tuple(adds)

    # A request that cuts and adds the same witness is wrong on its own terms, so it is answered
    # before the facet's current set is consulted at all.
    for aid in added:
        if aid in cut:
            raise errors.WITNESS_CUT_AND_ADDED(aid=aid)
    for aid in cut:
        if aid not in current:
            raise errors.UNDESIGNATED_WITNESS(aid=aid)

    kept = tuple(aid for aid in current if aid not in cut)
    resulting = kept + _judged(added, seen=set(kept))
    if toad is None:
        return resulting, _within(current_toad, count=len(resulting))
    return resulting, _stated(toad, count=len(resulting))


def _judged(named, *, seen: set[str]) -> tuple[str, ...]:
    """The named witnesses, in the order given, or the first reason one of them cannot stand.

    ``seen`` starts as whatever the resulting set already holds, which is what makes a rotation's
    adds answerable in the same terms as a mint's list: a witness already designated is a
    repetition even though the two halves of it arrived in different arguments.
    """
    if isinstance(named, str):
        raise TypeError(
            "witnesses is a sequence of AIDs, not a single one; a str would iterate into "
            "characters and be reported as dozens of malformed witnesses",
        )
    judged = []
    for given in named:
        if not isinstance(given, str):
            raise TypeError(
                f"a witness is named by its AID as a str, not by a {type(given).__name__}",
            )
        try:
            prefixer = coring.Prefixer(qb64=given)
        except (KeriError, ValueError) as ex:
            # Measured against the pinned keripy: an unknown or truncated code raises from keripy
            # itself, while material outside base64 raises from the codec underneath it.
            raise errors.MALFORMED_WITNESS(given=given) from ex
        if prefixer.qb64 != given:
            # ``Prefixer`` reads the length its code declares and ignores whatever follows, so
            # trailing rubbish is accepted there and has to be caught by comparing what came back
            # against what was handed in. Anything else would designate an AID nobody named.
            raise errors.MALFORMED_WITNESS(given=given)
        if prefixer.transferable:
            raise errors.TRANSFERABLE_WITNESS(aid=given)
        if given in seen:
            raise errors.DUPLICATE_WITNESS(aid=given)
        seen.add(given)
        judged.append(given)
    return tuple(judged)


def _stated(toad, *, count: int) -> int:
    """A threshold the caller stated, type-checked before it is judged against the count.

    ``isinstance(True, int)`` is true in Python, so bools are refused by name; a threshold is a
    count of machines and a caller who passed a flag has not stated one.
    """
    if isinstance(toad, bool) or not isinstance(toad, int) or toad < 0:
        raise TypeError(f"toad is a whole number of witnesses, not {toad!r}")
    return _within(toad, count=count)


def _within(toad: int, *, count: int) -> int:
    """The threshold, if this many witnesses could ever meet it.

    Nought over a designated set is refused as firmly as a threshold above the count: witnesses
    nothing requires are decoration, and an event that names them promises a receipt discipline it
    does not have.
    """
    if toad > count or (toad == 0 and count > 0):
        raise errors.BAD_TOAD(toad=toad, count=count)
    return toad
