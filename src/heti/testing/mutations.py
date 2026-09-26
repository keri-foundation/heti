"""Named deviations from valid material.

An operator names exactly one thing it breaks, so a fixture reads as "the baseline, except this"
and a test's expectation is legible without reading the bytes (``this.i`` @4zqk7d).

Operators come in two stages, because not every deviation can be made the same way. A **build**
operator changes how the material is constructed — keripy still assembles every event, it is
simply asked for something different. A **stream** operator edits the finished replay, which is
the only honest way to express a wire-level fault like truncation.
"""

from __future__ import annotations

from dataclasses import dataclass, replace
from typing import Callable

from keri.core.counting import Counter
from keri.kering import Version, Versionage

from heti.anchored.consume.resolve import GENUS_CODE, genus_stated

GENUS_LENGTH = len(Counter.makeGVC(version=Version))
"""Width of the KERI/ACDC genus-version count code every segment is prefixed with."""


@dataclass(frozen=True)
class BuildOp:
    """A deviation applied while the material is built."""

    apply: Callable


@dataclass(frozen=True)
class StreamOp:
    """A deviation applied to the finished replay."""

    apply: Callable


# --- build operators ---

def drop_receipts(*, sn: int | None = None) -> BuildOp:
    """Withhold the witnesses' receipts, from one event or from all of them.

    The events keep the controller's own signatures, so this is not a forgery: it is an
    under-witnessed log, which is a different failure with a different remedy.
    """
    def apply(baseline):
        skip = frozenset({sn}) if sn is not None else frozenset(range(len(baseline.steps)))
        return replace(baseline, skip_receipts=baseline.skip_receipts | skip)

    return BuildOp(apply)


def resign_event(*, sn: int = 0) -> BuildOp:
    """Sign one event with a key that is not in the key state it must verify under.

    The event body is keripy's own and the signature is a real Ed25519 signature; what is wrong is
    only whose key made it. Everything from that event onward is unestablished, because a log is
    only as authentic as its weakest link.
    """
    def apply(baseline):
        return replace(baseline, resigned=baseline.resigned | frozenset({sn}))

    return BuildOp(apply)


def break_prior_digest() -> BuildOp:
    """Append an event that is validly signed and chains from nothing.

    Distinct from :func:`resign_event`: the controller really did sign this one, so the failure is
    the backward hash chain rather than the keys. keripy builds the event; it is simply handed a
    prior digest that matches no event in the log.
    """
    def apply(baseline):
        return replace(baseline, broken_chain=True)

    return BuildOp(apply)


def reorder(*, order: tuple[int, ...] | None = None) -> BuildOp:
    """Replay the events in some order other than the one they were accepted in.

    Every event is still present and still valid, so a log that reaches a state in one order must
    reach the same state in any other — which is what keripy's out-of-order escrow is for, and what
    keeps heti's own reconciliation order (@vky5rj) from deciding an outcome.
    """
    def apply(baseline):
        return replace(baseline, event_order=order or "reverse")

    return BuildOp(apply)


def receipt_over(*, sn: int = 0) -> BuildOp:
    """Have a designated witness receipt something other than the event it names.

    A real witness, a real signature, over the wrong bytes. keripy drops it, so the event is left
    short of its declared tally rather than accepted on the strength of a forgery.
    """
    def apply(baseline):
        return replace(baseline, forged_receipts=baseline.forged_receipts | frozenset({sn}))

    return BuildOp(apply)


def receipt_from_stranger(*, sn: int = 0) -> BuildOp:
    """Receipt the event from an AID that is not in the designated witness set.

    The signature verifies perfectly; the signer simply has no standing. Pairs with
    :func:`receipt_over` to separate "the signature is wrong" from "the signer is wrong", which are
    different findings about different parties.
    """
    def apply(baseline):
        return replace(baseline, stranger_receipts=baseline.stranger_receipts | frozenset({sn}))

    return BuildOp(apply)


def drop_event(*, index: int = 0) -> BuildOp:
    """Omit one event from the replay, by position in first-seen order.

    Dropping the inception is how you get a stream whose events are all *out of order*: each one is
    validly signed and validly receipted, and none of them can be accepted, because the event they
    chain from was never supplied.
    """
    def apply(baseline):
        return replace(baseline, skip_events=baseline.skip_events | frozenset({index}))

    return BuildOp(apply)


# --- stream operators ---

def truncate(*, keep: int | None = None) -> StreamOp:
    """Cut the replay short, by default in half.

    In a self-framing format this is the *retryable* fault: a stream cut mid-primitive is
    indistinguishable from one whose remainder has not arrived yet (@wrhnq3).
    """
    def apply(stream):
        return stream[: len(stream) // 2 if keep is None else keep]

    return StreamOp(apply)


def desync(*, at: int | None = None, width: int = 8) -> StreamOp:
    """Overwrite bytes with material outside CESR's alphabet, so framing is lost.

    The opposite disposition to :func:`truncate`: no quantity of further bytes rescues a stream
    the parser can no longer frame, so this one is final.
    """
    def apply(stream):
        start = GENUS_LENGTH if at is None else at
        return stream[:start] + b"@" * width + stream[start + width:]

    return StreamOp(apply)


def strip_genus() -> StreamOp:
    """Remove the genus-version code, leaving which count-code table applies unstated.

    This is keripy's own default output — ``messagize`` does not genusify — which is why heti
    adds the code rather than assuming one (@4ixjgb).
    """
    def apply(stream):
        return stream[GENUS_LENGTH:] if genus_stated(stream) else stream

    return StreamOp(apply)


def unknown_genus(*, code: str = "DAA") -> StreamOp:
    """Label the replay with a genus version no build has a count-code table for.

    Spliced rather than constructed, because keripy refuses to *build* a counter for a major
    version it does not know — which is the point: only a stranger's stream can carry one.
    """
    def apply(stream):
        body = stream[GENUS_LENGTH:] if genus_stated(stream) else stream
        return GENUS_CODE + code.encode() + body

    return StreamOp(apply)


def regenus(*, major: int, minor: int) -> StreamOp:
    """Relabel the replay as a CESR genus version it was not built under.

    The tables reassign code points across the v1/v2 boundary — ``-A`` is ``ControllerIdxSigs`` in
    v1 and ``GenericGroup`` in v2 — so a wrong label mis-frames attachments rather than being
    cosmetic.
    """
    def apply(stream):
        body = stream[GENUS_LENGTH:] if genus_stated(stream) else stream
        return bytes(Counter.makeGVC(version=Versionage(major=major, minor=minor))) + body

    return StreamOp(apply)
