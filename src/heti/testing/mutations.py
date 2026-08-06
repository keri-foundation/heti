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
        return stream[GENUS_LENGTH:] if stream.startswith(b"-_A") else stream

    return StreamOp(apply)


def unknown_genus(*, code: str = "DAA") -> StreamOp:
    """Label the replay with a genus version no build has a count-code table for.

    Spliced rather than constructed, because keripy refuses to *build* a counter for a major
    version it does not know — which is the point: only a stranger's stream can carry one.
    """
    def apply(stream):
        body = stream[GENUS_LENGTH:] if stream.startswith(b"-_A") else stream
        return b"-_AAA" + code.encode() + body

    return StreamOp(apply)


def regenus(*, major: int, minor: int) -> StreamOp:
    """Relabel the replay as a CESR genus version it was not built under.

    The tables reassign code points across the v1/v2 boundary — ``-A`` is ``ControllerIdxSigs`` in
    v1 and ``GenericGroup`` in v2 — so a wrong label mis-frames attachments rather than being
    cosmetic.
    """
    def apply(stream):
        body = stream[GENUS_LENGTH:] if stream.startswith(b"-_A") else stream
        return bytes(Counter.makeGVC(version=Versionage(major=major, minor=minor))) + body

    return StreamOp(apply)
