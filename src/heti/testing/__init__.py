"""Adversarial KERI fixtures: valid material from keripy, deviated one named step at a time.

heti's own suite is the first consumer; imbu and other consumers are the next, because each needs to test its
verification paths against forked KELs, forged receipts and withheld rotations, and each would
otherwise re-derive a KEL mutation kit (``this.i`` @4zqk7d).

**Public API.** @gsjd5k held publication on a property rather than a date — that ``Evidence`` had
stopped moving — and @tax6he is what stopped it: v1 recognises first-hand provenance only, so
nothing further is owed to ``Segment`` or ``Source``. The shapes here are therefore versioned and
maintained like any other public surface, and this is not a place for test-only conveniences that
consumers would come to depend on.

This package sits above both bundles and may import either, so it belongs to neither and the
import-boundary tests know it.
"""

from .baseline import Baseline, Material
from .mutations import (
    break_prior_digest,
    desync,
    drop_event,
    drop_receipts,
    receipt_from_stranger,
    receipt_over,
    regenus,
    reorder,
    resign_event,
    strip_genus,
    truncate,
    unknown_genus,
)
from .watchers import FakeWatcher
from .witnesses import TemporaryWitnesses

__all__ = [
    # the material
    "Baseline",
    "Material",
    "FakeWatcher",
    # throwaway witnesses for a script, a test or a demo (@5qnlx0wr)
    "TemporaryWitnesses",
    # deviations over events
    "break_prior_digest",
    "drop_event",
    "drop_receipts",
    "receipt_from_stranger",
    "receipt_over",
    "reorder",
    "resign_event",
    # deviations over the finished replay
    "desync",
    "regenus",
    "strip_genus",
    "truncate",
    "unknown_genus",
]
