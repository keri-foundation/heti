"""Adversarial KERI fixtures: valid material from keripy, deviated one named step at a time.

heti's own suite is the first consumer; imbu and other consumers are the next, because each needs to test its
verification paths against forked KELs, forged receipts and withheld rotations, and each would
otherwise re-derive a KEL mutation kit (``this.i`` @4zqk7d).

**Not yet public API.** Publication is held until the ``Evidence`` shape has settled (@gsjd5k),
because these fixtures would freeze it: the trigger to publish is a settled type, not a date. It is
built to public-API standard meanwhile, and it is not a place for test-only conveniences.

This package sits above both bundles and may import either, so it belongs to neither and the
import-boundary tests know it.
"""

from .baseline import Baseline
from .watchers import FakeWatcher

__all__ = ["Baseline", "FakeWatcher"]
