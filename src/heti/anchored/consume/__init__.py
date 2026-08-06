"""The keystore-free half: replay someone else's evidence and judge it locally.

heti always verifies. A watcher amortizes *fetching*, never judgment, so there is no defer mode
and no path that accepts someone else's verdict (``this.i`` @lg5q7y).
"""

from .resolve import resolve_key_state, verify, verify_request
from .types import Agreement, AnchoredVerdict, Evidence, KeyState, Segment, Source

__all__ = [
    "Agreement",
    "AnchoredVerdict",
    "Evidence",
    "KeyState",
    "Segment",
    "Source",
    "resolve_key_state",
    "verify",
    "verify_request",
]
