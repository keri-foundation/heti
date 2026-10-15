"""The keystore-free half: replay someone else's evidence and judge it locally.

heti always verifies. A watcher amortizes *fetching*, never judgment, so there is no defer mode
and no path that accepts someone else's verdict (``this.i`` @lg5q7y).
"""

from .remote import RemoteWatcher
from .resolve import resolve_key_state, verify, verify_request
from .saids import saidify
from .session import Verifier
from .watching import DEFAULT_TIMEOUT, Watcher, gather
from .witnesses import WitnessWatcher
from .types import Agreement, AnchoredVerdict, Evidence, KeyState, Segment, Source

__all__ = [
    "DEFAULT_TIMEOUT",
    "Agreement",
    "AnchoredVerdict",
    "Evidence",
    "KeyState",
    "RemoteWatcher",
    "Segment",
    "Source",
    "Verifier",
    "Watcher",
    "WitnessWatcher",
    "gather",
    "resolve_key_state",
    "saidify",
    "verify",
    "verify_request",
]
