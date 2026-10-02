"""A SAID over a plain JSON mapping, for callers that sign something that is not an ACDC.

(`this.i` @5gp47zn5.) Keystore-free, so it lives in the consume half. The digest is keripy's own
``Saider`` over compact JSON in the mapping's key order: one implementation of the SAID protocol
in the estate, reached through heti, so a caller that imports no keripy still gets the same SAID
any KERI tool would compute.
"""

import math
from collections.abc import Mapping

from keri.core.coring import Saider
from keri.kering import Kinds


def saidify(sad: Mapping, *, label: str = "d") -> dict:
    """Return a copy of ``sad`` with ``label`` set to its SAID; the input is not changed.

    A received mapping verifies by comparing its ``label`` with ``saidify(received)[label]``.
    Refuses a non-mapping, a mapping without ``label`` or with a top-level ``v``, and any key or
    value JSON cannot carry exactly.
    """
    if not isinstance(sad, Mapping):
        raise TypeError(f"a SAID is computed over a mapping, not {type(sad).__name__}")
    if label not in sad:
        raise ValueError(f"the mapping has no {label!r} field to hold its SAID")
    if "v" in sad:
        # keripy reads a top-level v as a KERI version string; a KERI message has its own serder.
        raise ValueError("a top-level 'v' is read as a KERI version string, so a plain mapping "
                         "cannot carry one")
    _plain(sad)
    _, done = Saider.saidify(sad=dict(sad), label=label, kind=Kinds.json)
    return done


def _plain(value) -> None:
    """Refuse anything that would not round-trip through JSON exactly (Codex on #27).

    A SAID over a mapping JSON cannot carry, a NaN or a non-string key that collides with a
    string one once serialized, is a SAID no receiver can recompute.
    """
    if isinstance(value, Mapping):
        for key, child in value.items():
            if not isinstance(key, str):
                raise TypeError(f"a JSON key is text, not {type(key).__name__}")
            _plain(child)
    elif isinstance(value, list):
        for child in value:
            _plain(child)
    elif isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError("JSON cannot carry a NaN or an infinity")
    elif not (value is None or isinstance(value, (str, int, bool))):
        raise TypeError(f"JSON cannot carry a {type(value).__name__}")
