"""A SAID over a plain JSON mapping, for callers that sign something that is not an ACDC.

(`this.i` @5gp47zn5.) Keystore-free, so it lives in the consume half. The digest is keripy's own
``Saider`` over compact JSON in the mapping's key order: one implementation of the SAID protocol
in the estate, reached through heti, so a caller that imports no keripy still gets the same SAID
any KERI tool would compute.
"""

from collections.abc import Mapping

from keri.core.coring import Saider
from keri.kering import Kinds


def saidify(sad: Mapping, *, label: str = "d") -> dict:
    """Return a copy of ``sad`` with ``label`` set to its SAID; the input is not changed.

    A received mapping verifies by comparing its ``label`` with ``saidify(received)[label]``.
    Refuses a non-mapping, a mapping without ``label``, or values JSON cannot carry.
    """
    if not isinstance(sad, Mapping):
        raise TypeError(f"a SAID is computed over a mapping, not {type(sad).__name__}")
    if label not in sad:
        raise ValueError(f"the mapping has no {label!r} field to hold its SAID")
    _, done = Saider.saidify(sad=dict(sad), label=label, kind=Kinds.json)
    return done
