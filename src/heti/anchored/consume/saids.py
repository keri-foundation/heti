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
    plain = _plain(sad)
    if label not in plain:
        raise ValueError(f"the mapping has no {label!r} field to hold its SAID")
    if "v" in plain:
        # keripy reads a top-level v as a KERI version string; a KERI message has its own serder.
        raise ValueError("a top-level 'v' is read as a KERI version string, so a plain mapping "
                         "cannot carry one")
    _, done = Saider.saidify(sad=plain, label=label, kind=Kinds.json)
    return done


def _plain(value):
    """A plain-JSON copy of ``value``, or a refusal (Codex on #27).

    The copy is what gets hashed, so what was checked is exactly what is digested: a mapping that
    showed one set of keys to a check and another to a copy could otherwise carry a SAID no
    receiver can recompute. A NaN, a non-text key or a value JSON has no form for is refused.
    """
    if isinstance(value, Mapping):
        pairs = dict.items(value) if isinstance(value, dict) else value.items()
        copy = {}
        for key, child in pairs:
            if not isinstance(key, str):
                raise TypeError(f"a JSON key is text, not {type(key).__name__}")
            text = str.__str__(key)
            if text in copy:
                raise ValueError(f"the key {text!r} appears twice once read as JSON text")
            copy[text] = _plain(child)
        return copy
    if isinstance(value, list):
        return [_plain(child) for child in list.__iter__(value)]
    if value is None or isinstance(value, bool):
        return value
    # Each scalar through its base type's own method, so an override cannot report one value to
    # this check while the encoder writes another (Codex on #27).
    if isinstance(value, float):
        number = float.__float__(value)
        if not math.isfinite(number):
            raise ValueError("JSON cannot carry a NaN or an infinity")
        return number
    if isinstance(value, int):
        return int.__int__(value)
    if isinstance(value, str):
        return str.__str__(value)
    raise TypeError(f"JSON cannot carry a {type(value).__name__}")
