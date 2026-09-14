"""The holder's own act on bytes it already holds: reduce an aggregate to a partial disclosure.

Neither issuance nor verification (@4wyvymuw). A holder that was handed an aggregate credential
in full decides which blocks a particular verifier sees; the rest travel as their bare per-block
SAIDs, and the verifier re-derives the AGID from what it received and refuses a disclosure whose
zeroth element disagrees (``verifying._aggregated``, ~26iw). So the verification half was already
built and this closes the other end of it.

The reduction does not change the credential's SAID. An ACDC's ``d`` commits to its most compact
form, where the aggregate section *is* the agid, so a disclosure and the full credential are the
same credential by name — which is what lets the same TEL and the same issuer signature stand
behind both.
"""

from __future__ import annotations

import json
from collections.abc import Sequence

from keri.core import Counter, serdering
from keri.core.mapping import Aggor
from keri.kering import Version

__all__ = ["disclose"]

_GENUS = bytes(Counter.makeGVC(version=Version))
"""The genus pin heti's own artifacts open with (@4ixjgb), carried onto the reduced bytes."""


def disclose(*, acdc: bytes, reveal: Sequence[int] = ()) -> bytes:
    """Reduce an aggregate ACDC to the blocks named in ``reveal``, and return the bytes.

    ``reveal`` indexes the aggregate section as it appears on the wire — ``sad["A"]`` — so index 0
    is the AGID and never a block, and index 1 is the issuee block on anything heti issued. Wire
    indices rather than a friendlier numbering because a disclosure may be reduced again by a
    holder that did not issue it and has only the artifact to go on.

    Element 1 is always revealed when it is a block, whether or not it was asked for. The fork's
    ``iseaid`` returns ``None`` for a withheld issuee block exactly as it does for a credential
    that never had one, so a verb able to withhold it would hand a holder a way to turn its own
    targeted credential into an affidavit — and hand a stranger who stole one the same (tick
    ``4gnp``). heti's half of that is here; the other half is the schema requiring the block.

    Refuses anything it cannot reduce rather than returning the bytes unchanged, because a caller
    that asked for a disclosure and got the whole credential back has no way to tell.
    """
    if not isinstance(acdc, (bytes, bytearray)):
        raise TypeError(f"an ACDC is disclosed from bytes, not {type(acdc).__name__}")
    if isinstance(reveal, (str, bytes)) or not isinstance(reveal, Sequence):
        raise TypeError(f"reveal is a sequence of indices, not {type(reveal).__name__}")
    if any(not isinstance(index, int) or isinstance(index, bool) for index in reveal):
        raise TypeError("each index in reveal is an int naming a position in the `A` section.")

    body = acdc[len(_GENUS):] if acdc.startswith(_GENUS) else acdc
    try:
        serder = serdering.SerderACDC(raw=bytes(body))
    except Exception as failure:
        raise TypeError(f"these bytes do not parse as an ACDC: {failure}") from failure
    if len(body) != serder.size:
        # The same refusal `verifying._acdc` makes at its own door, for the same reason: a parse
        # that stops at the first credential and says nothing about the rest would disclose one
        # artifact for bytes that contained another. Every input kind enters through a named door
        # and the doors agree.
        raise TypeError(
            f"{len(body) - serder.size} bytes trail the ACDC, and I won't guess at them."
        )

    section = serder.sad.get("A")
    if not isinstance(section, list) or len(section) < 2:
        raise TypeError(
            "this credential carries no aggregate section to reduce. Only the `A` form discloses "
            "selectively; an attribute section is disclosed whole or compacted to its SAID."
        )

    # The deep copy is keripy's own requirement rather than caution: Aggor walks the list it is
    # handed, and this one belongs to the parsed credential the caller still holds.
    aggor = Aggor(ael=json.loads(json.dumps(section)), kind=serder.kind)
    wanted = sorted({1, *(index for index in reveal if index > 0)})
    ael, _ = aggor.disclose(indices=wanted)
    reduced = serdering.SerderACDC(sad=dict(serder.sad, A=ael), makify=True)
    return _GENUS + bytes(reduced.raw)
