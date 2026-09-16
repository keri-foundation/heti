"""The holder's own act on bytes it already holds: reduce a credential to a partial disclosure.

Neither issuance nor verification (@4wyvymuw). A holder handed a credential in full decides what
a particular verifier sees, and the withheld parts travel as their bare SAIDs.

Both sections can be reduced, and they are reduced by opposite verbs because their defaults are
opposite. An AGGREGATE withholds unless a block is named, so ``reveal`` names wire indices and a
holder who names nothing discloses nothing; the verifier re-derives the AGID from what it
received and refuses a disclosure whose zeroth element disagrees (``verifying._aggregated``,
~26iw). An ATTRIBUTE section travels whole unless something is taken away, so ``conceal`` names
paths — ``a`` for the section, ``a/<label>`` for one sub-block (@9qlhzd30). Naming nothing is
not "disclose everything": it is refused, because the credential a holder already has IS the full
disclosure, and a verb that returned it unchanged would be indistinguishable from one that
withheld what it was asked to.

Neither reduction changes the credential's SAID. An ACDC's ``d`` commits to its most compact
form, where the aggregate section *is* the agid and a section's own ``d`` already stands for its
contents, so a disclosure and the full credential are the same credential by name — which is what
lets the same TEL and the same issuer signature stand behind both.

The verification half was already built for both, and nothing here re-derives anything: each
reduction swaps a block for a SAID the issuer derived, and a tampered expanded section fails the
ACDC's own most-compact check on the far side (``verifying.py``'s ``_rules`` records the same).
"""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence

from keri.core import Counter, serdering
from keri.core.mapping import Aggor
from keri.kering import Version

from . import errors

__all__ = ["disclose"]

_GENUS = bytes(Counter.makeGVC(version=Version))
"""The genus pin heti's own artifacts open with (@4ixjgb), carried onto the reduced bytes."""


def disclose(*, acdc: bytes, reveal: Sequence[int] = (),
             conceal: Sequence[str] = ()) -> bytes:
    """Reduce an ACDC to a partial disclosure, and return the bytes.

    Two sections, two polarities, one verb, and the asymmetry is the point rather than an
    inconsistency (@9qlhzd30). An **aggregate** withholds unless a block is revealed, so
    ``reveal`` names wire indices and a holder who names nothing discloses nothing. An
    **attribute** section is the opposite — it travels whole unless something is reduced — so
    ``conceal`` names what to take away, and naming nothing is refused rather than treated as
    "disclose everything": the credential a holder already has IS the full disclosure, and a call
    that returned it unchanged could not be told from one that withheld what it was asked to.
    Naming both is refused: they reduce different sections and a call asking for both is asking
    for two different credentials.

    ``conceal`` takes paths into the attribute section: ``"a"`` is the whole section, reduced to
    its SAID, and ``"a/<label>"`` is one sub-block reduced to its own. Paths rather than the
    aggregate arm's indices because label-based pathing is the attributive form's one advantage
    over an aggregate — `bakobo/schema`'s own `docs/choosing-attribute-vs-aggregate.md` makes
    that the reason to choose ``a`` at all, so numbering the labels away would discard it.
    Concealing the section subsumes any sub-block inside it, so naming both is not an error.

    Neither reduction changes the credential's SAID, which is what lets one issuer signature and
    one TEL entry stand behind every layer.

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
    if isinstance(conceal, (str, bytes)) or not isinstance(conceal, Sequence):
        raise TypeError(
            f"conceal is a sequence of paths, not {type(conceal).__name__}. One path is a str — "
            "`a` for the whole attribute section, `a/<label>` for one sub-block — so a bare "
            "string would read as a sequence of its own characters."
        )
    if any(not isinstance(path, str) for path in conceal):
        raise TypeError("each entry in conceal is a str naming a path into the `a` section.")
    if reveal and conceal:
        raise TypeError(
            "reveal reduces an aggregate section and conceal reduces an attribute section, and a "
            "credential carries one or the other — `a` and `A` are an alternate pair. Naming both "
            "asks for two different credentials."
        )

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

    if conceal:
        return _concealed(serder, conceal)

    section = serder.sad.get("A")
    if not isinstance(section, list) or len(section) < 2:
        # An attribute credential reaching here was called with neither parameter, so it asked
        # for no reduction at all. Refused rather than returned whole, which is this module's
        # standing posture — a caller who asked for a disclosure and got the whole credential
        # back has no way to tell — and named for what it is rather than complaining about a
        # missing `A` section the caller never mentioned (PR #11 review).
        if isinstance(serder.sad.get("a"), Mapping):
            raise TypeError(
                "this is an attribute credential and `conceal` named nothing, so there is no "
                "reduction to make. Name what to withhold — `a` for the whole section, "
                "`a/<label>` for one sub-block — or don't call disclose at all: the credential "
                "you already hold IS the full disclosure."
            )
        raise TypeError(
            "this credential carries no aggregate section to reduce. Reducing an attribute "
            "section is `conceal=`, which names paths rather than indices."
        )

    # The deep copy is keripy's own requirement rather than caution: Aggor walks the list it is
    # handed, and this one belongs to the parsed credential the caller still holds.
    aggor = Aggor(ael=json.loads(json.dumps(section)), kind=serder.kind)
    wanted = sorted({1, *(index for index in reveal if index > 0)})
    ael, _ = aggor.disclose(indices=wanted)
    reduced = serdering.SerderACDC(sad=dict(serder.sad, A=ael), makify=True)
    return _GENUS + bytes(reduced.raw)


def _concealed(serder, conceal: Sequence[str]) -> bytes:
    """Reduce the attribute section at each named path, and re-serialize.

    Nothing is recomputed. Each reduction swaps a block for the ``d`` that block already carries,
    which is the SAID the issuer derived over its most compact form — so the credential's own
    SAID is unchanged and the issuer's signature still stands. A block heti did not fill has no
    ``d`` to swap in, and is refused rather than silently left whole.
    """
    section = serder.sad.get("a")
    # Matched exactly rather than normalized. `"/a"`, `"a/"` and `"a//x"` are refused instead of
    # being read charitably as `a`, for the reason every other door here refuses a malformed
    # value: heti does not decide what one meant. A holder whose path is a character off has a
    # model of the verb that is a character off, and saying so costs them less than a disclosure
    # that reduced something other than what they named.
    whole = "a" in conceal
    named = set()
    for path in conceal:
        if path == "a":
            continue
        label = path.split("/", 1)[1] if path.startswith("a/") else ""
        if not label or "/" in label:
            raise errors.NOTHING_TO_CONCEAL(said=serder.said, path=path)
        named.add(label)

    if not isinstance(section, Mapping) or not section.get("d"):
        # Either there is no attribute section at all — an aggregate, or one already compacted —
        # or heti never filled the block's `d`, which is every credential issued before
        # @9qlhzd30. Both are refusals rather than a no-op, because a caller that asked for a
        # disclosure and got the whole credential back has no way to tell.
        raise errors.NOTHING_TO_CONCEAL(said=serder.said, path=", ".join(conceal))

    if whole:
        # The section's own `d` IS its most compact form, so concealing the whole section
        # subsumes every sub-block inside it and the named ones need no separate handling.
        return _resealed(serder, section["d"])

    reduced = dict(section)
    for name in sorted(named):
        block = reduced.get(name)
        if not isinstance(block, Mapping) or not block.get("d"):
            raise errors.NOTHING_TO_CONCEAL(said=serder.said, path=f"a/{name}")
        reduced[name] = block["d"]
    return _resealed(serder, reduced)


def _resealed(serder, section) -> bytes:
    """The credential with its attribute section replaced, re-serialized under the same SAID."""
    rebuilt = serdering.SerderACDC(sad=dict(serder.sad, a=section), makify=True)
    return _GENUS + bytes(rebuilt.raw)
