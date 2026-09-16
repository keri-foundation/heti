"""What a witness declares about itself, and what an identifier inherits from its witness set.

`this.i` @0uq4v4fg. A witness needs a way to say "I am laboratory infrastructure, do not build
anything consequential on me", and an AID witnessed by one inherits that. The reason the claim is
worth reading at all is that only the negative direction exists: there is a ``testnet`` tag and
deliberately no ``production`` tag, so a witness can speak against its own interest and cannot
speak for it. **Silence therefore means "nothing claimed" and never "this is fine"**, and nothing
built on this module may render a missing tag as assurance.

The carrier is a signed ``/decl/tags`` reply message, which is the channel ``/loc/scheme`` and
``/end/role`` already use, and which exists precisely because a non-transferable witness AID's
degenerate KEL cannot carry a fact about the witness (@39j9vrt2). heti needs no door of its own for
it: :func:`heti.anchored.produce.lockbox._absorb_replies` already registers the reply routes, so
a declaration is verified against the witness's own key and stored under BADA on the very fetch
that taught this lockbox where the witness lives.

**This module knows nothing about COIA.** A tag is a bare name from a vocabulary witnesses and
consumers share; that ``testnet`` happens to line up with a flag digit is the display layer's
business, and that layer is the only one allowed to import ``heti.coia`` (@9z0gf872).

Two bounds are load-bearing rather than defensive. A declaration is **somebody else's bytes**,
arriving over the network from a party heti has by definition not decided to trust, so
:func:`admitted` is a door in the sense of ``dev/standards/input-handling.md`` — size, then shape,
then meaning, each only trustworthy if the one before it ran. And the memory below is heti's own
record of what it has seen, which is the one thing here that must never quietly become empty.
"""

from __future__ import annotations

import json
import os
import re
import tempfile
from dataclasses import dataclass

from . import errors

__all__ = ["Inherited", "MAX_TAGS", "MAX_TAG_LENGTH", "MEMORY_FILE", "TESTNET", "admitted",
           "declared_in", "inherit", "memory_file", "remember", "remembered"]

TESTNET = "testnet"
"""The one tag heti acts on, its meaning taken verbatim from the witness's vocabulary: an
experimental, test or demonstration environment with no real-world consequence to reputation,
governance or cost."""

MAX_TAGS = 16
"""A flood guard on one witness's declaration, not an opinion about how many tags it legitimately
has. Far past any real configuration and far below anything that would trouble this process."""

MAX_TAG_LENGTH = 64
"""Likewise a guard. A name that needs 64 characters is not communicating."""

#: One segment: a letter, then letters, digits and hyphens. Segments join with dots, so a bare name
#: is the shared vocabulary and a dotted one is somebody's own. The inner repetition is anchored on
#: a literal dot no segment character can match, so the pattern cannot backtrack catastrophically —
#: a door that hangs on hostile input has turned a refusal into a denial of service.
_SEGMENT = r"[a-z][a-z0-9-]*"
_SHAPE = re.compile(rf"^{_SEGMENT}(?:\.{_SEGMENT})*$")

TAGS = "tags"
"""Which kind of declaration this module reads. Witnesses also declare key/value *attributes*,
which no AID inherits — union is defined for a set of names and undefined for pairs, since three
witnesses reporting three regions have no natural merge. Nothing in heti reads one yet (~3mk6)."""

MEMORY_FILE = "declarations.json"
"""Where a lockbox keeps what it has seen its witnesses declare.

At the top of the home beside the lockbox's configuration copy, rather than in keripy's contact
store where the alias parts and the acceptance record live (@39j9vrt2). ``learn_witness``
deliberately writes no contact entry, so a field keyed by a witness AID would make every declaring
witness appear in ``contacts`` as a nameless entry — a visible change to an unrelated screen,
smuggled in by a storage choice. A backup is the whole home, so this travels with the lockbox,
which is right: the memory is this consumer's, and restoring a lockbox restores what it had seen.
"""

MEMORY_CAP = 1 << 20
"""The most heti will read back from its own memory. It writes the file, so exceeding this means
something else did."""

_VERSION = 1
_WITNESSES = "witnesses"
_VERSION_FIELD = "version"


@dataclass(frozen=True)
class Inherited:
    """What an identifier's witness set says about it, and whom this lockbox could not ask.

    Four members rather than two, because the difference between the last two is exactly what a
    reader would otherwise get wrong. ``silent`` is a witness heti reached that declared nothing,
    which under @0uq4v4fg is a real if weak signal. ``unasked`` is a witness heti has no address
    for and has never spoken to, which is a fact about heti rather than about the witness.
    """

    tags: tuple[str, ...]
    """The union across the set, sorted. Monotone by construction: one tagged witness is enough,
    and no quorum of silent ones excuses it."""

    declared: tuple[str, ...]
    """The witnesses that have said something, whether just now or in this lockbox's memory."""

    silent: tuple[str, ...]
    """The witnesses heti can reach that have declared nothing."""

    unasked: tuple[str, ...]
    """The witnesses heti has never reached, so it has no idea what they would say."""


def admitted(*, tags) -> tuple[str, ...]:
    """Bound a declaration that arrived over the wire, and keep the names that are names.

    Size first and specifically before shape: checking sixteen thousand names in order to discover
    there were too many has already paid the cost the bound exists to avoid. A declaration that
    exceeds the count admits **nothing** rather than its first sixteen, because a truncation heti
    chose is heti deciding which of somebody's statements to read.

    Past the count, a malformed entry is dropped rather than poisoning the whole declaration. A tag
    is a name in a shared vocabulary, and an unrecognized *well-formed* one passes through
    opaquely, because a consumer that refused a name it did not know would make the vocabulary
    unextendable — while a name that is not a name at all carries nothing to pass on.

    ``None`` means no declaration, which is the state every witness in the world is in until its
    operator says otherwise.
    """
    if tags is None:
        return ()
    supplied = list(tags)
    if len(supplied) > MAX_TAGS:
        return ()
    return tuple(sorted({
        tag for tag in supplied
        if isinstance(tag, str) and len(tag) <= MAX_TAG_LENGTH and _SHAPE.match(tag)
    }))


def declared_in(*, db, aid: str) -> tuple[str, ...]:
    """What keripy currently holds as ``aid``'s own signed declaration.

    Current, and therefore not enough on its own: BADA keeps the latest reply from an author and
    replaces an earlier one, so this answers what the witness says *today*. What it said before is
    the memory's job, and :func:`inherit` reads both.
    """
    record = db.decls.get(keys=(aid, TAGS))  # ~53fn
    return admitted(tags=None if record is None else record.tags)


def memory_file(*, home: str) -> str:
    """Where this lockbox keeps what it has seen, whether or not anything is there yet."""
    return os.path.join(home, MEMORY_FILE)


def remembered(*, home: str) -> dict[str, tuple[str, ...]]:
    """Every tag this lockbox has ever seen a witness declare, by witness.

    Empty for a lockbox that has seen nothing, which is every lockbox made before this existed.

    **Unreadable is a refusal and never an empty answer.** Silently forgetting is precisely the
    laundering this memory exists to prevent, so a file that will not parse stops the act and names
    itself rather than letting a witness's history evaporate into a clean-looking mint. The cost is
    real and accepted: a corrupted file blocks minting until somebody deletes it, and the refusal
    says which file.
    """
    path = memory_file(home=home)
    try:
        with open(path, "rb") as source:
            raw = source.read(MEMORY_CAP + 1)
    except FileNotFoundError:
        return {}
    except OSError as failure:
        raise errors.FILESYSTEM_REFUSED(
            path=path, cause=failure.strerror or str(failure),
        ) from failure
    if len(raw) > MEMORY_CAP:
        raise errors.DECLARATIONS_UNREADABLE(
            path=path, cause=f"it is larger than the {MEMORY_CAP} bytes heti writes",
        )
    try:
        held = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError) as failure:
        raise errors.DECLARATIONS_UNREADABLE(path=path, cause=str(failure)) from failure
    return _shaped(held, path)


def _shaped(held, path: str) -> dict[str, tuple[str, ...]]:
    """The parsed memory as heti wrote it, or the refusal that it is not.

    Checked rather than coerced, for the reason every door in this repo is: what heti can make of a
    damaged file is a guess, and a guess here silently drops exactly the witnesses whose history
    somebody would most want dropped.
    """
    witnesses = held.get(_WITNESSES) if isinstance(held, dict) else None
    if not isinstance(witnesses, dict) or not all(
        isinstance(aid, str) and isinstance(tags, list)
        and all(isinstance(tag, str) for tag in tags)
        for aid, tags in witnesses.items()
    ):
        raise errors.DECLARATIONS_UNREADABLE(
            path=path, cause="it does not hold the tags-by-witness mapping heti writes",
        )
    return {aid: tuple(sorted(set(tags))) for aid, tags in witnesses.items()}


def remember(*, home: str, seen: dict[str, tuple[str, ...]]) -> None:
    """Add what was just observed to what this lockbox already knew. Union only.

    Never a replacement: a tag once seen is never taken out, which is where @dhh2gnvv's
    monotonicity lives. The witness cannot make its own assertion immutable — no carrier available
    to it can — so the consumer is the only place the rule can be enforced.

    Written to a neighbouring temporary file and renamed over the old one, so a lockbox that loses
    power mid-write has either the whole old memory or the whole new one. A half-written memory is
    the same failure as a missing one and is worth the four extra lines to make impossible.
    """
    held = dict(remembered(home=home))
    changed = False
    for aid, tags in seen.items():
        merged = tuple(sorted(set(held.get(aid, ())) | set(tags)))
        if merged != held.get(aid):
            held[aid] = merged
            changed = True
    if not changed:
        return
    document = {_VERSION_FIELD: _VERSION,
                _WITNESSES: {aid: list(tags) for aid, tags in sorted(held.items())}}
    path = memory_file(home=home)
    try:
        handle, temporary = tempfile.mkstemp(dir=home, prefix=f".{MEMORY_FILE}.")
    except OSError as failure:
        raise errors.FILESYSTEM_REFUSED(
            path=path, cause=failure.strerror or str(failure),
        ) from failure
    try:
        with os.fdopen(handle, "w", encoding="utf-8") as sink:
            json.dump(document, sink, indent=2, sort_keys=True)
        os.replace(temporary, path)
    except OSError as failure:
        # Split from the creation above so the cleanup only ever runs on a file that exists.
        # A temporary left behind would be a hidden file accumulating in somebody's lockbox, one
        # per failed write, which nothing would ever tell them about.
        os.unlink(temporary)
        raise errors.FILESYSTEM_REFUSED(
            path=path, cause=failure.strerror or str(failure),
        ) from failure


def inherit(*, witnesses, fresh, held, reachable) -> Inherited:
    """Sort a witness set into what it declared, what it did not, and what was never asked.

    Pure, and deliberately so (@dhh2gnvv): the caller supplies today's declarations, the memory and
    the reachability, and owns the writing. A repeated witness is one witness, because designating
    somebody twice is a mistake rather than two opinions.
    """
    collected: set[str] = set()
    declared: list[str] = []
    silent: list[str] = []
    unasked: list[str] = []
    for aid in dict.fromkeys(witnesses):
        tags = set(fresh.get(aid, ())) | set(held.get(aid, ()))
        if tags:
            declared.append(aid)
            collected |= tags
        elif reachable(aid):
            silent.append(aid)
        else:
            unasked.append(aid)
    # The tags are sorted because they are a set of names with no natural order. The three witness
    # lists keep the order they were designated in, which is the order the person chose and the
    # order every screen already shows a witness set in — and sorting them by AID instead made the
    # demo transcript differ between runs, since the AIDs are fresh each time (found 2026-09-16).
    return Inherited(tags=tuple(sorted(collected)), declared=tuple(declared),
                     silent=tuple(silent), unasked=tuple(unasked))
