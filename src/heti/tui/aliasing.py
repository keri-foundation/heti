"""Turning what heti knows about an identifier into what a person reads, and back.

`this.i` @8eunte04 puts the parts in the library and the rendering here, because rendering needs
``heti.coia`` and @9z0gf872 forbids the library importing it. This module is the whole of that
seam. Everything above it — the commands that mint, resolve, remember, rename and explain — asks
these functions rather than reaching for the convention itself, so a rule proved once is a rule no
screen can get wrong on its own.

**A parted entry is recomposed, never patched.** heti holds who, role and scope, so changing what
an alias says means saying it again from them. Editing a rendered string in place is how a flag
digit and a name segment get confused with each other, which is the collision COIA v2 moved the
flags to a suffix to escape — ``0-3m-as-supplier`` could not be told from a ``3M`` alias carrying
no flag.

**A partless entry keeps the string it was given.** Every alias in every lockbox made before this
existed is one, and so is any label a person insists on. heti reads flags off one where the person
put them there and never adds one of its own (@8t5uez4y).

**A comma is a delimiter only when digits follow it.** Somebody who called a contact ``Acme, Inc.``
wrote punctuation, and a reader that took the second half for a flag group would be inventing a
warning nobody recorded. The same reading rule is what makes it honest to refuse to *write* a flag
onto such a label: there is nowhere unambiguous to put one.
"""

from __future__ import annotations

from heti import coia
from heti.anchored.produce.naming import Naming
from heti.tui import errors

__all__ = ["compose", "described", "flags_in", "rendered"]


def compose(
    *,
    language: str,
    role: str,
    who: str = "",
    scope: str = "",
    reflexive: bool = False,
    flags: str = "",
) -> str:
    """One alias, from the three answers and the flags that qualify them.

    ``reflexive`` passes COIA's sentinel rather than the word for "me", which is how the
    convention says a reflexive alias is marked — the alternative being to inspect the string
    afterwards and guess, which it rules out by name.

    Every refusal here is reachable by typing, so each leaves through the person-facing door. The
    convention's own ``ValueError`` is right for a caller who is a programmer and wrong for one who
    is a person at a prompt.
    """
    _demand_flags_allowed(flags, reflexive=reflexive)
    try:
        return coia.create_alias(
            language,
            coia.ME if reflexive else who,
            role,
            scope,
            flags,
        )
    except ValueError as failure:
        raise errors.ALIAS_UNCOMPOSABLE(cause=_first_sentence(failure)) from failure


def _first_sentence(failure: ValueError) -> str:
    """The convention's refusal, cut to the clause that says what is wrong.

    Its messages explain themselves to a programmer over two or three sentences, and an echoed
    argument is capped at eighty characters — so passing the whole thing through would clip it
    mid-word, losing exactly the half that names the remedy. The first sentence is the claim; the
    rest is reasoning the hint already carries in the person's own register.
    """
    return str(failure).split(".")[0].strip()


def _demand_flags_allowed(flags: str, *, reflexive: bool) -> None:
    """The two rules about which digits may appear, checked before the convention is asked.

    Here rather than deeper down because a refusal is only useful if it names the person's next
    move, and the convention's own message is written for whoever is calling it.
    """
    for digit in flags:
        if digit in coia.RESERVED_FLAGS:
            raise errors.FLAG_REFUSED(
                cause=f"{digit} is a digit the convention reserves and has not given a meaning",
            )
        if digit not in coia.ASSIGNED_FLAGS:
            raise errors.FLAG_REFUSED(
                cause=f"{digit!r} is not one of the flag digits",
            )
    if reflexive and coia.FLAG_UNVERIFIED in flags:
        raise errors.FLAG_REFUSED(
            # Eighty characters, which is the cap on an echoed argument. The fact a person
            # needs is that this identifier is their own, so it leads.
            cause="this identifier is your own, and unverified is about who is behind one",
        )


def flags_in(text: str) -> tuple[str, str, str] | None:
    """An alias split into its body and its two flag groups, or ``None`` if it carries none.

    ``None`` rather than a body with empty groups when the string is not a flagged alias at all,
    because those are different facts and the second is what decides whether a flag may be written
    onto the label later. A comma with something other than digits after it is punctuation
    somebody typed, and so is a third comma: the convention allows two groups, so a string with
    more of them is not one of its aliases.

    The body comes back normalized, because the convention strips the groups before normalizing
    and a caller comparing bodies needs the same form on both sides.
    """
    try:
        return coia.parse_alias(text)
    except ValueError:
        return None


def unrecognized(registry: str) -> tuple[str, ...]:
    """The digits in the first group this build has no meaning for, in the order they appear.

    §6.3 requires a reader to surface one rather than pass over it: the registry is reserved to
    the specification, so a digit from outside it is a warning from a later version rather than
    somebody's private note — private notes go in the second group, which no reader may interpret.
    """
    return tuple(digit for digit in registry if digit not in coia.ASSIGNED_FLAGS)


def described(digit: str) -> str:
    """What one flag warns its reader about, in the words a screen can show.

    A digit with no entry is described as one, rather than skipped. Where it sits in the ordering
    is the only thing this build can honestly say about it, and the ordering is by seriousness, so
    that is worth saying.
    """
    known = coia.FLAG_MEANINGS.get(digit)
    if known is not None:
        return known
    return (
        f"Flag {digit}: this version of heti does not know what it means. It comes from a later "
        f"edition of the convention, and the digits are ordered by seriousness, so treat it as "
        f"about as serious as the ones either side of it."
    )


def rendered(named: Naming, *, language: str, flags: str) -> str | None:
    """What to store as this entry's alias, given the flags that now apply to it.

    A parted entry is recomposed from its parts, so the language it reads in follows the lockbox's
    current setting and the flags land where the convention puts them. That is also how an alias
    composed under an older edition of the convention quietly acquires the current one's shape,
    which is ~2g43. A partless one keeps its
    own spelling untouched — heti did not choose that string and has no business tidying it — and
    only gains or loses the flag suffix.
    """
    if named.alias is None:
        return None
    if named.parted:
        return compose(
            language=language,
            who=named.who,
            role=named.role,
            scope=named.scope,
            reflexive=named.reflexive,
            flags=flags,
        )
    return _relabelled(named.alias, flags)


def _relabelled(label: str, flags: str) -> str:
    """A partless label with its flag suffix replaced, or left alone where there is nothing to do.

    The label itself is never normalized on the way through: heti did not choose that string.
    Splitting it is a matter of where the delimiters are, so the label is cut at its own first
    comma rather than rebuilt from a normalized body — ``Ceci,0`` must come back as ``Ceci`` and
    not as ``ceci``.

    Refusing to write a flag onto a label whose comma is punctuation is the price of reading one
    honestly. Given ``Acme, Inc.`` and a flag, the result would read back as a label with a stray
    comma in it, and the warning would be lost the next time anything looked.
    """
    _demand_flags_allowed(flags, reflexive=False)
    parts = label.split(",") if flags_in(label) is not None and "," in label else [label]
    body = parts[0]
    private = parts[2] if len(parts) > 2 else ""
    if not flags and not private:
        return body
    if "," in body:
        raise errors.FLAG_REFUSED(
            cause="the name has a comma in it, so a flag after one more is ambiguous",
        )
    out = f"{body},{coia.canonical_flags(flags)}"
    return out + (f",{coia.canonical_flags(private)}" if private else "")
