"""Whether an identifier is built well enough to rely on, and what to do when it is not.

Not :mod:`heti.anchored.produce.fitness`, which checks a credential against its schema.

`this.i` @4dyjv053. COIA's unfit flag is the one the convention hands back to the application:
§6.4 makes it mandatory that an implementation have a policy governing when the flag is re-set,
and deliberately supplies none, because the right policy depends on what an application inspects
and how often.

**The split is the design.** Whether a witness count and a threshold admit duplicity detection at
all is arithmetic KERI fixes — keripy states it as ``(n+f+1)/2 <= m <= n-f`` subject to
``n >= 3f+1``, and ships the computation as ``ample``. That is not a preference, so nothing turns
it on and nothing turns it off. How many witnesses are enough, on the other hand, is a judgment,
so it lives in a file a person writes and a lockbox with no policy has no opinion at all.

heti **calls** ``ample`` rather than re-deriving the inequality. A wrong relation here would write
a false warning onto somebody's name, and this way a protocol correction arrives with a keripy
bump instead of drifting silently.

**The acceptance record is what makes it a flag rather than a recomputation.** The weaknesses stay
true after somebody decides to live with them — an identifier with one witness still has one — so
software re-checking the facts would re-flag forever. What is stored is the decision. The re-set
policy §6.4 demands, stated plainly: a weakness named in the record does not set the flag, and one
that is not does.

This module reads key state and configuration and returns findings. It writes nothing and decides
nothing about names; what to do with a finding belongs to the screens.
"""

from __future__ import annotations

from heti.tui import config as configuring

__all__ = ["ACCEPTED_SEPARATOR", "WEAKNESSES", "accepted_in", "described", "weaknesses_of"]

ACCEPTED_SEPARATOR = ","
"""How accepted weaknesses are joined in the one text field that holds them."""

TOO_FEW_WITNESSES = "witnesses"
BELOW_KAWA = "toad"

WEAKNESSES = {
    TOO_FEW_WITNESSES: "It designates fewer witnesses than this lockbox's settings ask for. "
                       "More witnesses means more parties who would have to collude, or fail "
                       "together, before its history could be rewritten.",
    BELOW_KAWA: "Its witness threshold is too low for the number of witnesses it designates, "
                "so a fork in its history could go unnoticed: some witnesses could receipt an "
                "event the others never saw, and no witness would be in a position to "
                "contradict them.",
}
"""What each weakness means, in the words a screen can show.

Named rather than numbered, because the name is what the acceptance record stores and a person
reading a raw contact record should be able to tell what they agreed to."""


def described(weakness: str) -> str:
    """One weakness in the user register, or a plain statement that this build has no words.

    A record written by a later version of heti may name something this one does not inspect,
    and passing over it silently would hide an acceptance somebody made.
    """
    return WEAKNESSES.get(
        weakness,
        f"{weakness}: this version of heti does not know what that weakness is. It was "
        f"recorded by a later one.",
    )


def weaknesses_of(state, settings) -> tuple[str, ...]:
    """What is weak about how an identifier is built, given what this lockbox asks for.

    The protocol's check runs whatever the settings say; the count check runs only where a
    person has stated a number. An identifier that designates no witnesses has no threshold to
    get wrong, so it is never below KAWA — whether having none is weak at all is the question
    the settings answer.
    """
    from keri.core.eventing import ample

    found = []
    wanted = configuring.min_witnesses_of(settings)
    designated = len(state.witnesses)
    if wanted is not None and designated < wanted:
        found.append(TOO_FEW_WITNESSES)
    if designated and state.witness_threshold < ample(designated):
        found.append(BELOW_KAWA)
    return tuple(found)


def accepted_in(record: str) -> frozenset[str]:
    """The weaknesses somebody has decided to live with, out of the text that holds them."""
    return frozenset(part for part in record.split(ACCEPTED_SEPARATOR) if part)
