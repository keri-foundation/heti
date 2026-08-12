"""The produce half's error registry.

The grammar is @cohnne's and the IS-A test is @jqffos's — write a dot only where the child
genuinely IS-A the parent — and the four judgments that shaped these particular leaves are recorded
in @60sgyvuq. Two of them are worth repeating where the codes are:

A passcode that does not open a lockbox is **one** leaf whatever is wrong with it, because from
outside wrong, empty and too short are one fact and telling them apart tells an attacker which half
of a guess was right. The 21-character floor is checked on *create* only, where refusing to build
something weak is a different act with its own code.

Everything wrong with a witness a caller **named** lives under ``e.input.format.witness.``, because
every one of those is decidable by inspecting the request alone — the standard's own boundary for
``input`` — and none needs the network.

Codes classify by meaning and never by origin, so where this half meets an obstacle the consume
half already named, it raises the identical code by importing it.
"""

from __future__ import annotations

from heti.anchored.errors import (  # noqa: F401 — re-exported deliberately
    DUPLICITY,
    MISSING_KEL,
    PENDING_WITNESS,
)
from heti.errors import BakoboError, ErrorCode

__all__ = ["BakoboError", "DUPLICITY", "MISSING_KEL", "PENDING_WITNESS"]

# --- getting into the lockbox ---

BAD_PASSCODE = ErrorCode(
    "e.id.invalid.passcode.f",
    "That passcode doesn't open this lockbox.",
    hint="I won't say whether it was wrong, empty or too short — that would tell someone guessing "
         "which half of the guess to keep.",
)

SHORT_PASSCODE = ErrorCode(
    "e.input.range.passcode.f",
    "That passcode is too short to protect a lockbox, so I won't build one around it.",
    detail="A passcode needs at least {floor} characters and yours has {length}, so I won't build "
           "a lockbox around it.",
    args=("floor", "length"),
    hint="This is checked when the lockbox is created, which is the only moment the choice is "
         "still free.",
)

# --- the lockbox's own condition ---

LOCKBOX_EXISTS = ErrorCode(
    "e.state.conflict.lockbox.exists.f",
    "There is already a lockbox here, and I will not write over key material.",
    detail="There is already a lockbox at {path}, and key material that is written over is gone "
           "for good.",
    args=("path",),
    hint="Open it instead, or choose a path that holds nothing.",
)

LOCKBOX_OPEN = ErrorCode(
    "e.state.conflict.lockbox.open.f",
    "This lockbox is already open in this process, and a second handle onto it can destroy keys.",
    detail="The lockbox at {path} is already open in this process. Two handles onto one keystore "
           "can leave it unable to rotate, silently.",
    args=("path",),
    hint="Share the lockbox you already have; it is safe to use from any thread.",
)

LOCKBOX_CLOSED = ErrorCode(
    "e.state.conflict.lockbox.closed.f",
    "This lockbox is closed, and I won't quietly reopen one you shut.",
    hint="Open it again explicitly if you meant to keep working.",
)

NO_LOCKBOX = ErrorCode(
    "e.state.missing.lockbox.f",
    "There is no lockbox where you pointed me.",
    detail="I found no lockbox at {path}: {found}.",
    args=("path", "found"),
    hint="This is not a passcode problem — nothing there was even asked for one.",
)

NO_PARENT = ErrorCode(
    "e.state.missing.parent.f",
    "The directory that would hold this lockbox does not exist, and I won't create a tree of them.",
    detail="I would have to create {parent} first, and silently building a path is how key "
           "material ends up somewhere nobody meant.",
    args=("parent",),
    hint="Create the parent directory yourself, so the location is your decision.",
)

# --- the world outside ---

FILESYSTEM_REFUSED = ErrorCode(
    "e.env.filesystem.f",
    "The filesystem refused, so there is nothing I can do about it from here.",
    detail="The filesystem refused at {path}: {cause}.",
    args=("path", "cause"),
    hint="I didn't decide this one, so the cause above is the operating system's own words.",
)

# --- finding a facet ---

NO_SUCH_FACET = ErrorCode(
    "e.state.missing.facet.f",
    "This lockbox holds no facet like that.",
    detail="This lockbox holds no facet {addressed}.",
    args=("addressed",),
    hint="`facets()` lists what is here; only the owner ever gets that list.",
)

AMBIGUOUS_ALIAS = ErrorCode(
    "e.state.conflict.alias.f",
    "More than one facet answers to that alias, so I won't guess which you meant.",
    detail="{count} facets answer to the alias {alias}, so I won't guess which you meant.",
    args=("count", "alias"),
    hint="An alias is a local nickname and was never promised to be unique. Address the facet by "
         "its AID.",
)
