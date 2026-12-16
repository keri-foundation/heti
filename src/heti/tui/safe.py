"""Text from outside, on its way to a terminal.

A terminal is an interpreter before it is a display: a handful of the characters written to it
are instructions, and the sequences they start move the cursor, erase what is already on screen,
and write to the clipboard. Most of what heti prints was composed by somebody else — a schema's
title and description come out of fetched JSON, a credential's attributes are whatever its
issuer wrote, an OOBI is where a stranger says they live, and an alias in a restore report is
read out of an archive a person was handed. Untrusted input never carries authority (AGENTS.md),
and on this surface authority is the ability to make the terminal *do* something.

The rule is applied twice, deliberately, because the two layers fail differently.

**The field rule.** :func:`safe` is what a screen composes with. One field is one line, bounded
in length, with every character a terminal would obey removed. The screens read their untrusted
values through it, and ``tests/tui/test_untrusted.py`` fails if one of them stops.

**The sink rule.** :class:`Guarded` wraps both of a :class:`~heti.tui.console.Console`'s streams,
so *everything* heti prints passes it on the way out. It keeps the one escape sequence heti
itself composes — ``ESC [ … m``, which sets colour and does nothing else, and which is all that
:class:`~heti.tui.style.Style` and entviz emit — and drops every other escape, wherever it came
from. A screen that forgets :func:`safe` therefore still cannot emit a cursor move, an erase or
an OSC; what it loses is the length bound and the one-line guarantee. Printing raw is not
something a screen can do by accident: it would have to reach around the console for a stream of
its own.

**Stripped, never escaped.** A rendered ``\\x1b`` is more text for a person to read past, and it
puts a lie on screen where the honest answer is that a schema's description held something that
was never text. What is dropped is dropped whole; nothing is substituted, because a substituted
space would forge a word boundary — ``un`` and ``confirmed`` glued by a backspace should not
come out reading ``un confirmed``.

**Non-ASCII is kept.** A schema title in Chinese is an ordinary schema title, and stripping what
is merely unfamiliar would mangle honest content while stopping nothing: a homoglyph is a
letter, and no filter can make an alias unmistakable — the confirm ceremony compares whole
values for exactly that reason (docs/history/tui-design.md §4). What is dropped among the non-ASCII is
only what a person cannot see: the zero-width characters, which make two different aliases
render identically on a surface whose whole job is recognition, and the bidi overrides, which
reorder a line so that what is read is not what is stored. That costs the joiners a few scripts
and the emoji sequences use, and an invisible character inside an alias is the worse of the two.
"""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Iterable
from typing import TextIO

from heti.coia import joiner_licensed as coia_joiner_licensed

__all__ = ["FIELD_CAP", "Guarded", "printable", "safe", "safe_all"]

_SGR = re.compile(r"(\x1b\[[0-9;]*m)")
"""The only escape sequence heti composes: select-graphic-rendition, which sets colour and
weight. It moves nothing, erases nothing and reaches nothing outside the screen, which is what
makes it the one sequence that can be let through by shape rather than by provenance."""

_HIDDEN = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})
"""The Unicode categories nothing on a screen may come from: the C0 and C1 controls and DEL
(``Cc``), the format characters — zero-width, joiners, bidi overrides (``Cf``) — lone surrogates
(``Cs``), and the two separators that are line breaks in their own right (``Zl``, ``Zp``).

Unassigned code points (``Cn``) and the private-use areas (``Co``) are deliberately kept. Both
draw as a glyph or as tofu and neither is an instruction, while stripping them would silently
mangle text written for a font this machine has, or for a Unicode version newer than the one
this Python was built against."""

FIELD_CAP = 200
"""How many characters of one field a screen will show.

A field is one line, and the bound is the point past which a line stops being one. Two and a
half rows of an eighty-column terminal is enough for any honest title, description, address or
attribute value — and short enough that no single field can scroll an authoritative line, such
as the standing a credential screen ends with, off the top of the screen. It comfortably exceeds
every value heti shows whole: an AID or a SAID is forty-four characters.

Per field rather than per screen, so what a screen costs is bounded by how many fields it has
rather than by what any one of them says."""


def safe(value) -> str:
    """One field, as a screen may show it: one line, bounded, and drawn rather than obeyed.

    Normalized first, which is what "normalize before echo" asks for (docs/history/tui-design.md §4):
    NFC composes what can be composed, so the characters counted against the bound are the ones
    a terminal will draw, and two spellings of one word do not render as two words. Canonical
    composition only — NFKC would rewrite ﬁ as fi and ½ as 1⁄2, which is editing somebody's text
    rather than displaying it.

    Anything that is not already a string is rendered as one — an attribute value may be a
    number or a nested block, and a screen surfaces what the credential says (@3pszqp).
    """
    text = _drawn(unicodedata.normalize("NFC", str(value)), keep="")
    if len(text) <= FIELD_CAP:
        return text
    return f"{text[:FIELD_CAP]}… ({len(text) - FIELD_CAP} more characters, not shown)"


def safe_all(values: Iterable) -> tuple[str, ...]:
    """The same rule over a sequence of fields — a schema's addresses, an ACDC's attributes.

    A tuple rather than a generator, so a screen can ask whether there is anything to show
    without consuming what it would show.
    """
    return tuple(safe(value) for value in values)


def printable(text: str) -> str:
    """A whole screen, with every escape sequence heti did not compose taken out of it.

    Newlines survive here and nowhere else: a screen is many lines, and a field is one.
    """
    return "".join(
        piece if _SGR.fullmatch(piece) else _drawn(piece, keep="\n")
        for piece in _SGR.split(text)
    )


def _drawn(text: str, keep: str) -> str:
    """``text`` with every character a terminal would obey rather than draw removed.

    A joiner is the one exception, and it is licensed by position rather than by permission: kept
    exactly where orthography requires it, which is after a virama or between two Arabic letters
    (RFC 5892's CONTEXTJ rule, and COIA §5.1). Everything else in the format category still goes,
    including every bidi override, none of which any orthography needs.

    That keeps the ruling this filter was built on — @79hc8zgy's third condition, that shown
    characters always match what a full rendering would show — while paying less for it. The
    homograph channel the blunt rule closed was a bare joiner between two Latin letters making two
    aliases render identically on a surface whose whole job is recognition; a Latin letter is not a
    virama and is not Arabic, so that is still closed. What stops being collateral damage is
    Sinhala, Devanagari, Malayalam, Persian and Urdu, whose words change meaning without it.
    """
    return "".join(
        character for at, character in enumerate(text)
        if character in keep
        or unicodedata.category(character) not in _HIDDEN
        or coia_joiner_licensed(text, at)
    )


class Guarded:
    """A stream that draws what it is given, whatever it was given.

    Everything else a stream does is the stream's own — ``flush`` and ``isatty`` for a terminal,
    ``getvalue`` for a test — so only ``write`` is this class's, and the rest is delegated.
    """

    def __init__(self, stream: TextIO) -> None:
        self.stream = stream

    def write(self, text: str) -> int:
        """Write the drawable part of ``text``, and report the whole of it as written.

        The caller handed this text over and none of it is still pending; what was dropped was
        never going to appear, and a short count would invite a caller to write it again.
        """
        self.stream.write(printable(text))
        return len(text)

    def __getattr__(self, name: str):
        return getattr(self.stream, name)


def guarded(stream) -> Guarded:
    """``stream``, guarded — and the same object if it is guarded already."""
    return stream if isinstance(stream, Guarded) else Guarded(stream)
