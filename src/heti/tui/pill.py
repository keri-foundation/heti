"""The pill: one line that says which value this is, drawn by entviz.

heti draws no pill of its own. The rendering — a four-glyph color-bar prefix, then the
value's own cells in their own colors, with separators that summarize the cells they hide —
belongs to ``entviz.terminal`` and is designed in ``[private reference]``.
This module is the one place heti reaches it, so the day that package moves (its §6 says a
breaking change would have to rename the import) the change costs one line here.

What is heti's, and lives here:

* **Which rung of color.** Capability detection is the host's: ``heti.tui.console`` reads
  ``NO_COLOR``, ``FORCE_COLOR`` and ``isatty``, and it arrives at entviz only as ``256`` or
  ``none``. There are two rungs and no more — truecolor renders as unstyled text on the
  target terminal, and indices 0-15 are the user's theme (terminal-pill.md §2).
* **Failing closed.** A value entviz cannot characterize is refused rather than drawn: a
  pill for a value that was never parsed would be a lie about which value it is.
* **Nothing else.** heti never paints over or around a pill. Every span sets both its
  foreground and its background, so a pill renders identically on light and dark terminals,
  and a ``Style`` code wrapped around it could only disagree with that.

The pill affords *recognition* — "have I seen this one, is this the one I meant?" — and
never verification (terminal-pill.md §1). The screens keep that sound: the full value is
always one command away, and the ceremony that clears a contact's doubt compares whole
values over an out-of-band channel (docs/history/tui-design.md §4).
"""

from __future__ import annotations

import importlib
from typing import TYPE_CHECKING

from heti.tui import errors
from heti.tui.style import Style

if TYPE_CHECKING:  # pragma: no cover - @2l8n5g9x: the import that must not happen at run time
    from entviz.terminal import Pill

__all__ = ["paint", "render_pill", "render_whois"]

_RUNGS = {True: "256", False: "none"}
"""The console's color decision, as entviz's two rungs."""


def _terminal():
    """entviz's terminal subpackage, imported at the moment a pill is wanted.

    Never at module scope: ``heti.tui.commands`` is imported by the console script, which is
    registered unconditionally and must answer ``heti --help`` from a base install, where
    the ``tui`` extra — entviz included — is not there at all (docs/history/tui-design.md §2). A
    base install that somehow reaches a pill gets the missing-extra refusal every other
    interactive obstacle leaves through, rather than a bare ``ImportError``.
    """
    try:
        return importlib.import_module("entviz.terminal")
    except ImportError as failure:
        raise errors.TUI_MISSING() from failure


def _drawn(kind: str, value: str) -> Pill:
    """One entviz rendering of ``value``, with its refusal turned into heti's.

    entviz raises ``ValueError`` for anything its parser does not recognize, refusing to
    fall back to base64 the way its ``render()`` does — which is exactly the posture a
    typed identifier needs, so it is carried through as the refusal a person reads.
    """
    if not isinstance(value, str):
        raise TypeError(f"a pill renders a str value, not {type(value).__name__}")
    try:
        return getattr(_terminal(), kind)(value)
    except ValueError as failure:
        raise errors.UNCHARACTERIZED(value=value) from failure


def render_pill(value: str) -> Pill:
    """The pill for one value: about 19 columns, cells shown whole or not at all.

    No label. The alias is heti's own column and is rendered first, by the screen; the pill
    is the value alone, which is what lets the same value look the same everywhere.
    """
    return _drawn("pill", value)


def render_whois(value: str) -> Pill:
    """The whois line: the same prefix, and every cell — so the pill in a listing and the
    expansion of it tie together by eye (terminal-pill.md §1)."""
    return _drawn("whois", value)


def paint(rendered: Pill, style: Style) -> str:
    """A rendering, serialized at the rung this console's ``Style`` decided.

    Padding is the caller's, and happens before painting: an escape sequence has width in
    bytes and none on the screen, so a pill padded around its own color codes would be
    aligned in neither form. ``Pill.width`` is what a column is measured with.
    """
    return _terminal().ansi(rendered, color=_RUNGS[style.enabled])
