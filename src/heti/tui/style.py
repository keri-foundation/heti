"""Color, and the rule that it never carries a meaning on its own.

Every semantic on a screen is a word first — an ``ERROR`` banner, a type word, an alias —
and a color second. So the plain form is the whole form, which is what lets the TUI suite
assert that stripping the escape sequences from the colored output yields the uncolored
output exactly (docs/history/tui-design.md §4, ported from utina's print doctrine).

Padding happens before painting, never after: an escape sequence has width in bytes and
none on the screen, so a field padded around its own color codes would be aligned in
neither form. Every helper here therefore takes text that is already the width it should
occupy.
"""

from __future__ import annotations

from dataclasses import dataclass

__all__ = ["BOLD", "DIM", "RED", "Style"]

_RESET = "\x1b[0m"

BOLD = "1"
DIM = "2"
RED = "31"


@dataclass(frozen=True)
class Style:
    """Whether this stream takes color, and how to apply it if it does."""

    enabled: bool

    def paint(self, text: str, sgr: str) -> str:
        """``text`` in the given SGR parameters, or ``text`` unchanged."""
        if not self.enabled:
            return text
        return f"\x1b[{sgr}m{text}{_RESET}"

    def banner(self, text: str, sgr: str) -> str:
        """A headline such as an error's: bold, and in its own color."""
        return self.paint(text, f"{BOLD};{sgr}")

    def label(self, text: str) -> str:
        """A field label or type word, which is scaffolding rather than content."""
        return self.paint(text, DIM)
