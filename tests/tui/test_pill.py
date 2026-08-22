"""U4: the pill — entviz's terminal rendering, reached from exactly one module.

heti draws no pill of its own. The value's cells, their colors and its printable width are
entviz's (``[private reference]``); what lives here is the single import
point, the two rungs of color the console chose between, and failing closed on a value
entviz cannot characterize. So most of these tests are delegation identities — the pill on
a heti screen is byte-for-byte what entviz draws — because anything else would be heti
having an opinion about a rendering it does not own.
"""

import importlib
import re
import sys

import pytest
from entviz.terminal import ansi
from entviz.terminal import pill as entviz_pill
from entviz.terminal import whois as entviz_whois

from heti.tui import errors
from heti.tui.pill import paint, render_pill, render_whois
from heti.tui.style import Style

AN_AID = "DKxy2sgzfplyr_tgwIxS19f2OchFHtLwPWD3v4oYimBx"
"""A 256-bit CESR identifier — the design document's own worked example."""

A_UUID = "550e8400-e29b-41d4-a716-446655440000"
"""A value of another kind, whose pill is a different width. Widths are constant within a
type and never across types (terminal-pill.md §3.2), which is why a host reads the width
rather than assuming one."""

_SGR = re.compile(r"\x1b\[([0-9;]*)m")


def test_a_pill_is_entvizs_own_rendering_of_the_value():
    drawn = render_pill(AN_AID)
    assert (drawn.plain, drawn.width) == (entviz_pill(AN_AID).plain, entviz_pill(AN_AID).width)
    assert drawn.plain == "▅█▄▃ DKxy▂19f2▃imBx"


def test_a_pill_carries_no_type_word_at_all():
    """The placeholder said "cesr key" — a theory-register word, on a screen (§5). The
    pill is the value alone, and the register it speaks is glyphs."""
    assert not re.search(r"[A-Za-z]", render_pill(AN_AID).plain.split(" ", 1)[0])
    assert "key" not in render_pill(AN_AID).plain


def test_the_whois_line_shows_every_cell_of_the_value():
    line = render_whois(AN_AID)
    assert line.plain == entviz_whois(AN_AID).plain
    assert line.plain.endswith(AN_AID), "the whole value, contiguous, on one line"
    assert line.width > render_pill(AN_AID).width


def test_a_pill_and_its_whois_line_open_with_the_same_prefix():
    """Deliberate, so the two tie together by eye (terminal-pill.md §1)."""
    assert render_whois(AN_AID).plain[:5] == render_pill(AN_AID).plain[:5]


@pytest.mark.parametrize("value", [
    "not an identifier",
    "D" + "M" * 42 + "!",  # a character no entropy alphabet contains
    "",
    " ",
])
def test_a_value_entviz_cannot_characterize_fails_closed(value, raises_code):
    """entviz raises ``ValueError`` rather than falling back to base64 the way its
    ``render()`` does; heti turns that into the refusal a person reads."""
    with raises_code(errors.UNCHARACTERIZED):
        render_pill(value)
    with raises_code(errors.UNCHARACTERIZED):
        render_whois(value)


def test_a_non_string_is_the_calling_programmer_s_mistake():
    with pytest.raises(TypeError):
        render_pill(b"D" + b"M" * 43)
    with pytest.raises(TypeError):
        render_whois(None)


def test_painting_delegates_to_entviz_at_the_rung_the_console_chose():
    drawn = render_pill(AN_AID)
    assert paint(drawn, Style(True)) == ansi(drawn, color="256")
    assert paint(drawn, Style(False)) == ansi(drawn, color="none")


def test_the_uncolored_rung_substitutes_rather_than_stripping():
    """``Pill.plain`` is the *painted* rung's text. Since entviz 0.18.3 the uncolored rung
    swaps in braille that carries what color would otherwise have said, so the two are
    deliberately different — and the uncolored one is the richer of the two (`this.i`
    @j8j0tlw0, terminal-pill.md §4.3). What still holds is that it carries no escapes."""
    drawn = render_pill(AN_AID)
    uncolored = paint(drawn, Style(False))
    assert uncolored != drawn.plain
    assert "\x1b" not in uncolored
    assert any(0x2800 <= ord(character) < 0x2900 for character in uncolored)


def test_both_rungs_print_the_same_width():
    """The color ladder may change characters and never the printable width — the only
    thing a host laying out columns requires (terminal-pill.md §4.3)."""
    for value in (AN_AID, A_UUID):
        drawn = render_pill(value)
        colored = _SGR.sub("", paint(drawn, Style(True)))
        assert len(colored) == len(paint(drawn, Style(False))) == drawn.width


def test_heti_never_paints_over_or_around_a_pill():
    """entviz owns the pill's color entirely: every escape in a painted pill is one of
    its own 256-color pairs, never truecolor, never an index 0-15 (the user's theme), and
    never a heti ``Style`` code wrapped around the outside."""
    painted = paint(render_pill(AN_AID), Style(True))
    for parameters in _SGR.findall(painted):
        if parameters == "0":
            continue
        codes = parameters.split(";")
        assert len(codes) % 3 == 0, f"only set-fg/set-bg triples, got {parameters}"
        for role, depth, index in zip(*[iter(codes)] * 3):
            assert role in ("38", "48"), f"{role} is neither a foreground nor a background"
            assert depth == "5", "truecolor is unsupported by design (terminal-pill.md §2)"
            assert 16 <= int(index) <= 255, "0-15 are the user's theme and get remapped"


def test_a_widths_is_read_per_value_and_never_assumed():
    """Constant within a type, never constant across types."""
    assert render_pill(AN_AID).width == render_pill("E" + "N" * 43).width
    assert render_pill(A_UUID).width != render_pill(AN_AID).width


def test_the_pill_fails_closed_when_the_extra_is_not_installed(monkeypatch, raises_code):
    """The pill arrives with the ``tui`` extra, so a base install reaching one is the
    missing-extra obstacle rather than an ``ImportError`` nobody rendered."""
    monkeypatch.setitem(sys.modules, "entviz.terminal", None)
    importlib.invalidate_caches()
    with raises_code(errors.TUI_MISSING):
        render_pill(AN_AID)
