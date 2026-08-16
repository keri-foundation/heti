"""U2: the Style layer — color as decoration over words, never as the meaning."""

import pytest

from heti.tui.style import BOLD, DIM, RED, Style

from .conftest import strip_ansi


def test_a_disabled_style_returns_text_unchanged():
    style = Style(enabled=False)
    assert style.paint("word", RED) == "word"
    assert style.banner("ERROR", RED) == "ERROR"
    assert style.label("scaffold") == "scaffold"


def test_paint_wraps_in_the_given_sgr_and_resets():
    assert Style(enabled=True).paint("word", RED) == f"\x1b[{RED}m" + "word" + "\x1b[0m"


def test_a_banner_is_bold_in_its_own_color():
    assert Style(enabled=True).banner("ERROR", RED) == f"\x1b[{BOLD};{RED}m" + "ERROR" + "\x1b[0m"


def test_a_label_is_dim():
    assert Style(enabled=True).label("scaffold") == f"\x1b[{DIM}m" + "scaffold" + "\x1b[0m"


@pytest.mark.parametrize("decorate", ["paint", "banner", "label"])
def test_stripping_the_escapes_recovers_the_plain_form_exactly(decorate):
    enabled, disabled = Style(enabled=True), Style(enabled=False)
    arguments = ("text",) if decorate == "label" else ("text", RED)
    assert strip_ansi(getattr(enabled, decorate)(*arguments)) == getattr(disabled, decorate)(*arguments)
