"""U1: the injected Console — streams, color precedence, and the prompt seams."""

import dataclasses
import io

import pytest

from heti.tui.console import Console
from heti.tui.style import Style


class _Stream(io.StringIO):
    def __init__(self, tty: bool) -> None:
        super().__init__()
        self._tty = tty

    def isatty(self) -> bool:
        return self._tty


# --- U1.1-3: NO_COLOR beats FORCE_COLOR beats isatty ---

def test_no_color_wins_even_against_force_color_and_a_tty():
    console = Console.over(
        _Stream(tty=True), io.StringIO(),
        environ={"NO_COLOR": "1", "FORCE_COLOR": "1"},
    )
    assert console.color is False


def test_force_color_turns_color_on_through_a_pipe():
    console = Console.over(_Stream(tty=False), io.StringIO(), environ={"FORCE_COLOR": "1"})
    assert console.color is True


@pytest.mark.parametrize("tty", [True, False])
def test_with_neither_variable_the_stream_decides(tty):
    console = Console.over(_Stream(tty=tty), io.StringIO(), environ={})
    assert console.color is tty


# --- U1.4: over() wires the streams it was given ---

def test_over_writes_to_the_streams_it_was_given():
    out, err = _Stream(tty=False), io.StringIO()
    console = Console.over(out, err, environ={})
    console.out.write("to out")
    console.err.write("to err")
    assert out.getvalue() == "to out"
    assert err.getvalue() == "to err"


# --- U1.5: frozen ---

def test_a_console_cannot_be_reassigned():
    console = Console(out=io.StringIO(), err=io.StringIO())
    with pytest.raises(dataclasses.FrozenInstanceError):
        console.color = True


# --- U1.6: the style follows the color flag ---

@pytest.mark.parametrize("color", [True, False])
def test_style_reflects_the_color_flag(color):
    console = Console(out=io.StringIO(), err=io.StringIO(), color=color)
    assert console.style == Style(color)


# --- U1.7: the default prompts reach the terminal's own readers ---

def test_the_default_ask_reads_a_line_from_the_terminal(monkeypatch):
    import heti.tui.console as module

    monkeypatch.setattr("builtins.input", lambda prompt: f"typed after {prompt}")
    console = Console.over(_Stream(tty=False), io.StringIO(), environ={})
    assert console.ask("alias? ") == "typed after alias? "
    assert module is not None


def test_the_default_ask_secret_reads_without_echo(monkeypatch):
    import getpass

    monkeypatch.setattr(getpass, "getpass", lambda prompt: f"secret after {prompt}")
    console = Console.over(_Stream(tty=False), io.StringIO(), environ={})
    assert console.ask_secret("Passcode: ") == "secret after Passcode: "
