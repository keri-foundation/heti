"""U8: the console script — help, refusals, the lazy import, and the fail-closed guard."""

import sys
from types import SimpleNamespace

from heti.tui import errors
from heti.tui.app import main, run
from heti.tui.commands import help_text
from heti.tui.console import Console


def _console(console_factory):
    return console_factory()


def test_help_prints_the_command_summary_and_answers(console_factory):
    console = console_factory()
    assert run(["--help"], console) == 0
    out = console.out.getvalue()
    assert "heti" in out
    assert help_text() in out
    assert console.err.getvalue() == ""


def test_the_short_help_flag_works_too(console_factory):
    console = console_factory()
    assert run(["-h"], console) == 0
    assert help_text() in console.out.getvalue()


def test_an_unexpected_argument_is_a_malformed_command(console_factory):
    console = console_factory()
    assert run(["frobnicate"], console) == 2
    err = console.err.getvalue()
    assert "e.input.format.command.f" in err
    assert console.out.getvalue() == ""


def test_missing_extras_fail_closed_naming_the_install_command(console_factory, monkeypatch):
    monkeypatch.setitem(sys.modules, "heti.tui.repl", None)
    console = console_factory()
    assert run([], console) == 2
    err = console.err.getvalue()
    assert "e.env.missing.tui.f" in err
    assert (
        "The interactive pieces of heti are not installed, so I cannot start the "
        "terminal interface." in err
    )
    # uv, not pip: uv is heti's single tool surface (this.i @d5r7mk), and the hint names
    # both ways in because a checkout and an installed package are fixed differently.
    assert "uv sync --extra tui" in err
    assert "uv pip install 'heti[tui]'" in err
    assert "pip install heti[tui]" not in err


def test_a_bare_invocation_hands_the_console_to_the_loop(console_factory, monkeypatch):
    console = console_factory()
    seen = []

    def fake_loop(handed):
        seen.append(handed)
        return 7

    monkeypatch.setitem(sys.modules, "heti.tui.repl", SimpleNamespace(loop=fake_loop))
    assert run([], console) == 7
    assert seen == [console]


def test_main_builds_a_real_console_over_the_process_streams(capsys, monkeypatch):
    assert main(["--help"]) == 0
    captured = capsys.readouterr()
    assert help_text() in captured.out
    assert captured.err == ""


def test_main_reads_the_process_arguments_when_given_none(capsys, monkeypatch):
    monkeypatch.setattr(sys, "argv", ["heti", "--help"])
    assert main() == 0
    assert help_text() in capsys.readouterr().out


def test_the_default_console_is_over_the_real_streams(monkeypatch):
    handed = []
    monkeypatch.setattr(
        "heti.tui.app.run", lambda argv, console: handed.append((argv, console)) or 0
    )
    assert main(["--help"]) == 0
    (argv, console), = handed
    assert argv == ["--help"]
    assert isinstance(console, Console)
    # Over the real streams, and never straight onto them: a console guards what it writes, so
    # what stands where the stream was is the guard around it (`heti.tui.safe`).
    assert (console.out.stream, console.err.stream) == (sys.stdout, sys.stderr)
