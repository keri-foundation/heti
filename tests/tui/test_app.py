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


# --- U16: `heti demo`, the one argument besides --help ---

def test_demo_refuses_an_argument_it_does_not_have(console_factory):
    console = console_factory()
    assert run(["demo", "--fast"], console) == 2
    assert "e.input.format.command.f" in console.err.getvalue()
    assert "--fast" in console.err.getvalue()


def test_demo_refuses_a_home_with_no_path_after_it(console_factory):
    console = console_factory()
    assert run(["demo", "--home"], console) == 2
    assert "e.input.format.command.f" in console.err.getvalue()


def test_demo_fails_closed_when_the_extras_are_absent(console_factory, monkeypatch):
    """Same posture as the REPL's: the demo drives the screens, so it needs what they need."""
    monkeypatch.setitem(sys.modules, "heti.demo", None)
    console = console_factory()
    assert run(["demo"], console) == 2
    assert "e.env.missing.tui.f" in console.err.getvalue()


def test_demo_prints_the_transcript_and_says_where_the_lockboxes_are(console_factory,
                                                                    monkeypatch, tmp_path):
    """The run itself is substituted: `tests/demo/` owns proving the demo does what it says,
    and this is about the entry point handing it a home and reporting where that was.

    Every fake here takes ``**rest`` deliberately. ``run`` names the delivery on every
    call, and these rows have nothing to say about it; a fake that spelled out the whole
    signature would make `app.py` answer to a stub in another test module, which is what put a
    conditional there in the first place. What each fake asserts, it still asserts.
    """
    performed = SimpleNamespace(transcript="a transcript\n", surprises=())

    async def fake_perform(*, home, **rest):
        assert home == str(tmp_path)
        return performed

    monkeypatch.setitem(sys.modules, "heti.demo",
                        SimpleNamespace(perform=fake_perform))
    console = console_factory()

    assert run(["demo", "--home", str(tmp_path)], console) == 0

    out = console.out.getvalue()
    assert "a transcript" in out
    assert str(tmp_path) in out


def test_demo_exits_nonzero_when_a_line_was_refused_unexpectedly(console_factory,
                                                                monkeypatch, tmp_path):
    """A demo that shrugged at a refusal would report success while showing failure."""
    performed = SimpleNamespace(transcript="", surprises=("[bob] admit somewhere",))

    async def fake_perform(*, home, **rest):
        return performed

    monkeypatch.setitem(sys.modules, "heti.demo",
                        SimpleNamespace(perform=fake_perform))
    console = console_factory()

    assert run(["demo", "--home", str(tmp_path)], console) == 2
    assert "[bob] admit somewhere" in console.err.getvalue()


def test_demo_without_a_home_makes_one_and_names_it(console_factory, monkeypatch):
    performed = SimpleNamespace(transcript="", surprises=())
    homes = []

    async def fake_perform(*, home, **rest):
        homes.append(home)
        return performed

    monkeypatch.setitem(sys.modules, "heti.demo",
                        SimpleNamespace(perform=fake_perform))
    console = console_factory()

    assert run(["demo"], console) == 0
    assert homes and "heti-demo-" in homes[0], "a temporary home, left behind on purpose"
    assert homes[0] in console.out.getvalue()
