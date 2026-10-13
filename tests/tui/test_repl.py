"""U7: the loop itself, driven through prompt_toolkit's own testing seams."""

from .conftest import RECOVERY

import asyncio
from types import SimpleNamespace

from prompt_toolkit.completion import CompleteEvent
from prompt_toolkit.document import Document
from prompt_toolkit.input.defaults import create_pipe_input
from prompt_toolkit.output import DummyOutput

from heti.anchored import produce
from heti.tui.commands import COMMANDS, help_text
from heti.tui.repl import completer, loop
from heti.tui.session import Session


def _loop_over(text: str, console, session=None, close: bool = False) -> int:
    with create_pipe_input() as pipe:
        pipe.send_text(text)
        if close:
            pipe.close()
        return loop(console, input=pipe, output=DummyOutput(), session=session)


def test_help_then_quit_walks_the_loop(console_factory):
    console = console_factory()
    assert _loop_over("help\nquit\n", console) == 0
    assert console.out.getvalue() == help_text()
    assert console.err.getvalue() == ""


def test_the_end_of_input_ends_the_loop_quietly(console_factory):
    console = console_factory()
    assert _loop_over("help\n", console, close=True) == 0
    assert console.out.getvalue() == help_text()


def test_control_c_abandons_the_line_and_keeps_listening(console_factory):
    console = console_factory()
    assert _loop_over("frobnicate\x03help\nquit\n", console) == 0
    assert console.out.getvalue() == help_text()
    assert console.err.getvalue() == ""  # the abandoned line was never dispatched


def test_quit_stops_reading_whatever_is_still_queued(console_factory):
    console = console_factory()
    assert _loop_over("quit\nhelp\n", console) == 0
    assert console.out.getvalue() == ""


def test_a_lockbox_still_open_at_the_end_is_closed(home, passcode, console_factory):
    console = console_factory()
    session = Session(console=console)
    session.lockbox = produce.Lockbox.create(recovery=RECOVERY, path=home, passcode=passcode)
    assert _loop_over("quit\n", console, session=session) == 0
    assert session.lockbox.closed is True


def test_a_throwaway_witness_is_taken_down_where_the_lockbox_is(console_factory):
    """The loop ends the sitting through `Session.close`, so everything it holds comes down
    at the seam that already existed rather than at whatever `atexit` reaches."""
    console = console_factory()
    session = Session(console=console)
    stopped = []
    session.witness = SimpleNamespace(stop=lambda: stopped.append("stopped"))
    assert _loop_over("quit\n", console, session=session) == 0
    assert stopped == ["stopped"]


# --- completion: the verbs, and the one command whose second word is also a verb ---

def _offered(text: str) -> set:
    document = Document(text, len(text))
    return {found.text for found in completer().get_completions(document, CompleteEvent())}


def test_the_completer_offers_every_command_at_the_start_of_a_line():
    assert _offered("") == set(COMMANDS)


def test_the_completer_offers_the_delegation_ceremonies_only_after_delegation():
    assert _offered("delegation ") == {"request", "approve", "accept"}
    assert _offered("") & {"request", "approve", "accept"} == set(), (
        "a ceremony means nothing at the start of a line"
    )


def test_the_completer_offers_the_multisig_ceremonies_only_after_multisig():
    assert _offered("multisig ") == {"propose", "review", "join", "assemble", "rotate",
                                     "registry", "issue", "revoke", "grant"}
    assert _offered("") & {"propose", "review", "assemble"} == set()


# --- what waits, said on the way in rather than waited for ---

def test_the_loop_says_on_entry_what_is_in_flight(home, passcode, console_factory):
    """A queue nobody looks at is the `kli` failure this replaces (`@3k0l2kdk`), so the count
    is said where a person cannot miss it. Silent when nothing waits.

    Written synchronously, like every row in this module: the loop runs prompt_toolkit, which
    starts a loop of its own, so a test already holding one could never drive it.
    """
    console = console_factory()
    session = Session(console=console)
    session.lockbox = produce.Lockbox.create(recovery=RECOVERY, path=home, passcode=passcode)
    boss = asyncio.run(session.lockbox.mint(alias="9-boss", witnesses=(), toad=0))
    asyncio.run(session.lockbox.mint(alias="9-sub", delegator=boss.aid, witnesses=(),
                                     toad=0))

    assert _loop_over("quit\n", console, session=session) == 0

    assert console.out.getvalue() == (
        "One thing is in flight here, and it is yours to move. Type `pending` to see what "
        "waits.\n"
    )


def test_the_loop_says_nothing_when_nothing_is_in_flight(home, passcode, console_factory):
    console = console_factory()
    session = Session(console=console)
    session.lockbox = produce.Lockbox.create(recovery=RECOVERY, path=home, passcode=passcode)
    assert _loop_over("quit\n", console, session=session) == 0
    assert console.out.getvalue() == ""


def test_the_loop_says_nothing_when_no_lockbox_is_open_yet(console_factory):
    console = console_factory()
    assert _loop_over("quit\n", console) == 0
    assert console.out.getvalue() == ""


# --- piped standard input: the plain loop, with no prompt artifacts in the pipe ---

def _pipe_stdin(monkeypatch, text: str):
    import io
    import sys

    monkeypatch.setattr(sys, "stdin", io.StringIO(text))  # isatty() is False on StringIO


def test_piped_input_walks_the_plain_loop_without_prompts(console_factory, monkeypatch):
    _pipe_stdin(monkeypatch, "help\nquit\n")
    console = console_factory()
    assert loop(console) == 0
    assert console.out.getvalue() == help_text()
    assert console.err.getvalue() == ""


def test_piped_input_running_dry_is_a_quiet_exit(console_factory, monkeypatch):
    _pipe_stdin(monkeypatch, "help\n")
    console = console_factory()
    assert loop(console) == 0
    assert console.out.getvalue() == help_text()


def test_piped_quit_stops_reading_what_is_still_queued(console_factory, monkeypatch):
    _pipe_stdin(monkeypatch, "quit\nhelp\n")
    console = console_factory()
    assert loop(console) == 0
    assert console.out.getvalue() == ""


def test_a_piped_session_also_leaves_the_lockbox_closed(
    home, passcode, console_factory, monkeypatch,
):
    _pipe_stdin(monkeypatch, "quit\n")
    console = console_factory()
    session = Session(console=console)
    session.lockbox = produce.Lockbox.create(recovery=RECOVERY, path=home, passcode=passcode)
    assert loop(console, session=session) == 0
    assert session.lockbox.closed is True


def test_a_piped_session_also_takes_its_throwaway_witness_down(console_factory, monkeypatch):
    """The piped path is a second teardown, and it owes the same promise."""
    _pipe_stdin(monkeypatch, "quit\n")
    console = console_factory()
    session = Session(console=console)
    stopped = []
    session.witness = SimpleNamespace(stop=lambda: stopped.append("stopped"))
    assert loop(console, session=session) == 0
    assert stopped == ["stopped"]
