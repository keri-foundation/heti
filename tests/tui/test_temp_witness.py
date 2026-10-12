"""A witness of one's own, for the length of a session and no longer (`this.i` @0xdmh6tv).

The claims here are the ones nothing else in the suite can make. `test_network_commands.py`
proves that `witness` learns an address and that `mint` designates what it learned, over a pool
the *test* stands up; what is under test here is a pool a **person** stands up, from a typed
line, which then has to outlive the command that made it.

So these tests hold the command to four things: the witness answers real HTTP after the command
has returned, a lockbox in the same session can designate it and finish its receipts, the whole
thing goes away when the session does, and the screen never lets somebody believe they have
deployed something.

The pool runs on a thread of its own, which is why nothing here goes through
``asyncio.to_thread`` the way `test_network_commands.py` must: ``run_line`` is free to take the
calling thread for its one coroutine, because the witnesses are not on it.
"""

from .conftest import RECOVERY

import asyncio
import atexit
import io
import threading
import urllib.error
import urllib.request

import pytest

from heti.anchored import produce
from heti.errors import BakoboError
from heti.tui import throwaway
from heti.tui.commands import COMMANDS, help_text, run_line
from heti.tui.session import Session

_NAMED = "heti-throwaway-witness"


def _threads() -> list[threading.Thread]:
    """Every pool thread alive right now — what "stranded" means, concretely."""
    return [thread for thread in threading.enumerate() if thread.name == _NAMED]


def _fetched(url: str) -> bytes:
    with urllib.request.urlopen(url, timeout=20) as answer:
        return answer.read()


@pytest.fixture
def standing():
    """One witness, stood up and taken down the way a session would."""
    serving = throwaway.Witness().start()
    try:
        yield serving
    finally:
        serving.stop()


@pytest.fixture
def box(home, passcode):
    with produce.Lockbox.create(recovery=RECOVERY, path=home, passcode=passcode, timeout=8.0) as opened:
        yield opened


# --- the witness itself -------------------------------------------------------


def test_it_answers_real_http_after_the_command_that_started_it_returned(standing):
    """The whole difficulty: ``start`` returned, and the witness is still serving.

    Fetched with urllib rather than through heti, because what is in doubt is not heti's
    resolution but whether anything is listening at all once the calling frame is gone.
    """
    assert standing.serving
    served = _fetched(standing.oobi)
    assert standing.aid.encode() in served, served[:400]


def test_it_is_reachable_over_and_over_from_the_same_session(standing):
    """A session is many commands, so answering once is not the claim."""
    for _ in range(3):
        assert standing.aid.encode() in _fetched(standing.oobi)


def test_stopping_leaves_no_thread_and_nothing_listening():
    """What "dies with the session" has to mean, checked on both halves."""
    serving = throwaway.Witness().start()
    where = serving.oobi
    assert _threads()
    serving.stop()
    assert not serving.serving
    assert not _threads()
    with pytest.raises(urllib.error.URLError):
        _fetched(where)


def test_two_of_them_in_one_process_are_two_identities():
    """Not one identity at two addresses, which is what this was until 2026-08-22.

    Each witness's salt was derived from its *name* alone — ``wit0`` padded out to sixteen
    bytes — so every pool in every process stood the same AID up on a different port. Harmless
    while a demo run was the only caller, and not harmless at all once a person can stand one
    up from a session: a lockbox that resolved both would keep only the endpoint it learned
    last. Two sessions side by side is the first thing anybody does with a throwaway witness,
    so this is the property that makes the command safe to run twice.
    """
    standing = []
    try:
        standing = [throwaway.Witness().start(), throwaway.Witness().start()]
        first, second = standing
        assert first.aid != second.aid, "one identity at two addresses"
        assert first.oobi != second.oobi
        assert first.aid.encode() in _fetched(first.oobi)
        assert second.aid.encode() in _fetched(second.oobi)
    finally:
        for one in standing:
            one.stop()


def test_stopping_twice_is_not_an_error(standing):
    """A session's teardown and an explicit stop can both happen, in either order."""
    standing.stop()
    standing.stop()
    assert not standing.serving


def test_it_is_bound_to_the_process_as_well_as_to_the_session():
    """Registered with ``atexit`` on the way up, and unregistered on the way down.

    That binding is what makes the promise true whatever the session does — including a
    session that never reaches a teardown of its own.
    """
    registered = []
    original = atexit.register

    def watching(function, *arguments, **named):
        registered.append(function)
        return original(function, *arguments, **named)

    serving = throwaway.Witness()
    try:
        with pytest.MonkeyPatch.context() as patching:
            patching.setattr(atexit, "register", watching)
            serving.start()
        assert serving.stop in registered
    finally:
        serving.stop()
    assert not _threads()


# --- when it cannot be stood up ----------------------------------------------


class _Refusing:
    """A pool keripy will not build — the shape of a port that will not bind."""

    def __init__(self, **_named):
        pass

    async def start(self):
        raise RuntimeError("no port would bind")


class _Dawdling:
    """A pool that never finishes binding, which is not the same as one that refuses."""

    def __init__(self, **_named):
        pass

    async def start(self):
        await asyncio.Event().wait()


def test_a_pool_that_refuses_to_start_is_a_refusal_a_person_can_read(monkeypatch):
    monkeypatch.setattr(throwaway, "_pool", lambda: _Refusing)
    serving = throwaway.Witness()
    with pytest.raises(BakoboError) as refusal:
        serving.start()
    assert refusal.value.code == "e.env.witness.throwaway.r"
    assert refusal.value.retryable, "binding a port can fail once and work the next time"
    assert "no port would bind" in str(refusal.value)
    assert not serving.serving
    assert not _threads()


def test_a_pool_that_never_binds_gives_up_rather_than_hanging_the_session(monkeypatch):
    """The wait is bounded on the pool's own thread, so the thread winds down too — a
    refusal that left a wedged thread behind would be half an answer."""
    monkeypatch.setattr(throwaway, "_pool", lambda: _Dawdling)
    monkeypatch.setattr(throwaway, "_SETTLING", 0.3)
    serving = throwaway.Witness()
    with pytest.raises(BakoboError) as refusal:
        serving.start()
    assert refusal.value.code == "e.env.witness.throwaway.r"
    assert "seconds" in str(refusal.value)
    assert not serving.serving
    assert not _threads()


def test_stopping_one_that_never_started_is_not_an_error(monkeypatch):
    monkeypatch.setattr(throwaway, "_pool", lambda: _Refusing)
    serving = throwaway.Witness()
    with pytest.raises(BakoboError):
        serving.start()
    serving.stop()
    assert not serving.serving


# --- keripy's own chatter, and the prompt it must not swallow -----------------


def test_the_witness_own_announcement_is_kept_off_the_screen(standing):
    """keripy prints ``Witness wit0 : B…`` from a Doer of its own, straight to stdout.

    Retrievable, because a line nobody can get back is a different bug from a line that was
    never on the screen.
    """
    assert "Witness" in standing.overheard
    assert standing.aid in standing.overheard


def test_writing_from_the_pools_own_thread_is_kept():
    chatter = throwaway._Chatter(threading.get_ident(), io.StringIO())
    assert chatter.write("Witness wit0 : BAID\n") == 20
    assert chatter.getvalue() == "Witness wit0 : BAID\n"


def test_writing_from_any_other_thread_reaches_the_screen():
    """Why the sink routes by thread at all.

    ``Witnesses._serve`` swaps ``sys.stdout`` globally for the length of every turn of its
    scheduler, and ``heti.tui.console``'s open prompt is ``input(prompt)``, which resolves
    ``sys.stdout`` at the instant it is called. A prompt written inside that window would land
    in the buffer, and a person would sit at a question nothing ever showed them — which is
    what happened to the demo's own hold prompt on 2026-08-22
    (``heti/demo/delivery.py``). Routing by thread closes the window: only the pool's own
    thread is ever buffered.
    """
    screen = io.StringIO()
    chatter = throwaway._Chatter(-1, screen)
    chatter.write("Passcode: ")
    chatter.flush()
    assert screen.getvalue() == "Passcode: "
    assert chatter.getvalue() == ""


# --- the command --------------------------------------------------------------


def test_the_command_is_on_the_surface():
    assert "temp-witness" in COMMANDS
    assert "temp-witness" in help_text()


def test_the_command_takes_no_arguments(console_factory):
    console = console_factory()
    session = Session(console=console)
    assert run_line("temp-witness now", session) == 2
    assert "e.input.format.command.f" in console.err.getvalue()
    assert session.witness is None


def test_it_prints_an_oobi_and_says_it_will_not_last(console_factory):
    console = console_factory()
    session = Session(console=console)
    try:
        assert run_line("temp-witness", session) == 0
        assert session.witness is not None
        screen = console.out.getvalue()
        assert session.witness.oobi in screen
    finally:
        if session.witness is not None:
            session.witness.stop()
    # The honesty the intent node makes the point of the command (@0xdmh6tv): it is not a
    # deployment, and designating it is permanent.
    assert "dies when this session ends" in screen
    assert "not a deployment" in screen
    assert "permanent" in screen
    # And the two commands that make it worth anything, so the next move is never a guess.
    assert "`witness " in screen and "mint --witness" in screen


def test_running_it_again_hands_back_the_one_already_serving(console_factory):
    """Not a second witness: a session that stranded one per typed line would be a leak, and
    somebody retyping the command wants the address again rather than a refusal."""
    console = console_factory()
    session = Session(console=console)
    try:
        assert run_line("temp-witness", session) == 0
        first = session.witness
        assert run_line("temp-witness", session) == 0
        assert session.witness is first
        assert len(_threads()) == 1
    finally:
        session.witness.stop()
    screen = console.out.getvalue()
    assert screen.count(first.oobi) == 2
    assert "already serving" in screen


def test_a_pool_that_will_not_start_reaches_the_person_as_one_error(console_factory,
                                                                    monkeypatch):
    monkeypatch.setattr(throwaway, "_pool", lambda: _Refusing)
    console = console_factory()
    session = Session(console=console)
    assert run_line("temp-witness", session) == 2
    assert "e.env.witness.throwaway.r" in console.err.getvalue()
    assert session.witness is None


# --- the oracle: an identifier that could not otherwise exist -----------------


def test_a_lockbox_in_the_same_session_mints_against_it(console_factory, box):
    """The point of the whole command, as a person would type it.

    `mint` refuses a designated witness with no known endpoint, so before this command a
    fresh session had nothing to point at. Four typed lines, and what comes out is an
    identifier whose inception a witness this session stood up has actually receipted.
    """
    console = console_factory()
    session = Session(console=console, lockbox=box)
    try:
        assert run_line("temp-witness", session) == 0
        assert run_line(f"witness {session.witness.oobi}", session) == 0
        assert run_line(f"mint --alias mine --witness {session.witness.aid} --toad 1",
                        session) == 0
        assert run_line("publish mine", session) == 0
        designated = session.witness.aid
    finally:
        session.witness.stop()

    assert console.err.getvalue() == ""
    mine = box.facet(alias="mine")
    assert mine.key_state.witnesses == (designated,)
    assert mine.key_state.witness_threshold == 1
    # A receipt, not merely a designation: the witness signed for the inception event, which
    # is the one thing a witness with no endpoint could never have done.
    assert ("mine's latest key event needs 1 witness receipts.\n"
            "Publishing reached 1 of them, so the event is fully witnessed.\n"
            ) in console.out.getvalue()
