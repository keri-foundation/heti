"""One script, two modes: the oracle run and the performance (`this.i` @9ycr83cd).

The story is written once and the mode is only how it is delivered, so everything here is about
:class:`heti.demo.delivery.Delivery` — the one seam the two differ at — and about `perform`
consulting it. What each mode must be:

* **Oracle.** Buffered, uncoloured, unpausable, and it never keeps a witness. The first three
  are what makes the transcript comparable with `docs/demo-transcript.txt`; the fourth is what
  makes a run repeatable. `tests/demo/test_demo.py` owns the comparison itself.
* **Performance.** Streamed as it happens, coloured if the outer console is, paused at act
  boundaries, and — on request — holding the witnesses after the last act.

**Why the refusals are tested rather than the defaults.** @8d6t375k says oracle mode must never
pause and never keep, "and that is a property rather than a default". A default that nobody
passes leaves no failing test the day somebody passes it, so the delivery refuses to exist in
that shape at all, and these rows are what say so.
"""

import asyncio
import io

import pytest

from heti.demo import run as demo_run
from heti.demo.delivery import Delivery, Transcript


# --- the refusals: what an oracle run cannot be asked for ---


def test_an_oracle_delivery_cannot_be_asked_to_pause():
    """A run that can be interrupted is comparable to nothing, so this is unreachable rather
    than merely unused."""
    with pytest.raises(ValueError) as refused:
        Delivery(pause=True)
    assert "pause" in str(refused.value)


def test_an_oracle_delivery_cannot_keep_the_witnesses():
    """Keeping witnesses means holding a process open for somebody to experiment in, and an
    experiment mutates the state the rest of the run is compared on."""
    with pytest.raises(ValueError) as refused:
        Delivery(keep_witnesses=True)
    assert "keep" in str(refused.value)


def test_the_delivery_a_run_gets_by_default_is_the_oracles():
    delivery = Delivery.oracle()
    assert (delivery.live, delivery.pause, delivery.keep_witnesses) == (None, False, False)


def test_a_watching_delivery_pauses_and_may_keep(console_factory):
    console = console_factory()
    delivery = Delivery.watching(console, keep_witnesses=True)
    assert (delivery.live, delivery.pause, delivery.keep_witnesses) == (console, True, True)


def test_a_watching_delivery_need_not_keep_anything(console_factory):
    assert Delivery.watching(console_factory()).keep_witnesses is False


# --- the transcript: kept always, streamed only when somebody is watching ---


def test_an_oracle_run_keeps_every_line_and_shows_nobody():
    kept = Delivery.oracle().transcript()
    kept.write("a line\n")
    assert kept.getvalue() == "a line\n"


def test_a_watching_run_shows_each_line_as_it_is_written(console_factory):
    console = console_factory()
    kept = Delivery.watching(console).transcript()

    kept.write("first\n")
    shown_before_the_second = console.out.getvalue()
    kept.write("second\n")

    assert shown_before_the_second == "first\n", "the line appeared before the run went on"
    assert console.out.getvalue() == "first\nsecond\n"
    assert kept.getvalue() == "first\nsecond\n"


def test_a_watching_run_flushes_so_a_pipe_shows_the_line_now(console_factory):
    """Python block-buffers a pipe: a run that wrote every line and flushed none would still
    arrive all at once, which is exactly the defect this mode exists to fix."""
    console = console_factory()
    Delivery.watching(console).transcript().write("now\n")
    assert console.out.flushes == ["now\n"]


def test_a_transcript_reports_what_it_was_given_as_written():
    assert Transcript().write("four\n") == len("four\n")


# --- colour: the outer console's decision, never pinned ---


def test_an_oracle_run_is_never_coloured():
    assert Delivery.oracle().color is False


def test_a_watching_run_takes_the_outer_consoles_colour(console_factory):
    assert Delivery.watching(console_factory(color=True)).color is True
    assert Delivery.watching(console_factory(color=False)).color is False


async def test_the_party_consoles_of_a_watching_run_are_coloured(console_factory, tmp_path):
    """The rung is the console's (@79hc8zgy), and the demo's own consoles are the ones the
    screens render through — so pinning them off is what made a demo colourless at a terminal."""
    demo = demo_run._Demo(tmp_path, Delivery.watching(console_factory(color=True)))
    demo.joins("alice")
    assert demo.parties["alice"].session.console.color is True


async def test_the_party_consoles_of_an_oracle_run_are_not(tmp_path):
    demo = demo_run._Demo(tmp_path)
    demo.joins("alice")
    assert demo.parties["alice"].session.console.color is False


def test_a_coloured_transcript_still_scrubs_to_nothing():
    """A painted pill chops the value into cells with escapes between them, so a coloured
    transcript that named only the two uncoloured forms would scrub to nothing and `residue`
    would fire (tick `52n2`). The scrub already names two forms per drawing; colour is a third.
    """
    from heti.demo.scrub import Scrub, residue
    from heti.tui.pill import paint, render_pill
    from heti.tui.style import Style

    said = "EOd3-w7ASSTMXADiAV1c8iN9UujLzRAZInQxo8E0N8Ia"
    scrubbing = Scrub()
    scrubbing.name(said, "it", drawn=True)

    cleaned = scrubbing(f"{paint(render_pill(said), Style(enabled=True))}\n")

    assert "«pill it»" in cleaned
    assert residue(cleaned) == ()


# --- the boundary between acts, which is where a person gets to experiment ---


async def test_an_oracle_run_never_asks_anything_at_a_boundary():
    assert await Delivery.oracle().boundary() is True


async def test_enter_at_a_boundary_restarts_the_story(console_factory):
    console = console_factory(answers=("",))

    assert await Delivery.watching(console).boundary() is True
    assert "q stops the story here" in console.out.getvalue()


async def test_a_question_is_shown_through_the_console_rather_than_by_input(console_factory):
    """`input(prompt)` writes to whatever `sys.stdout` is bound to at that instant, and the
    witness pool takes `sys.stdout` for the length of each turn of its scheduler (tick `4wg3`).
    A prompt handed to `input` therefore lands in the witnesses' noise now and then, and the
    person waits at a question nothing showed them — which is what happened at the hold on
    2026-08-22. So the words go through the console, and `ask` is handed nothing."""
    asked = []
    console = console_factory(answers=("",), asked=asked)

    await Delivery.watching(console).boundary()

    assert asked == [""], "nothing was left for `input` to print"
    assert console.out.flushes, "and it was flushed, so the question is on screen before the wait"


async def test_q_at_a_boundary_stops_the_story_there(console_factory):
    delivery = Delivery.watching(console_factory(answers=(" Q ",)))
    assert await delivery.boundary() is False


async def test_a_boundary_nobody_can_answer_goes_on_and_stops_asking(console_factory):
    """`heti demo --watch </dev/null` streams the whole story rather than ending after act one:
    there is nobody to ask, which is not the same as being told to stop."""
    asked = []
    delivery = Delivery.watching(
        console_factory(answers=(EOFError(),), asked=asked)
    )

    assert await delivery.boundary() is True
    assert await delivery.boundary() is True, "and it did not ask a second time"
    assert len(asked) == 1


# --- holding the witnesses after the last act ---


async def test_an_oracle_run_holds_nothing():
    """Nothing to assert but the absence of a question: an oracle delivery has no console to
    ask one through, which is why `keep_witnesses` cannot be set on it at all."""
    await Delivery.oracle().hold(_Pool(), "/nowhere")


async def test_a_watching_run_that_keeps_the_witnesses_says_where_they_are(console_factory):
    asked = []
    console = console_factory(answers=("",), asked=asked)
    pool = _Pool()

    await Delivery.watching(console, keep_witnesses=True).hold(pool, "/somewhere")

    shown = console.out.getvalue()
    assert "http://127.0.0.1:5001/" in shown, "the address a person would curl"
    assert "/somewhere/alice" in shown, "and where the lockboxes it can talk to are"
    assert asked, "and it waited, rather than announcing and exiting"


async def test_a_watching_run_that_keeps_nothing_asks_nothing(console_factory):
    asked = []
    await Delivery.watching(console_factory(asked=asked)).hold(_Pool(), "/nowhere")
    assert asked == []


async def test_a_hold_nobody_can_answer_lets_the_run_finish(console_factory):
    await Delivery.watching(
        console_factory(answers=(EOFError(),)), keep_witnesses=True,
    ).hold(_Pool(), "/nowhere")


# --- and `perform` consulting all of it ---


class _Pool:
    """A witness pool that stands nothing up: `perform`'s use of one is three lines wide."""

    def __init__(self, log=None) -> None:
        self.aids = ["Bwit0"]
        self.urls = {"Bwit0": "http://127.0.0.1:5001/"}
        self.log = log if log is not None else []
        self.stopped = False

    async def start(self):
        return self

    async def stop(self):
        self.stopped = True
        self.log.append("witnesses stopped")


def _two_acts(log):
    """A story of two acts, so the boundary between them is the only thing under test."""

    async def first():
        log.append("act one")

    async def second():
        log.append("act two")

    return (first, second)


@pytest.fixture
def staged(monkeypatch):
    """`perform`, with the witnesses and the story replaced — the loop, and nothing else.

    The real story stands up two witnesses and drives three lockboxes through the whole
    credential life, which `test_demo.py` does once for the module. What is under test here is
    which acts ran and what was asked between them, and that is a property of the loop.
    """
    log = []
    pool = _Pool(log)
    monkeypatch.setattr(demo_run, "Witnesses", lambda count: pool)
    monkeypatch.setattr(demo_run._Demo, "story", lambda self: _two_acts(log))
    return pool, log


async def test_the_whole_story_runs_when_nobody_stops_it(staged, tmp_path, console_factory):
    pool, log = staged
    console = console_factory(answers=("", ""))

    await demo_run.perform(home=tmp_path, delivery=Delivery.watching(console))

    assert log == ["act one", "act two", "witnesses stopped"]


async def test_the_story_stops_where_the_person_says_stop(staged, tmp_path, console_factory):
    """The experiment @8d6t375k is for happens mid-ceremony, so the run has to be able to end
    in the middle of one rather than only after the last act."""
    pool, log = staged
    console = console_factory(answers=("q",))

    performance = await demo_run.perform(
        home=tmp_path, delivery=Delivery.watching(console),
    )

    assert log == ["act one", "witnesses stopped"]
    assert "stopped here" in performance.transcript


async def test_an_oracle_run_is_never_asked_between_acts(staged, tmp_path):
    """The positive form of "oracle mode must never pause": the run happens with no console to
    ask through at all, and every act runs."""
    pool, log = staged

    await demo_run.perform(home=tmp_path)

    assert log == ["act one", "act two", "witnesses stopped"]


async def test_the_witnesses_are_held_until_the_person_is_done_with_them(
    staged, tmp_path, console_factory,
):
    """Order is the whole claim: the question is asked while the pool is still serving, so the
    lockboxes left behind have something to talk to (@8d6t375k)."""
    pool, log = staged
    # Every question goes into the same log the acts do, so what this asserts is an ORDER: the
    # hold was asked while the witnesses were still up, and they went down after it.
    console = console_factory(answers=("", ""), asked=log)

    await demo_run.perform(
        home=tmp_path, delivery=Delivery.watching(console, keep_witnesses=True),
    )

    assert [step for step in log if step] == ["act one", "act two", "witnesses stopped"]
    assert log[-2] == "", "a question was asked before the witnesses were stopped"
    assert "still serving" in console.out.getvalue()
    assert "done with them" in console.out.getvalue()
    assert pool.stopped


async def test_the_default_run_is_an_oracle_run(monkeypatch, tmp_path):
    """`perform(home=...)` with no delivery is what CI runs and what the golden comes from."""
    made = []
    original = demo_run._Demo

    def spy(home, delivery=None):
        demo = original(home, delivery)
        made.append(demo)
        raise _Enough

    monkeypatch.setattr(demo_run, "_Demo", spy)
    with pytest.raises(_Enough):
        await demo_run.perform(home=tmp_path)

    delivery = made[0].delivery
    assert (delivery.live, delivery.pause, delivery.keep_witnesses) == (None, False, False)


class _Enough(Exception):
    """Raised to end a run once the only thing under test has been observed."""


async def test_a_pause_leaves_the_witnesses_free_to_keep_answering():
    """The question waits on a thread, so the pool's scheduler goes on turning while a person is
    away from the keyboard.

    Which is the whole point of stopping there: what they went to poke at is the witnesses and
    the lockboxes, and a pause that froze the event loop would take the witnesses away at exactly
    the moment they were wanted. The event is set by a task on the loop and waited for by the
    question, so this cannot pass unless both ran at once.
    """
    import threading

    from heti.tui.console import Console

    served = threading.Event()

    def ask(prompt):
        assert served.wait(timeout=10), "the loop got no turn while the question was waiting"
        return ""

    delivery = Delivery.watching(
        Console(out=io.StringIO(), err=io.StringIO(), ask=ask),
    )

    async def keep_serving():
        await asyncio.sleep(0)
        served.set()

    went_on, _ = await asyncio.gather(delivery.boundary(), keep_serving())

    assert went_on is True
