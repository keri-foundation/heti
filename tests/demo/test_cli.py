"""`heti demo`, and the flags that choose which of the two modes it is.

`tests/tui/test_app.py` owns the entry point's own posture — help, the lazy import, the
fail-closed guard, and that a transcript is printed at all. What is here is the mode split
(`this.i` @9ycr83cd, @8d6t375k): oracle is the default and the flags are what add anything,
because oracle mode is exactly what CI runs and what the golden comes from.

The run itself is substituted throughout. `tests/demo/test_demo.py` owns proving the demo does
what it says, and standing two witnesses up to check an argument would cost eight seconds a row.
"""

import heti.demo
from heti.demo.delivery import Delivery
from heti.tui.app import run


def _performed(transcript="a transcript\n", surprises=()):
    from types import SimpleNamespace

    return SimpleNamespace(transcript=transcript, surprises=surprises)


def _substitute(monkeypatch, *, seen):
    """`heti.demo.perform`, replaced by something that records how it was called."""

    async def fake_perform(*, home, **rest):
        seen.append({"home": home, **rest})
        return _performed()

    monkeypatch.setattr(heti.demo, "perform", fake_perform)


def test_the_default_is_an_oracle_run(console_factory, monkeypatch, tmp_path):
    """``delivery=None``, which is how ``perform`` spells its own default: the flags put
    a delivery in, and they never change the shape of the call."""
    seen = []
    _substitute(monkeypatch, seen=seen)
    console = console_factory()

    assert run(["demo", "--home", str(tmp_path)], console) == 0

    assert seen == [{"home": str(tmp_path), "delivery": None}]
    assert "a transcript" in console.out.getvalue(), "buffered, and printed at the end"


def test_watching_hands_the_demo_the_outer_console(console_factory, monkeypatch, tmp_path):
    seen = []
    _substitute(monkeypatch, seen=seen)
    console = console_factory()

    assert run(["demo", "--watch", "--home", str(tmp_path)], console) == 0

    (call,) = seen
    delivery = call["delivery"]
    assert delivery.live is console, "the colour decision is the outer console's"
    assert delivery.pause is True
    assert delivery.keep_witnesses is False


def test_a_watched_run_is_not_printed_again_at_the_end(console_factory, monkeypatch, tmp_path):
    """It was streamed as it happened. Printing it again would show the whole story twice."""
    _substitute(monkeypatch, seen=[])
    console = console_factory()

    assert run(["demo", "--watch", "--home", str(tmp_path)], console) == 0

    out = console.out.getvalue()
    assert "a transcript" not in out
    assert str(tmp_path) in out, "and it still says where the lockboxes are"


def test_keeping_the_witnesses_is_asked_for_on_top_of_watching(console_factory, monkeypatch,
                                                               tmp_path):
    seen = []
    _substitute(monkeypatch, seen=seen)

    assert run(["demo", "--watch", "--keep-witnesses", "--home", str(tmp_path)],
               console_factory()) == 0

    assert seen[0]["delivery"].keep_witnesses is True


def test_an_oracle_run_may_not_keep_the_witnesses(console_factory, monkeypatch, tmp_path):
    """The refusal a person meets, where the delivery's own refusal is the one a programmer
    would (@8d6t375k): oracle mode must never keep, so the flag cannot arrive without --watch."""
    seen = []
    _substitute(monkeypatch, seen=seen)
    console = console_factory()

    assert run(["demo", "--keep-witnesses", "--home", str(tmp_path)], console) == 2

    err = console.err.getvalue()
    assert "e.input.format.command.f" in err
    assert "--watch" in err
    assert seen == [], "and nothing was run"


def test_the_flags_may_arrive_in_any_order(console_factory, monkeypatch, tmp_path):
    seen = []
    _substitute(monkeypatch, seen=seen)

    assert run(["demo", "--home", str(tmp_path), "--keep-witnesses", "--watch"],
               console_factory()) == 0

    assert seen[0]["home"] == str(tmp_path)
    assert seen[0]["delivery"].keep_witnesses is True


def test_a_home_with_no_path_after_it_is_refused_whatever_came_before(console_factory,
                                                                     monkeypatch):
    seen = []
    _substitute(monkeypatch, seen=seen)
    console = console_factory()

    assert run(["demo", "--watch", "--home"], console) == 2

    assert "e.input.format.command.f" in console.err.getvalue()
    assert seen == []


def test_an_argument_the_demo_does_not_have_is_still_refused(console_factory, monkeypatch):
    seen = []
    _substitute(monkeypatch, seen=seen)
    console = console_factory()

    assert run(["demo", "--watch", "--fast"], console) == 2

    assert "--fast" in console.err.getvalue()
    assert seen == []


def test_a_watched_run_that_is_refused_still_exits_nonzero(console_factory, monkeypatch,
                                                           tmp_path):
    async def fake_perform(*, home, **rest):
        return _performed(surprises=("[bob] admit somewhere",))

    monkeypatch.setattr(heti.demo, "perform", fake_perform)
    console = console_factory()

    assert run(["demo", "--watch", "--home", str(tmp_path)], console) == 2
    assert "[bob] admit somewhere" in console.err.getvalue()


def test_the_delivery_the_app_builds_is_the_demos_own(console_factory, monkeypatch, tmp_path):
    """Not a lookalike: the app reaches the class through the package it already imports
    lazily, so a base install with no `tui` extra still fails closed rather than here."""
    seen = []
    _substitute(monkeypatch, seen=seen)

    run(["demo", "--watch", "--home", str(tmp_path)], console_factory())

    assert isinstance(seen[0]["delivery"], Delivery)
