"""U5: the session — the two pieces of UI state, and the acting-capacity echo helper."""

from types import SimpleNamespace

import pytest

from heti.tui import errors
from heti.tui.session import Session


def test_a_fresh_session_holds_nothing_and_is_not_done(console_factory):
    session = Session(console=console_factory())
    assert session.lockbox is None
    assert session.active is None
    assert session.done is False


def test_acting_with_no_active_facet_is_a_refusal(console_factory, raises_code):
    with raises_code(errors.NO_ACTIVE_FACET):
        Session(console=console_factory()).acting()


def test_acting_names_the_alias_first(console_factory):
    session = Session(console=console_factory())
    session.active = SimpleNamespace(alias="9-me-as-buyer", aid="D" + "K" * 43)
    assert session.acting() == "9-me-as-buyer"


def test_acting_falls_back_to_the_full_aid_when_unaliased(console_factory):
    session = Session(console=console_factory())
    session.active = SimpleNamespace(alias=None, aid="D" + "K" * 43)
    assert session.acting() == "D" + "K" * 43


# --- close: the sitting's own teardown, in a defined order ---


def _holding(console, taken):
    """A session holding both resources, each recording when it was taken down."""
    session = Session(console=console)
    session.witness = SimpleNamespace(stop=lambda: taken.append("witness"))
    session.lockbox = SimpleNamespace(close=lambda: taken.append("lockbox"))
    return session


def test_closing_takes_the_witness_down_before_the_lockbox(console_factory):
    """Reverse of the order they were acquired in: the lockbox is opened at the start of a
    sitting and the witness is stood up inside it, so the witness goes first."""
    taken = []
    _holding(console_factory(), taken).close()
    assert taken == ["witness", "lockbox"]


def test_closing_a_session_that_holds_nothing_does_nothing(console_factory):
    """A sitting that never opened a lockbox or stood a witness up still ends the same way."""
    Session(console=console_factory()).close()


def test_the_lockbox_is_closed_even_when_the_witness_will_not_stop(console_factory):
    """A witness that cannot be taken down must not keep the keys open behind it."""
    taken = []
    session = _holding(console_factory(), taken)
    session.recovery = "paper code"

    def refusing():
        taken.append("witness")
        raise RuntimeError("the thread would not join")

    session.witness = SimpleNamespace(stop=refusing)
    with pytest.raises(RuntimeError):
        session.close()
    assert taken == ["witness", "lockbox"]
    assert session.recovery is None
