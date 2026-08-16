"""U5: the session — the two pieces of UI state, and the acting-capacity echo helper."""

from types import SimpleNamespace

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
