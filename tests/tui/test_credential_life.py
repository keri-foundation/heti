"""U15.1: `registries` — the registries an identifier's credentials live in, as a person reads them.

The first slice of the credential life reaching a terminal (`this.i` @9fnfvyhh). Witnessless
throughout: a registry's `rip` is anchored in the owner's own KEL, and anchoring needs no
receipts when nothing was designated, so none of this needs the Pool.

There is no `registry create` any more. Each credential is issued in a registry of its own,
made by the issuing (`this.i` @7dcltme4), so a registry appears in this listing exactly when a
credential has been issued and there is nothing for a person to make or name beforehand. The
rows here therefore issue through the library to arrange a listing, and leave `issue`'s own
screen to ``test_issue.py``.
"""

from .conftest import RECOVERY

import asyncio

import pytest

from heti.anchored import produce
from heti.tui.commands import run_line
from heti.tui.session import Session

from .test_issue import _schema
from .test_untrusted import HOSTILE, OBEYED

MALFORMED = "e.input.format.command.f"
UNKNOWN = "e.input.format.command.verb.f"
NO_FACET = "e.state.missing.session.facet.f"
NO_LOCKBOX = "e.state.missing.session.lockbox.f"
"""The codes these rows pin. A refusal is asserted by its stable code rather than by its
prose: `UNKNOWN_COMMAND` refuses with the same status and echoes the same word, so a row
that checked only status — or only that the verb was named — would pass against a command
that does not exist. Four rows in the first draft of this module did exactly that."""


def _session(console_factory, box=None, **kwargs):
    session = Session(console=console_factory(**kwargs))
    session.lockbox = box
    return session


def _run(line, session):
    status = run_line(line, session)
    return status, session.console.out.getvalue(), session.console.err.getvalue()


@pytest.fixture
def box(home, passcode):
    with produce.Lockbox.create(recovery=RECOVERY, path=home, passcode=passcode) as opened:
        yield opened


NONE = dict(witnesses=(), toad=0)


@pytest.fixture
def acting(box, console_factory):
    """A session over a lockbox with one witnessless identifier of its own in play."""
    session = _session(console_factory, box)
    _run("mint --alias alice", session)
    _run("use alice", session)
    return session


def _issued(session, **attributes):
    """Issue one credential as the acting identifier, through the library, and return its
    registry's SAID — the one the issuing made for it."""
    box = session.lockbox
    schema = box.learn_schema(raw=_schema("grade", title="Membership"))
    before = {registry.regid for registry in session.active.registries()}
    asyncio.run(session.active.issue(schema=schema, attributes=attributes or {"grade": "gold"}))
    (regid,) = {registry.regid for registry in session.active.registries()} - before
    return regid


# --- U15.1: `registries` ------------------------------------------------------


def test_registries_without_a_lockbox_is_refused(console_factory):
    status, _, err = _run("registries", _session(console_factory))
    assert status == 2
    assert "lockbox" in err.lower()


def test_registries_without_an_active_identifier_is_refused(box, console_factory):
    status, _, err = _run("registries", _session(console_factory, box))
    assert status == 2
    assert "use" in err


def test_registries_takes_no_arguments(acting):
    """Pinned by code, not by wording. An unknown verb also refuses with status 2 and
    echoes the word typed, so asserting either alone passes before the command exists."""
    status, _, err = _run("registries mine", acting)
    assert status == 2
    assert MALFORMED in err
    assert UNKNOWN not in err


def test_an_identifier_that_owns_no_registries_says_so_and_names_itself(acting):
    """The empty listing names the acting identifier, because these screens are one
    identifier's own and the capacity in play is always on screen (docs/history/tui-design.md §3).
    It also says where a registry would come from, since there is no command that makes one
    and a person looking for it should not have to go hunting."""
    status, out, _ = _run("registries", acting)
    assert status == 0
    assert "alice" in out
    assert "Each credential it issues gets one of its own" in out
    assert "registry create" not in out


def test_issuing_a_credential_lists_the_registry_it_made(acting):
    """Listed by its whole SAID, because nobody named it — inventing a name is a worse lie
    than showing the bytes (docs/history/tui-design.md §4)."""
    regid = _issued(acting)
    status, out, _ = _run("registries", acting)
    assert status == 0
    assert regid in out


def test_every_issued_credential_brings_its_own_registry_to_the_listing(acting):
    first = _issued(acting, grade="gold")
    second = _issued(acting, grade="silver")
    assert first != second
    status, out, _ = _run("registries", acting)
    assert status == 0
    assert first in out and second in out


def test_the_registries_listing_reads_the_same_without_colour(
    acting, box, console_factory, assert_plain_parity
):
    regid = _issued(acting)
    aid = acting.active.aid

    def render(color):
        session = _session(console_factory, box, color=color)
        session.active = produce.OwnFacet(lockbox=box, aid=aid)
        _run("registries", session)
        return session.console.out.getvalue()

    # Parity over two identical error screens is a property that holds vacuously, so the
    # listing has to be shown to have been rendered at all.
    assert regid in assert_plain_parity(render)


def test_a_hostile_registry_alias_is_filtered(acting, box):
    """Nothing heti does names a registry any more, but the store will still hold an alias
    against any SAID it is handed, and the listing still reads one if it is there. So the read
    stays behind the filter."""
    regid = _issued(acting)
    box._set_alias(regid, HOSTILE)
    status, out, _ = _run("registries", acting)
    assert status == 0
    assert not any(character in out for character in OBEYED)


def test_registry_is_no_longer_a_command(acting):
    """`registry create` is retired with the model it served; the word is refused as unknown
    rather than kept as a verb with no acts."""
    status, _, err = _run("registry create", acting)
    assert status == 2
    assert UNKNOWN in err
