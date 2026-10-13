"""U15.5: `admit` — taking up a credential somebody granted, and what the screen may claim.

Offline, in one lockbox. Both parties being own facets of one store is a legitimate
arrangement and it keeps these rows fast; what makes it sound here is that admitting gathers
the issuer's key history through the lockbox's own machinery, and a KEL this store already
holds needs no network to reach. The witness-backed path is `verify_acdc`'s own suite.

The row that matters most is the untargeted one. An ACDC with no issuee is an affidavit: it
binds to no presenter at all, and `AdmitResult.presenter` is `None` to say so (`@8wgrc4ld`).
A screen that named whoever handed over the bytes would be inventing the one claim the shape
exists to withhold — so that is a positive test for a negative clause, supplying the
untargeted case and asserting nothing is named.
"""

from .conftest import RECOVERY

import asyncio

import pytest
from keri.core import scheming

from heti.anchored import produce
from heti.tui.commands import run_line
from heti.tui.session import Session

NONE = dict(witnesses=(), toad=0)
MALFORMED = "e.input.format.command.f"
NO_FACET = "e.state.missing.session.facet.f"
NO_LOCKBOX = "e.state.missing.session.lockbox.f"
UNKNOWN = "e.input.format.command.verb.f"


def _schema() -> bytes:
    return scheming.Schemer(sed={
        "$id": "", "type": "object",
        "properties": {"a": {"type": "object",
                             "properties": {"grade": {"type": "string"}}}},
    }).raw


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


def _granted(box, console_factory, tmp_path, *, to):
    """Alice issues under a one-field schema and grants it; returns the file and the SAID."""
    session = _session(console_factory, box, answers=("distinction", "yes"))
    session.active = (box.facet(alias="alice") if _has(box, "alice")
                      else asyncio.run(box.mint(alias="alice", **NONE)))
    said = box.learn_schema(raw=_schema())
    if not session.active.registries():
        assert run_line("registry create", session) == 0
    line = f"issue {said}" + (f" --to {to}" if to else "")
    assert run_line(line, session) == 0, session.console.err.getvalue()
    (kept,) = session.active.credentials(role=produce.ISSUED)
    target = tmp_path / "granted"
    assert run_line(f"grant {kept.said} --to bob {target}", session) == 0, \
        session.console.err.getvalue()
    return target, kept.said


def _has(box, alias) -> bool:
    return any(facet.alias == alias for facet in box.facets())


@pytest.fixture
def parties(box):
    asyncio.run(box.mint(alias="alice", **NONE))
    asyncio.run(box.mint(alias="bob", **NONE))
    return box


@pytest.fixture
def holder(box, console_factory, parties):
    session = _session(console_factory, box)
    session.active = box.facet(alias="bob")
    return session


# --- the refusals -------------------------------------------------------------


def test_admit_without_a_lockbox_is_refused(console_factory, tmp_path):
    status, _, err = _run(f"admit {tmp_path / 'g'}", _session(console_factory))
    assert status == 2
    assert NO_LOCKBOX in err


def test_admit_without_an_active_identifier_is_refused(box, console_factory, tmp_path):
    status, _, err = _run(f"admit {tmp_path / 'g'}", _session(console_factory, box))
    assert status == 2
    assert NO_FACET in err


def test_admit_needs_a_file(holder):
    status, _, err = _run("admit", holder)
    assert status == 2
    assert MALFORMED in err


def test_admit_refuses_a_file_that_is_not_there(holder, tmp_path):
    status, _, err = _run(f"admit {tmp_path / 'absent'}", holder)
    assert status == 2
    assert UNKNOWN not in err, "the file is missing, not the command"


def test_admit_refuses_bytes_that_are_not_a_grant(holder, tmp_path):
    rubbish = tmp_path / "rubbish"
    rubbish.write_bytes(b"this was never a grant")
    status, _, err = _run(f"admit {rubbish}", holder)
    assert status == 2
    assert UNKNOWN not in err, "the bytes are wrong, not the command"


def test_nothing_from_a_refused_grant_reaches_the_screen(holder, tmp_path):
    """A grant heti refused is somebody else's unverified bytes, and the screen it failed
    on is not a place to quote them."""
    hostile = tmp_path / "hostile"
    hostile.write_bytes(b"\x1b[2J\x1b]0;owned\x07 not a grant")
    status, out, err = _run(f"admit {hostile}", holder)
    assert status == 2
    assert UNKNOWN not in err, "otherwise this passes against no command at all"
    assert "\x1b" not in out + err
    assert "owned" not in out + err


# --- the act ------------------------------------------------------------------


def test_admitting_takes_the_credential_up_and_keeps_it(
    box, console_factory, tmp_path, parties, holder
):
    """@368skmjs: holding is being the issuee, and what is kept is the evidence."""
    granted, said = _granted(box, console_factory, tmp_path, to="bob")

    status, out, err = _run(f"admit {granted}", holder)

    assert status == 0, err
    (kept,) = holder.active.credentials(role=produce.HELD)
    assert kept.said == said
    assert "bob" in out, "the capacity it was admitted in is echoed"


def test_the_screen_names_who_presented_a_targeted_credential(
    box, console_factory, tmp_path, parties, holder
):
    granted, _ = _granted(box, console_factory, tmp_path, to="bob")
    status, out, err = _run(f"admit {granted}", holder)
    assert status == 0, err
    assert "alice" in out, "the presenter, proven against their current key state"


def test_an_untargeted_credential_binds_to_no_presenter_and_the_screen_says_so(
    box, console_factory, tmp_path, parties, holder
):
    """`@8wgrc4ld`. The affidavit case: no issuee, so no presenter claim exists, and the
    screen must not manufacture one out of whoever handed over the bytes."""
    granted, _ = _granted(box, console_factory, tmp_path, to=None)

    status, out, err = _run(f"admit {granted}", holder)

    assert status == 0, err
    assert "no presenter" in out.lower() or "binds to nobody" in out.lower()


def test_the_receipt_is_written_when_it_is_asked_for(
    box, console_factory, tmp_path, parties, holder
):
    granted, _ = _granted(box, console_factory, tmp_path, to="bob")
    receipt = tmp_path / "receipt"

    status, out, err = _run(f"admit {granted} --receipt {receipt}", holder)

    assert status == 0, err
    assert receipt.read_bytes(), "the signed admit exn is in the file"
    assert str(receipt) in out


def test_no_receipt_is_written_when_none_was_asked_for(
    box, console_factory, tmp_path, parties, holder
):
    granted, _ = _granted(box, console_factory, tmp_path, to="bob")
    assert _run(f"admit {granted}", holder)[0] == 0
    assert list(tmp_path.glob("receipt*")) == []


def test_a_credential_this_identifier_holds_can_be_granted_onward(
    box, console_factory, tmp_path, parties, holder
):
    """Moved here from `test_grant.py`: arranging a held credential means admitting one
    first, so the row belongs with the verb that puts it there. It is the same act over
    bytes kept under the other role."""
    granted, said = _granted(box, console_factory, tmp_path, to="bob")
    assert run_line(f"admit {granted}", holder) == 0, holder.console.err.getvalue()

    onward = tmp_path / "onward"
    assert run_line(f"grant {said} --to alice {onward}", holder) == 0, \
        holder.console.err.getvalue()
    assert onward.read_bytes()
