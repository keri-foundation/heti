"""U15.5b: `spurn` — a signed refusal that asserts nothing.

The mirror of `admit`, and deliberately not its opposite. Admitting is a judgment: substream
integrity, the whole `verify_acdc`, then presenter-binding, and a receipt signed only for a grant
that survived all of it. Spurning judges **nothing** — the grant is parsed far enough to know
what is being refused and no further, no signature is checked, nothing is gathered
(`ipex.py:170`).

That is the property worth a test rather than a sentence: **a grant `admit` would refuse and a
grant it would accept spurn identically.** It is what lets somebody decline on their own policy
without heti holding one (@3pszqp) — you do not have to be able to verify a thing in order to
say no to it.

Nothing is retained either way. Spurned credentials were deferred with merely-presented ones
(@368skmjs), so refusing leaves no more trace here than checking does.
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


def _schema(title="Membership") -> bytes:
    return scheming.Schemer(sed={
        "$id": "", "type": "object", "title": title,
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


@pytest.fixture
def parties(box):
    asyncio.run(box.mint(alias="alice", **NONE))
    asyncio.run(box.mint(alias="bob", **NONE))
    return box


@pytest.fixture
def granted(box, console_factory, parties, tmp_path):
    """A sound grant from alice to bob, in a file — everything `admit` would accept."""
    session = _session(console_factory, box, answers=("distinction", "yes"))
    session.active = box.facet(alias="alice")
    said = box.learn_schema(raw=_schema())
    assert run_line("registry create", session) == 0
    assert run_line(f"issue {said} --to bob", session) == 0, session.console.err.getvalue()
    (kept,) = session.active.credentials(role=produce.ISSUED)
    target = tmp_path / "granted"
    assert run_line(f"grant {kept.said} --to bob {target}", session) == 0
    return target


@pytest.fixture
def holder(box, console_factory, parties):
    session = _session(console_factory, box)
    session.active = box.facet(alias="bob")
    return session


# --- the refusals ---


def test_spurn_without_a_lockbox_is_refused(console_factory, tmp_path):
    status, _, err = _run(f"spurn {tmp_path / 'g'}", _session(console_factory))
    assert status == 2
    assert NO_LOCKBOX in err


def test_spurn_without_an_active_identifier_is_refused(box, console_factory, tmp_path):
    status, _, err = _run(f"spurn {tmp_path / 'g'}", _session(console_factory, box))
    assert status == 2
    assert NO_FACET in err


def test_spurn_needs_a_file(holder):
    status, _, err = _run("spurn", holder)
    assert status == 2
    assert MALFORMED in err


def test_spurn_refuses_a_file_that_is_not_there(holder, tmp_path):
    status, _, err = _run(f"spurn {tmp_path / 'absent'}", holder)
    assert status == 2
    assert UNKNOWN not in err, "the file is missing, not the command"


def test_spurn_refuses_bytes_that_were_never_a_grant(holder, tmp_path):
    """Judging nothing is not the same as reading nothing: what is being refused still has to
    be identifiable, or the signed refusal would name nothing."""
    rubbish = tmp_path / "rubbish"
    rubbish.write_bytes(b"this was never a grant")
    status, _, err = _run(f"spurn {rubbish}", holder)
    assert status == 2
    assert UNKNOWN not in err, "the bytes are wrong, not the command"


def test_nothing_from_a_refused_file_reaches_the_screen(holder, tmp_path):
    hostile = tmp_path / "hostile"
    hostile.write_bytes(b"\x1b[2J\x1b]0;owned\x07 not a grant")
    status, out, err = _run(f"spurn {hostile}", holder)
    assert status == 2
    assert UNKNOWN not in err
    assert "\x1b" not in out + err and "owned" not in out + err


# --- the act ---


def test_spurning_a_sound_grant_says_what_it_did_and_did_not_do(holder, granted):
    status, out, err = _run(f"spurn {granted}", holder)

    assert status == 0, err
    assert "bob" in out, "the capacity it was refused in is echoed"
    lowered = out.lower()
    assert "nothing" in lowered, "a spurn asserts nothing, and the screen says so"


def test_spurning_keeps_nothing(holder, granted):
    assert run_line(f"spurn {granted}", holder) == 0
    assert holder.active.credentials(role=None) == ()


def test_the_refusal_is_written_when_it_is_asked_for(holder, granted, tmp_path):
    receipt = tmp_path / "refusal"
    status, out, err = _run(f"spurn {granted} --receipt {receipt}", holder)
    assert status == 0, err
    assert receipt.read_bytes(), "the signed spurn exn is in the file"
    assert str(receipt) in out


def test_no_refusal_is_written_when_none_was_asked_for(holder, granted, tmp_path):
    assert run_line(f"spurn {granted}", holder) == 0
    assert list(tmp_path.glob("refusal*")) == []


def test_a_grant_admit_would_refuse_is_spurned_just_the_same(
    box, console_factory, parties, tmp_path
):
    """The property this verb exists for, over the case `admit` is most emphatic about.

    Alice revokes the credential and then grants it — the retained chain was grown by the
    revocation (@7rq9hqn7), so what travels says revoked. Admitting refuses. Spurning does
    not care, because it judges nothing: you do not have to be able to verify a thing in
    order to say no to it.

    An earlier version of this row used a schema the recipient did not hold, which proved
    nothing — `learn_schema` is lockbox-wide, and every party here shares one lockbox.
    """
    alice = _session(console_factory, box, answers=("distinction", "yes"))
    alice.active = box.facet(alias="alice")
    said = box.learn_schema(raw=_schema())
    assert run_line("registry create", alice) == 0
    assert run_line(f"issue {said} --to bob", alice) == 0, alice.console.err.getvalue()
    (kept,) = alice.active.credentials(role=produce.ISSUED)
    assert run_line(f"revoke {kept.said}", alice) == 0, alice.console.err.getvalue()

    handed = tmp_path / "revoked-grant"
    assert run_line(f"grant {kept.said} --to bob {handed}", alice) == 0, \
        alice.console.err.getvalue()

    admitting = _session(console_factory, box)
    admitting.active = box.facet(alias="bob")
    assert run_line(f"admit {handed}", admitting) == 2, "a revoked credential is refused"

    spurning = _session(console_factory, box)
    spurning.active = box.facet(alias="bob")
    status, _, err = _run(f"spurn {handed}", spurning)

    assert status == 0, err


def test_spurn_refuses_a_multisig_because_signing_as_one_is_unbuilt(
    box, console_factory, granted, tmp_path
):
    """Spurning signs an exn, so it meets the same wall `grant` does: one member's indexed
    signature satisfies no verifier and does not say so (tick 2qbd)."""
    session = _session(console_factory, box)
    session.active = asyncio.run(box.mint(alias="9-marta-as-founder", **NONE))
    asyncio.run(box.mint(alias="9-tomas-as-cfo", **NONE))
    source = str(tmp_path / "proposal")
    assert run_line(
        f"multisig propose 9-the-board {source} --member 9-marta-as-founder "
        f"--member 9-tomas-as-cfo --threshold 2", session
    ) == 0
    assert run_line(f"multisig assemble 9-the-board {source}", session) == 0
    group = box.facet(alias="9-the-board")
    session.active = next(m for m in session.active.memberships() if m.group.aid == group.aid)

    status, _, err = _run(f"spurn {granted}", session)

    assert status == 2
    assert "multisig" in err
