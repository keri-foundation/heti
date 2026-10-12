"""U15.4: `grant` — handing a credential to somebody, as bytes in a file.

heti carries nothing between parties (@8ht325vx): a grant is signed bytes, and whatever moves
the file is the deployment's own business. So the screen's job is to produce the artifact and
say where it went, exactly as `delegation request` and `multisig propose` already do.

One path, not two. The library will take either an `issuance=` or an `acdc=`/`tel=` pair, but
retention already keeps both halves for what a facet **issued** and for what it **holds**
(@368skmjs) — so this screen always conveys the retained bytes, and issuing versus re-granting
is a difference in which role the credential was kept under rather than in how it travels.

`grant` is the first verb that cannot name a ceremony when it refuses a multisig. Granting
signs an exn, `GroupFacet.sign` returns ONE member's indexed signature, and a signature that
satisfies no verifier is worse than a refusal because nothing about the bytes says so — tick
`2qbd`. There is no `multisig grant` to point at, so the refusal says the thing is unbuilt
rather than inventing a command.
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
FILE_EXISTS = "e.state.conflict.file.f"
NO_CREDENTIAL = "e.state.missing.credential.f"
UNKNOWN = "e.input.format.command.verb.f"


def _schema(*fields) -> bytes:
    return scheming.Schemer(sed={
        "$id": "", "type": "object",
        "properties": {"a": {"type": "object", "properties": {
            name: {"type": "string"} for name in fields
        }}},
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
def issued(box, console_factory):
    """A session whose acting identifier has issued one credential to `bob`."""
    session = _session(console_factory, box, answers=("distinction", "yes"))
    session.active = asyncio.run(box.mint(alias="alice", **NONE))
    asyncio.run(box.mint(alias="bob", **NONE))
    said = box.learn_schema(raw=_schema("grade"))
    assert run_line("registry create", session) == 0
    assert run_line(f"issue {said} --to bob", session) == 0, session.console.err.getvalue()
    return session


def _the_credential(session):
    (kept,) = session.active.credentials(role=produce.ISSUED)
    return kept.said


# --- the refusals -------------------------------------------------------------


def test_grant_without_a_lockbox_is_refused(console_factory, tmp_path):
    status, _, err = _run(f"grant EAAA --to bob {tmp_path / 'out'}",
                          _session(console_factory))
    assert status == 2
    assert NO_LOCKBOX in err


def test_grant_without_an_active_identifier_is_refused(box, console_factory, tmp_path):
    status, _, err = _run(f"grant EAAA --to bob {tmp_path / 'out'}",
                          _session(console_factory, box))
    assert status == 2
    assert NO_FACET in err


def test_grant_needs_a_credential_and_a_file(issued):
    status, _, err = _run("grant --to bob", issued)
    assert status == 2
    assert MALFORMED in err


def test_grant_needs_somebody_to_grant_to(issued, tmp_path):
    said = _the_credential(issued)
    status, _, err = _run(f"grant {said} {tmp_path / 'out'}", issued)
    assert status == 2
    assert "--to" in err


def test_grant_refuses_a_credential_this_identifier_does_not_keep(issued, tmp_path):
    status, _, err = _run(f"grant EBBBBBBBB --to bob {tmp_path / 'out'}", issued)
    assert status == 2
    assert NO_CREDENTIAL in err
    assert UNKNOWN not in err, "the credential is missing, not the command"


def test_grant_refuses_a_recipient_this_lockbox_does_not_know(issued, tmp_path):
    said = _the_credential(issued)
    status, _, err = _run(f"grant {said} --to nobody {tmp_path / 'out'}", issued)
    assert status == 2
    assert "nobody" in err


def test_grant_refuses_to_write_over_a_file_that_is_already_there(issued, tmp_path):
    said = _the_credential(issued)
    target = tmp_path / "out"
    target.write_bytes(b"something else")

    status, _, err = _run(f"grant {said} --to bob {target}", issued)

    assert status == 2
    assert FILE_EXISTS in err
    assert target.read_bytes() == b"something else", "the file it refused is untouched"


# --- the act ------------------------------------------------------------------


def test_granting_writes_the_bytes_and_says_where(issued, tmp_path):
    said = _the_credential(issued)
    target = tmp_path / "for-bob"

    status, out, err = _run(f"grant {said} --to bob {target}", issued)

    assert status == 0, err
    assert target.read_bytes(), "a grant is bytes, and they are in the file"
    assert str(target) in out
    assert "alice" in out, "the capacity it was granted in is echoed"


def test_force_writes_over_a_file_that_is_already_there(issued, tmp_path):
    said = _the_credential(issued)
    target = tmp_path / "out"
    target.write_bytes(b"something else")

    status, _, err = _run(f"grant {said} --to bob {target} --force", issued)

    assert status == 0, err
    assert target.read_bytes() != b"something else"


# Re-granting a credential this identifier HOLDS is the same act over bytes kept under the
# other role, and it lives in `test_admit.py`: arranging a held credential means admitting
# one first, so the row belongs with the verb that puts it there rather than here.


def test_grant_refuses_a_multisig_because_signing_as_one_is_unbuilt(
    box, console_factory, tmp_path, issued
):
    """Not a ceremony this can name: there is no `multisig grant`, and `Membership.sign`
    returns one member's indexed signature — which satisfies no verifier and does not say
    so (tick 2qbd). A refusal is the only honest answer."""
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

    status, _, err = _run(f"grant EAAA --to bob {tmp_path / 'out'}", session)

    assert status == 2
    assert "multisig" in err
