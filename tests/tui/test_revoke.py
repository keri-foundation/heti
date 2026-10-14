"""U15.6: `revoke` — the issuer's public word, and the reach it does not have.

Revoking is an act in a registry the world can see. The screen's hardest job is not performing
it but being honest about what it did *not* do: `@7rq9hqn7` ruled that the holder's copy is
deliberately not reached, because nobody conveyed the grown chain to them — their own re-check
still reads issued until somebody does. A screen that stayed quiet about that would let a person
believe their counterparty had been told, which is the belief most worth not creating.

That makes the row asserting the screen says so a **positive test for a negative clause**: the
absence of a reach has no failing state of its own, so it needs a test that supplies the case and
asserts the sentence.

`revoke` names no registry. Each credential has a registry of its own (`this.i` @7dcltme4), found
through the issuer's own retained copy of the credential, so there is nothing to choose and
nothing to name; a credential this identifier never issued, or forgot, is refused by the library
as not issued.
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
NOT_RETAINED = "e.state.missing.credential.f"
ALREADY_REVOKED = "e.state.conflict.revoked.f"


def _schema() -> bytes:
    return scheming.Schemer(sed={
        "$id": "", "type": "object", "title": "Membership",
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
def issuer(box, console_factory):
    """An identifier that has issued one credential, in the registry the issuing made for it."""
    session = _session(console_factory, box, answers=("distinction", "yes"))
    session.active = asyncio.run(box.mint(alias="alice", **NONE))
    asyncio.run(box.mint(alias="bob", **NONE))
    said = box.learn_schema(raw=_schema())
    assert run_line(f"issue {said} --to bob", session) == 0, session.console.err.getvalue()
    return session


def _the_credential(session):
    (kept,) = session.active.credentials(role=produce.ISSUED)
    return kept.said


# --- the refusals ---


def test_revoke_without_a_lockbox_is_refused(console_factory):
    status, _, err = _run("revoke EAAA", _session(console_factory))
    assert status == 2
    assert NO_LOCKBOX in err


def test_revoke_without_an_active_identifier_is_refused(box, console_factory):
    status, _, err = _run("revoke EAAA", _session(console_factory, box))
    assert status == 2
    assert NO_FACET in err


def test_revoke_needs_a_credential(issuer):
    status, _, err = _run("revoke", issuer)
    assert status == 2
    assert MALFORMED in err


def test_revoking_something_this_registry_never_issued_is_refused(issuer):
    """A chain-valid revocation of something never issued would attest a state nothing
    established."""
    status, _, err = _run("revoke EBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB", issuer)
    assert status == 2
    assert NOT_RETAINED in err
    assert UNKNOWN not in err


def test_revoking_twice_is_refused_so_the_chain_gains_nothing(issuer):
    said = _the_credential(issuer)
    assert run_line(f"revoke {said}", issuer) == 0, issuer.console.err.getvalue()

    status, _, err = _run(f"revoke {said}", issuer)

    assert status == 2
    assert ALREADY_REVOKED in err


def test_a_forgotten_credential_cannot_be_revoked_from_here(issuer):
    """The registry's state is blinded with a salt kept beside the issuer's copy of the
    credential, so forgetting the copy takes the means of revoking with it. The refusal is the
    library's, said as not issued, rather than a revocation that could not be checked."""
    said = _the_credential(issuer)
    issuer.active.forget(said=said)

    status, _, err = _run(f"revoke {said}", issuer)

    assert status == 2
    assert NOT_RETAINED in err


def test_a_registry_flag_is_refused_because_there_is_nothing_to_choose(issuer):
    status, _, err = _run(f"revoke {_the_credential(issuer)} --registry payroll", issuer)
    assert status == 2
    assert MALFORMED in err
    assert "--registry" in err


# --- the act, and the reach it does not have ---


def test_revoking_echoes_the_capacity_it_was_performed_in(issuer):
    status, out, err = _run(f"revoke {_the_credential(issuer)}", issuer)
    assert status == 0, err
    assert "alice" in out


def test_the_screen_says_the_holder_has_not_been_told(issuer):
    """`@7rq9hqn7`, as a positive oracle. The absence of a reach produces no failing test on
    its own, so the sentence saying so is what has to be asserted."""
    status, out, err = _run(f"revoke {_the_credential(issuer)}", issuer)

    assert status == 0, err
    lowered = out.lower()
    assert "holder" in lowered
    assert "not" in lowered, "what it did NOT do is the part worth saying"


def test_the_credential_reads_as_revoked_afterwards(issuer):
    """The issuer's own re-check is honest because revoking grew the chain it retained."""
    said = _the_credential(issuer)
    assert run_line(f"revoke {said}", issuer) == 0

    status, out, err = _run(f"credential {said}", issuer)

    assert status == 0, err
    assert "revoked" in out.lower()


def test_revoke_refuses_a_multisig_identifier_by_naming_the_ceremony(
    box, console_factory, tmp_path
):
    session = _session(console_factory, box)
    session.active = asyncio.run(box.mint(alias="9-marta-as-founder", **NONE))
    asyncio.run(box.mint(alias="9-tomas-as-cfo", **NONE))
    source = str(tmp_path / "proposal")
    assert run_line(
        f"multisig propose 9-the-board {source} --member 9-marta-as-founder "
        f"--member 9-tomas-as-cfo --threshold 2", session
    ) == 0
    assert run_line(f"multisig assemble 9-the-board {source}", session) == 0
    session.active = box.facet(alias="9-the-board")

    status, _, err = _run("revoke EAAA", session)

    assert status == 2
    assert "multisig revoke" in err
