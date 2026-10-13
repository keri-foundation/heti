"""The two levels of noticing a person did not ask for (`this.i` @77q4tzd9).

The `flags` command serves whoever already knows to look. These two are for whoever does not.

**On the way in.** One line, on the same terms as the in-flight count @3k0l2kdk put there: how
many entries carry something, and the verb that shows them. Silent when there is nothing, because
a line that says nothing is happening is a line a person learns to skip.

**At the act.** Granting a credential to a contact whose name carries a warning says so at the
moment it happens, which is the only moment it is worth anything. This is the level that runs
closest to the edge, so it is bounded by a rule stated in the node and enforced here: **it may
change what a screen says and never what heti does.** A flag is a reminder to a human, and the
day one starts deciding an outcome is the day a nickname has become an input to evidence — which
@9z0gf872's quarantine exists to make structurally impossible.

So the rows below check both halves of that: the warning appears, and the act still happens.
"""


from __future__ import annotations

from .conftest import RECOVERY

import pytest
from keri.core import signing

from heti.anchored import produce
from heti.tui.commands import run_line
from heti.tui.session import Session

NONE = dict(witnesses=(), toad=0)


def own_key_aid(seed: bytes = b"a noticing aid--") -> str:
    return signing.Salter(raw=seed).signers(count=1, transferable=False)[0].verfer.qb64


def _session(console_factory, box=None, **kwargs):
    session = Session(console=console_factory(**kwargs))
    session.lockbox = box
    return session


def _run(line, session):
    status = run_line(line, session)
    return status, session.console.out.getvalue(), session.console.err.getvalue()


@pytest.fixture
def box(home, passcode):
    with produce.Lockbox.create(recovery=RECOVERY, path=home, passcode=passcode, timeout=8.0) as opened:
        yield opened


# --- on the way in --------------------------------------------------------------------------


def test_opening_a_lockbox_says_how_many_entries_carry_something(home, passcode,
                                                                  console_factory):
    with produce.Lockbox.create(recovery=RECOVERY, path=home, passcode=passcode, timeout=8.0) as box:
        _run(f"remember {own_key_aid()} --who Wanda --role witness",
             _session(console_factory, box))
        _run(f"remember {own_key_aid(b'a second aid----')} --who Bo --role buyer",
             _session(console_factory, box))

    session = _session(console_factory, secrets=(passcode,))
    status, out, _ = _run(f"open {home}", session)

    assert status == 0
    assert "2" in out
    assert "flags" in out, "the verb that shows them"


def test_a_lockbox_with_nothing_flagged_says_nothing_extra(home, passcode, console_factory):
    """Silence is the whole of the empty case, exactly as the in-flight line has it."""
    with produce.Lockbox.create(recovery=RECOVERY, path=home, passcode=passcode, timeout=8.0) as box:
        _run("mint --no-witnesses --role treasurer", _session(console_factory, box))

    session = _session(console_factory, secrets=(passcode,))
    status, out, _ = _run(f"open {home}", session)

    assert status == 0
    assert "flags" not in out


def test_one_entry_is_said_in_the_singular(home, passcode, console_factory):
    with produce.Lockbox.create(recovery=RECOVERY, path=home, passcode=passcode, timeout=8.0) as box:
        _run(f"remember {own_key_aid()} --who Wanda --role witness",
             _session(console_factory, box))

    session = _session(console_factory, secrets=(passcode,))
    _, out, _ = _run(f"open {home}", session)

    assert "1 entry" in out or "One entry" in out
    assert "entries" not in out


def test_creating_a_lockbox_says_nothing_about_flags(home, passcode, console_factory):
    """A lockbox made a moment ago holds nothing, so the line could only ever be silent —
    which is why `create` does not carry it, exactly as it does not carry the in-flight one."""
    session = _session(console_factory, secrets=(passcode,))

    status, out, _ = _run(f"create {home}", session)

    assert status == 0
    assert "flags" not in out


# --- at the act ------------------------------------------------------------------------------


def test_granting_to_a_flagged_contact_says_so_and_still_grants(box, tmp_path,
                                                                 console_factory):
    """The bounded level. The warning is on the screen and the credential is in the file:
    a flag may change what a screen says and never what heti does."""
    from keri.core import scheming

    raw = scheming.Schemer(sed={
        "$id": "", "type": "object",
        "properties": {"a": {"type": "object", "properties": {"grade": {"type": "string"}}}},
    }).raw
    said = box.learn_schema(raw=raw)
    _run(f"remember {own_key_aid()} --who Wanda --role witness", _session(console_factory, box))
    session = _session(console_factory, box, answers=("issuer", "", "gold", "yes"))
    _run("mint --no-witnesses", session)
    _run("use me-issuer", session)
    _run("registry create --alias r", session)
    _run(f"issue {said} --registry r --to wanda-witness,0", session)
    kept, = session.active.credentials()
    handed = str(tmp_path / "grant.cesr")

    status, out, _ = _run(
        f"grant {kept.said} --to wanda-witness,0 {handed}", session,
    )

    assert status == 0, "the act happens"
    assert "unverified" in out.lower() or "not yet confirmed" in out.lower()
    import os

    assert os.path.exists(handed), "and the credential really was written"


def test_granting_to_an_unflagged_contact_says_nothing_extra(box, tmp_path, console_factory):
    """The warning has to be worth reading, which means it cannot fire on everything."""
    from keri.core import scheming

    raw = scheming.Schemer(sed={
        "$id": "", "type": "object",
        "properties": {"a": {"type": "object", "properties": {"grade": {"type": "string"}}}},
    }).raw
    said = box.learn_schema(raw=raw)
    _run(f"remember {own_key_aid()} --who Wanda --role witness --trusted",
         _session(console_factory, box))
    session = _session(console_factory, box, answers=("issuer", "", "gold", "yes"))
    _run("mint --no-witnesses", session)
    _run("use me-issuer", session)
    _run("registry create --alias r", session)
    _run(f"issue {said} --registry r --to wanda-witness", session)
    kept, = session.active.credentials()

    before = session.console.out.getvalue()
    status, out, _ = _run(
        f"grant {kept.said} --to wanda-witness {str(tmp_path / 'g.cesr')}", session,
    )

    assert status == 0
    assert "carries" not in out[len(before):]
