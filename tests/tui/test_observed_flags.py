"""The flags heti writes because it saw something (`this.i` @9nk9w47r).

Three of the five, and they are the three that rest on an observation rather than on a decision
somebody typed.

**Test.** @0xdmh6tv's throwaway witness dies when the session does, so an identifier that
designated one is bound permanently to something that will not exist tomorrow. heti already says
so at the moment of minting, and a warning that scrolls away is a warning nobody has in a week —
the flag turns it into a label that travels. `--test` says the same thing for an identifier
somebody knows is one for another reason.

**Retired.** Abandoning commits an identifier to no next keys at all, and heti reads that fresh off
the key state every time. Inside heti the digit adds nothing; its whole value is that the alias
travels and the key event log does not (@9nk9w47r). Terminal, so it cannot go stale in the
direction that would mislead.

**Compromised.** Duplicity is a finding about the *controller* rather than a problem with the
request — ``OtherFacet.refresh``'s own docstring says so, and that settled position is what
licenses writing a digit nothing can clear. heti refuses the refresh either way; what changes is
that the finding is still on the entry tomorrow.

None of these is written onto a label heti did not compose. A partless alias is the person's own
string, and heti reads flags off one without ever adding one.
"""


from __future__ import annotations

from .conftest import RECOVERY

import asyncio

import pytest

from heti.anchored import produce
from heti.tui.commands import run_line
from heti.tui.session import Session

NONE = dict(witnesses=(), toad=0)


def _session(console_factory, box=None, **kwargs):
    session = Session(console=console_factory(**kwargs))
    session.lockbox = box
    return session


def _run(line, session):
    status = run_line(line, session)
    return status, session.console.out.getvalue(), session.console.err.getvalue()


async def _typed(line, session):
    """One command, off the loop a test is holding.

    `commands._finish` bridges to the library's async verbs with `asyncio.run` on the calling
    thread, so a test that already owns a loop cannot call `run_line` directly — the pattern
    `test_network_commands.py` uses, for the same reason."""
    return await asyncio.to_thread(_run, line, session)


@pytest.fixture
def box(home, passcode):
    with produce.Lockbox.create(recovery=RECOVERY, path=home, passcode=passcode, timeout=8.0) as opened:
        yield opened


def only(box):
    found = list(box.facets())
    assert len(found) == 1, found
    return found[0]


# --- test identifiers ---------------------------------------------------------------------


def test_an_identifier_minted_as_a_test_one_says_so_in_its_alias(box, console_factory):
    """The digit rides along from the moment the alias exists, so nothing that reads the name
    later has to know how it was made."""
    session = _session(console_factory, box)

    status, out, _ = _run("mint --no-witnesses --role buyer --test", session)

    named = only(box).naming
    assert status == 0
    assert named.alias == "me-buyer,6"
    assert named.flags == "6"
    assert "me-buyer,6" in out


def test_a_test_identifier_with_a_label_of_its_own_gets_no_digit(box, console_factory):
    """heti composes flags onto aliases it composed. A label is the person's own string, and
    what `--test` still does for it is nothing — which the screen has to say rather than
    leaving somebody to notice the digit never appeared."""
    session = _session(console_factory, box)

    status, out, _ = _run("mint --no-witnesses --alias 'the sandbox one' --test", session)

    assert status == 0
    assert only(box).naming.alias == "the sandbox one"
    assert only(box).naming.flags == ""
    assert "test" in out.lower()


def test_the_test_flag_survives_a_rename_that_changes_the_role(box, console_factory):
    """A rename is not a decision about what kind of environment an identifier belongs to, so
    the digit rides along rather than being dropped by the escape hatch."""
    session = _session(console_factory, box)
    _run("mint --no-witnesses --role buyer --test", session)

    _run("rename me-buyer,6 --role seller", session)

    assert only(box).naming.alias == "me-seller,6"


# --- retirement ---------------------------------------------------------------------------


def test_abandoning_an_identifier_marks_its_alias_retired(box, console_factory):
    """The one-way door, said in the one place the name travels to."""
    session = _session(console_factory, box, answers=("buyer", ""))
    _run("mint --no-witnesses", session)

    session = _session(console_factory, box, answers=("abandoned",))
    status, out, _ = _run("abandon me-buyer", session)

    assert status == 0
    assert only(box).naming.alias == "me-buyer,8"
    assert "me-buyer,8" in out


def test_a_refusal_to_abandon_leaves_the_alias_alone(box, console_factory):
    """The ceremony was declined, so nothing happened — including to the name."""
    session = _session(console_factory, box, answers=("buyer", ""))
    _run("mint --no-witnesses", session)

    session = _session(console_factory, box, answers=("no",))
    status, _, _ = _run("abandon me-buyer", session)

    assert status == 2
    assert only(box).naming.alias == "me-buyer"


def test_a_label_of_ones_own_is_not_marked_retired(box, console_factory):
    session = _session(console_factory, box)
    _run("mint --no-witnesses --alias 'the old one'", session)

    session = _session(console_factory, box, answers=("abandoned",))
    status, _, _ = _run("abandon 'the old one'", session)

    assert status == 0
    assert only(box).naming.alias == "the old one"


# --- what the flags add up to -------------------------------------------------------------


def test_several_flags_sort_the_way_the_convention_says(box, console_factory):
    """Descending, so the most serious reads first, and the person never has to know that."""
    session = _session(console_factory, box, answers=("buyer", ""))
    _run("mint --no-witnesses --role buyer --test", session)

    session = _session(console_factory, box, answers=("abandoned",))
    _run("abandon me-buyer,6", session)

    assert only(box).naming.alias == "me-buyer,86"


# --- compromise, and a contact that ended ---------------------------------------------------
#
# These need a contact with a real key history rather than an identifier that carries its own
# key: `refresh` reads key state, and a non-transferable AID has none to read (@93zcwvcs). A
# stranger's own KEL, absorbed, is `test_contacts.py`'s pattern for exactly this and costs no
# network.


async def _absorbed(box, where, passcode, *, who, role):
    """A contact with a real key history, named the way heti composes one."""
    from heti.anchored.produce.facets import OtherFacet
    from heti.anchored.produce.lockbox import _absorb_replies

    with produce.Lockbox.create(recovery=RECOVERY, path=str(where), passcode=passcode) as stranger:
        theirs = await stranger.mint(**NONE)
        aid, stream = theirs.aid, theirs.kel()
    _absorb_replies(box._hby.db, stream)
    contact = OtherFacet(lockbox=box, aid=aid)
    contact.rename(alias=f"{who.lower()}-{role}", who=who, role=role)
    contact.confirm(ground="arranged for this test")
    return contact


async def test_a_duplicity_finding_marks_the_contact_compromised(box, tmp_path, passcode,
                                                                  console_factory, monkeypatch):
    """The refusal still goes through — heti will not hand back key state for a forked
    identifier — and what changes is that the finding is still on the entry tomorrow.

    The fork itself is the library's to detect and is tested there. What is under guard here is
    the display layer's response to being told, so the telling is arranged directly."""
    from heti.anchored.produce import errors as produce_errors

    contact = await _absorbed(box, tmp_path / "them", passcode, who="Wanda", role="witness")
    monkeypatch.setattr(type(contact), "oobis", property(lambda self: ("http://x/oobi",)))

    async def forked(self, **rest):
        raise produce_errors.DUPLICITY(aid=self.aid, sn=1)

    monkeypatch.setattr(type(contact), "refresh", forked)

    status, _, err = await _typed("refresh wanda-witness", _session(console_factory, box))

    assert status == 2, "the refusal is not swallowed"
    assert "e.state.conflict.duplicity.f" in err
    assert box.facet(aid=contact.aid).naming.alias == "wanda-witness,9"


async def test_a_refresh_that_finds_nothing_wrong_changes_no_flag(box, tmp_path, passcode,
                                                                   console_factory, monkeypatch):
    """A digit nothing can clear is not one to write on a hunch."""
    contact = await _absorbed(box, tmp_path / "them", passcode, who="Wanda", role="witness")
    monkeypatch.setattr(type(contact), "oobis", property(lambda self: ("http://x/oobi",)))

    async def unchanged(self, **rest):
        return self.key_state

    monkeypatch.setattr(type(contact), "refresh", unchanged)

    status, _, _ = await _typed("refresh wanda-witness", _session(console_factory, box))

    assert status == 0
    assert box.facet(aid=contact.aid).naming.alias == "wanda-witness"


async def test_a_contact_that_rotated_to_nothing_is_marked_retired(box, tmp_path, passcode,
                                                                    console_factory,
                                                                    monkeypatch):
    """The other party ended their identifier, and the only way to find out is to look. So the
    verb that looks is the one that writes it down (@9nk9w47r)."""
    contact = await _absorbed(box, tmp_path / "them", passcode, who="Wanda", role="witness")
    monkeypatch.setattr(type(contact), "oobis", property(lambda self: ("http://x/oobi",)))

    async def ended(self, **rest):
        return self.key_state

    monkeypatch.setattr(type(contact), "refresh", ended)
    monkeypatch.setattr(
        type(contact), "key_state",
        property(lambda self: type(self).__mro__[1].key_state.fget(self)),
    )

    class _Ended:
        """As much key state as the screens and the fitness policy read between them."""

        sn = 1
        abandoned = True
        witnesses = ()
        witness_threshold = 0

    monkeypatch.setattr(type(contact), "key_state", property(lambda self: _Ended()))

    status, _, _ = await _typed("refresh wanda-witness", _session(console_factory, box))

    assert status == 0
    assert box.facet(aid=contact.aid).naming.alias == "wanda-witness,8"


async def test_a_refresh_that_fails_for_any_other_reason_writes_no_flag(box, tmp_path, passcode,
                                                                        console_factory,
                                                                        monkeypatch):
    """A witness that would not answer is a fact about the network and says nothing about the
    controller. Compromised is the one digit nothing can ever clear, so it is written on
    evidence of duplicity and on nothing else."""
    from heti.anchored.produce import errors as produce_errors

    contact = await _absorbed(box, tmp_path / "them", passcode, who="Wanda", role="witness")
    monkeypatch.setattr(type(contact), "oobis", property(lambda self: ("http://x/oobi",)))

    async def unreachable(self, **rest):
        raise produce_errors.OOBI_UNANSWERED(oobi="http://x/oobi", cause="nobody answered")

    monkeypatch.setattr(type(contact), "refresh", unreachable)

    status, _, err = await _typed("refresh wanda-witness", _session(console_factory, box))

    assert status == 2
    assert "e.state.conflict.duplicity.f" not in err
    assert box.facet(aid=contact.aid).naming.alias == "wanda-witness"
