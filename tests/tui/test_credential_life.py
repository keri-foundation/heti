"""U15.1-U15.2: `registries` and `registry create` — a credential registry, as a person makes one.

The first slice of the credential life reaching a terminal (`this.i` @9fnfvyhh). Witnessless
throughout: a registry's `rip` is anchored in the owner's own KEL, and anchoring needs no
receipts when nothing was designated, so none of this needs the Pool.

`registry create` is where the multisig refusal is proved for the first time. The acting
identifier being jointly controlled means the act needs other people, and heti refuses and names
the ceremony rather than acting or quietly becoming one — the fact @2u7yextt ruled the screens
must make visible.

That row needs a **real** multisig identifier, and the first draft of this module used a
`GroupFacet` constructed straight over a single-signer AID. It does not work, and the reason is
worth keeping: the refusal says how many other people hold the identifier, because every screen
saying "multisig" must also say that (docs/tui-design.md §5) — and the count comes from the
group hab's roster, which a single-signer hab has none of. So the fixture builds one the way
``test_multisig.py`` builds one, offline: two own facets in a single store, a proposal, and an
assemble that folds in only the proposer's signature. Incomplete is the right subject, since the
refusal fires on the capacity long before anything reads key state.
"""

from .conftest import RECOVERY

import asyncio

import pytest
from entviz.terminal import pill as entviz_pill

from heti.anchored import produce
from heti.tui.commands import run_line
from heti.tui.session import Session

from .conftest import uncolored_pill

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
def multisig(box, console_factory, tmp_path):
    """A real, incomplete multisig identifier of this lockbox's own — see the module note."""
    session = _session(console_factory, box)
    session.active = asyncio.run(box.mint(alias="9-marta-as-founder", **NONE))
    asyncio.run(box.mint(alias="9-tomas-as-cfo", **NONE))
    source = str(tmp_path / "proposal")
    assert run_line(
        f"multisig propose 9-the-board {source} --member 9-marta-as-founder "
        f"--member 9-tomas-as-cfo --threshold 2", session
    ) == 0, session.console.err.getvalue()
    assert run_line(f"multisig assemble 9-the-board {source}", session) == 0, \
        session.console.err.getvalue()
    return box.facet(alias="9-the-board")


@pytest.fixture
def acting(box, console_factory):
    """A session over a lockbox with one witnessless identifier of its own in play."""
    session = _session(console_factory, box)
    _run("mint --alias alice", session)
    _run("use alice", session)
    return session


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
    identifier's own and the capacity in play is always on screen (docs/tui-design.md §3)."""
    status, out, _ = _run("registries", acting)
    assert status == 0
    assert "alice" in out


def test_a_created_registry_is_listed(acting):
    _run("registry create --alias payroll", acting)
    status, out, _ = _run("registries", acting)
    assert status == 0
    assert "payroll" in out


def test_an_unaliased_registry_is_listed_by_its_whole_said(acting):
    """Inventing a name is a worse lie than showing the bytes (docs/tui-design.md §4)."""
    _run("registry create", acting)
    regid = acting.active.registries()[0].regid
    status, out, _ = _run("registries", acting)
    assert status == 0
    assert regid in out


def test_several_registries_are_all_listed(acting):
    _run("registry create --alias payroll", acting)
    _run("registry create --alias expenses", acting)
    status, out, _ = _run("registries", acting)
    assert status == 0
    assert "payroll" in out and "expenses" in out


def test_the_registries_listing_reads_the_same_without_colour(
    acting, box, console_factory, assert_plain_parity
):
    _run("registry create --alias payroll", acting)
    aid = acting.active.aid

    def render(color):
        session = _session(console_factory, box, color=color)
        session.active = produce.OwnFacet(lockbox=box, aid=aid)
        _run("registries", session)
        return session.console.out.getvalue()

    # Parity over two identical error screens is a property that holds vacuously, so the
    # listing has to be shown to have been rendered at all.
    assert "payroll" in assert_plain_parity(render)


def test_a_hostile_registry_alias_is_filtered(acting, box):
    _run("registry create", acting)
    box._set_alias(acting.active.registries()[0].regid, HOSTILE)
    status, out, _ = _run("registries", acting)
    assert status == 0
    assert not any(character in out for character in OBEYED)


# --- U15.2: `registry create` -------------------------------------------------


def test_registry_create_without_a_lockbox_is_refused(console_factory):
    status, _, err = _run("registry create", _session(console_factory))
    assert status == 2
    assert "lockbox" in err.lower()


def test_registry_create_without_an_active_identifier_is_refused(box, console_factory):
    status, _, err = _run("registry create", _session(console_factory, box))
    assert status == 2
    assert NO_FACET in err


def test_registry_alone_names_the_ceremony_it_has(acting):
    """A verb whose second word is also a verb says which ones it knows, the way
    `delegation` and `multisig` do, rather than guessing."""
    status, _, err = _run("registry", acting)
    assert status == 2
    assert "create" in err


def test_registry_refuses_a_subverb_it_does_not_have(acting):
    status, _, err = _run("registry destroy", acting)
    assert status == 2
    assert "destroy" in err


def test_creating_a_registry_echoes_the_capacity_it_was_made_in(acting):
    status, out, err = _run("registry create", acting)
    assert status == 0, err
    assert "alice" in out


def test_creating_a_registry_really_makes_one(acting):
    _run("registry create", acting)
    assert len(acting.active.registries()) == 1


def test_a_registry_alias_is_recorded(acting):
    _run("registry create --alias payroll", acting)
    assert acting.active.registries()[0].alias == "payroll"


def test_registry_create_takes_flags_and_nothing_else(acting):
    status, _, err = _run("registry create payroll", acting)
    assert status == 2
    assert MALFORMED in err
    assert "payroll" in err


def test_registry_create_refuses_a_multisig_identifier_by_naming_the_ceremony(
    box, console_factory, multisig
):
    """The seam agreed with the multisig tranche: refuse and name the proposing verb,
    never dispatch on the identifier's kind. The count of other holders is part of the
    refusal, because a screen that says multisig says how many others hold it."""
    session = _session(console_factory, box)
    session.active = multisig
    status, _, err = _run("registry create", session)
    assert status == 2
    assert isinstance(multisig, produce.GroupFacet), "a real group, not a stand-in"
    assert "multisig registry create" in err
    assert "1 other" in err


def test_the_registry_create_screen_reads_the_same_without_colour(
    box, console_factory, assert_plain_parity
):
    made = []

    def render(color):
        session = _session(console_factory, box, color=color)
        assert run_line("mint", session) == 0
        session.active = box.facets()[-1]
        before = {registry.regid for registry in session.active.registries()}
        session.console.out.truncate(0)
        session.console.out.seek(0)
        assert run_line("registry create --alias payroll", session) == 0
        (regid,) = {r.regid for r in session.active.registries()} - before
        made.append((regid, session.active.aid))
        return session.console.out.getvalue()

    def normalize(text):
        """Each rendering makes its own identifier and its own registry, so the values and
        the pills drawn from them are substituted out of both before comparison — the house
        pattern from `mint`'s own parity row, by exact value rather than by pattern.

        After the escapes are stripped, because a painted pill breaks the value into spans
        and no substitution could find it there. Both rung forms are named, since the two
        stopped drawing the same glyphs at entviz 0.18.3 (`this.i` @j8j0tlw0)."""
        for regid, aid in made:
            text = text.replace(entviz_pill(regid).plain, "<pill>")
            text = text.replace(uncolored_pill(regid), "<pill>")
            text = text.replace(regid, "<registry>").replace(aid, "<identifier>")
        return text

    assert "payroll" in assert_plain_parity(render, normalize)
