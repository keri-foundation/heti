"""U15.3: `issue` — the wizard, and the refusals in front of it.

The screen a person issues a credential from. It asks once per field the schema declares, in
the order the schema declares them, and hands the answers to `Registry.issue`, which validates
against that schema **before anything anchors** — an issuer that cannot validate its own
credential must not commit to it (`registries.py:145`).

The asking itself lives in `heti.tui.wizard` and is tested there, without a lockbox — recursion,
paths, counts, macros and the advisory checks (`this.i` @29fgxphv). What this module owns is the
command around it: which registry, which schema, who it is for, and the review step that stands
between the last answer and anything anchoring.

The AID a credential needs is the **issuee**, and it is not an attribute field — it is
`--to <alias>`, completed from contacts the way every other alias argument is. So no field
answer is ever silently rewritten into an identifier because it happened to match an alias.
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


def _schema(*fields, **words) -> bytes:
    """A credential-shaped schema declaring `fields` as flat strings, in the order given."""
    return scheming.Schemer(sed={
        "$id": "", "type": "object",
        "properties": {"a": {"type": "object", "properties": {
            name: {"type": "string"} for name in fields
        }}},
    } | words).raw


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
def grade(box):
    """A schema this lockbox holds, declaring two flat fields in a fixed order."""
    return box.learn_schema(raw=_schema("grade", "note", title="Membership"))


@pytest.fixture
def issuer(box, console_factory):
    """An identifier of this lockbox's own, acting, owning exactly one registry."""
    session = _session(console_factory, box)
    session.active = asyncio.run(box.mint(alias="alice", **NONE))
    assert run_line("registry create --alias payroll", session) == 0
    return session


# --- the refusals in front of the wizard --------------------------------------


def test_issue_without_a_lockbox_is_refused(console_factory):
    status, _, err = _run("issue EAAA", _session(console_factory))
    assert status == 2
    assert NO_LOCKBOX in err


def test_issue_without_an_active_identifier_is_refused(box, console_factory, grade):
    status, _, err = _run(f"issue {grade}", _session(console_factory, box))
    assert status == 2
    assert NO_FACET in err


def test_issue_names_the_schema_it_needs(issuer):
    status, _, err = _run("issue", issuer)
    assert status == 2
    assert MALFORMED in err


def test_issuing_with_no_registry_names_the_command_that_makes_one(
    box, console_factory, grade
):
    """Fail closed, and actionably: heti never defaults a capacity, and a registry is one."""
    session = _session(console_factory, box)
    session.active = asyncio.run(box.mint(alias="alice", **NONE))
    status, _, err = _run(f"issue {grade}", session)
    assert status == 2
    assert "registry create" in err


def test_issuing_with_several_registries_refuses_and_lists_them(issuer, grade):
    assert run_line("registry create --alias expenses", issuer) == 0
    status, _, err = _run(f"issue {grade}", issuer)
    assert status == 2
    assert "payroll" in err and "expenses" in err
    assert "--registry" in err


def test_a_named_registry_settles_the_choice(box, console_factory, grade):
    session = _session(console_factory, box, answers=("first", "", "yes"))
    session.active = asyncio.run(box.mint(alias="alice", **NONE))
    assert run_line("registry create --alias payroll", session) == 0
    assert run_line("registry create --alias expenses", session) == 0

    status, out, err = _run(f"issue {grade} --registry payroll", session)

    assert status == 0, err
    assert len(session.active.credentials(role=produce.ISSUED)) == 1


def test_a_schema_this_lockbox_does_not_hold_is_refused_and_never_fetched(issuer):
    """`@7xfg5kqq`: fetching is a network act with a timing signal and belongs to a verb a
    person chose to run. `issue` is not that verb; `learn` is."""
    status, _, err = _run("issue EAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", issuer)
    assert status == 2
    assert "learn" in err


def test_issue_refuses_a_multisig_identifier_by_naming_the_ceremony(
    box, console_factory, grade, tmp_path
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

    status, _, err = _run(f"issue {grade}", session)

    assert status == 2
    assert "multisig issue" in err


A_SAID = "EBelQskn5B8W5CF6NeuDnyETFUCPcB4pHCL31SChQh9Z"
"""A SAID this lockbox can hold a pointer to and no bytes for."""


def test_a_schema_only_pointed_at_is_refused_because_nothing_has_been_fetched(issuer, box):
    """Pointed at is not held. An address on record says where the bytes would come from
    and nothing about what they say, so there is nothing to ask for and nothing to
    validate against — and `issue` is not the verb that fetches (`@7xfg5kqq`)."""
    box.note_schema(said=A_SAID, oobi=f"http://host:7723/oobi/{A_SAID}")
    status, _, err = _run(f"issue {A_SAID}", issuer)
    assert status == 2
    assert "learn" in err


def test_a_named_registry_that_matches_nothing_is_refused(issuer, grade):
    status, _, err = _run(f"issue {grade} --registry nosuchthing", issuer)
    assert status == 2
    assert "nosuchthing" in err


def test_a_named_registry_that_matches_several_is_refused_rather_than_guessed(
    issuer, grade
):
    """A SAID prefix short enough to match two registries is exactly as ambiguous as
    giving no name at all, and is refused the same way."""
    assert run_line("registry create --alias expenses", issuer) == 0
    shared = _common_prefix([registry.regid for registry in issuer.active.registries()])

    status, _, err = _run(f"issue {grade} --registry {shared}", issuer)

    assert status == 2
    assert "payroll" in err and "expenses" in err


def _common_prefix(saids) -> str:
    """The front that every one of these SAIDs shares — never empty in practice, since
    every registry SAID here carries the same derivation code."""
    shared = ""
    for characters in zip(*saids):
        if len(set(characters)) > 1:
            break
        shared += characters[0]
    return shared


# --- the wizard itself --------------------------------------------------------


def test_the_wizard_asks_once_per_field_in_the_schemas_own_order(
    box, console_factory, grade
):
    """A schema author's field order is information; re-sorting would scramble a form a
    person may have met somewhere else."""
    prompts = []
    session = _session(console_factory, box, answers=("A", "B", "yes"), prompts=prompts)
    session.active = asyncio.run(box.mint(alias="alice", **NONE))
    assert run_line("registry create", session) == 0

    assert run_line(f"issue {grade}", session) == 0, session.console.err.getvalue()

    assert len(prompts) == 3, "one per declared field, then the review"
    assert "grade" in prompts[0]
    assert "note" in prompts[1]
    assert "Issue this?" in prompts[2]


def test_nothing_is_issued_when_the_review_is_abandoned(box, console_factory, grade):
    """The review is what makes a wrong answer cost nothing: blank abandons, and nothing
    anchored because `Registry.issue` was never reached."""
    session = _session(console_factory, box, answers=("A", "B", ""))
    session.active = asyncio.run(box.mint(alias="alice", **NONE))
    assert run_line("registry create", session) == 0

    status, out, err = _run(f"issue {grade}", session)

    assert (status, err) == (0, "")
    assert "Nothing was issued" in out
    assert session.active.credentials(role=produce.ISSUED) == ()


def test_the_review_shows_what_is_about_to_be_committed(box, console_factory, grade):
    session = _session(console_factory, box, answers=("gold", "since then", "yes"))
    session.active = asyncio.run(box.mint(alias="alice", **NONE))
    assert run_line("registry create", session) == 0

    assert run_line(f"issue {grade}", session) == 0, session.console.err.getvalue()

    shown = session.console.out.getvalue()
    assert "About to issue under" in shown
    assert "grade: gold" in shown and "note: since then" in shown


def test_an_empty_answer_omits_the_field(box, console_factory, grade):
    session = _session(console_factory, box, answers=("A", "", "yes"))
    session.active = asyncio.run(box.mint(alias="alice", **NONE))
    assert run_line("registry create", session) == 0

    assert run_line(f"issue {grade}", session) == 0, session.console.err.getvalue()

    (kept,) = session.active.credentials(role=produce.ISSUED)
    # `attributes` is a tuple of (name, value) PAIRS, so `"note" not in kept.attributes`
    # is true whatever the credential says. Asked as a mapping, it is a real question.
    asked = dict(kept.attributes)
    assert "grade" in asked and "note" not in asked


def test_what_was_issued_is_retained_under_the_issued_role(box, console_factory, grade):
    """@368skmjs: bytes are kept for what was issued too, because a TEL carries the SAID
    and not the attributes."""
    session = _session(console_factory, box, answers=("A", "B", "yes"))
    session.active = asyncio.run(box.mint(alias="alice", **NONE))
    assert run_line("registry create", session) == 0

    assert run_line(f"issue {grade}", session) == 0, session.console.err.getvalue()

    (kept,) = session.active.credentials(role=produce.ISSUED)
    assert kept.role == produce.ISSUED


def test_the_issued_credential_names_its_issuee_when_one_was_given(
    box, console_factory, grade
):
    session = _session(console_factory, box, answers=("A", "B", "yes"))
    session.active = asyncio.run(box.mint(alias="alice", **NONE))
    bob = asyncio.run(box.mint(alias="bob", **NONE))
    assert run_line("registry create", session) == 0

    assert run_line(f"issue {grade} --to bob", session) == 0, \
        session.console.err.getvalue()

    (kept,) = session.active.credentials(role=produce.ISSUED)
    assert kept.issuee == bob.aid


def test_the_screen_echoes_the_capacity_it_issued_in(box, console_factory, grade):
    session = _session(console_factory, box, answers=("A", "B", "yes"))
    session.active = asyncio.run(box.mint(alias="alice", **NONE))
    assert run_line("registry create", session) == 0

    assert run_line(f"issue {grade}", session) == 0
    assert "alice" in session.console.out.getvalue()


def test_the_review_says_so_when_a_schema_asked_for_nothing(box, console_factory):
    """A schema shaped like a credential but declaring no fields of its own. The review still
    happens, because consenting to issue an empty credential is still consenting."""
    bare = box.learn_schema(raw=_schema(title="Bare"))
    session = _session(console_factory, box, answers=("yes",))
    session.active = asyncio.run(box.mint(alias="alice", **NONE))
    assert run_line("registry create", session) == 0

    assert run_line(f"issue {bare}", session) == 0, session.console.err.getvalue()

    assert "the schema declares no fields" in session.console.out.getvalue()
