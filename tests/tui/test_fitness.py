"""Whether an identifier is built well enough to rely on (`this.i` @4dyjv053).

The unfit flag is the one COIA hands back to the application: §6.4 makes it mandatory that an
implementation have a policy for when the flag is re-set, and deliberately supplies none, because
the right policy depends on what an application inspects and how often.

heti's splits in two, and the split is the whole design.

**What the protocol decides.** Whether a witness count and a threshold admit duplicity detection
at all is arithmetic KERI fixes: keripy states it as ``(n+f+1)/2 <= m <= n-f`` with ``n >= 3f+1``,
and ships the computation as ``ample``. heti calls it rather than re-deriving it, so a protocol
correction arrives with a keripy bump instead of drifting quietly — a wrong inequality here would
write a false warning onto somebody's name. Two witnesses with a threshold of one is the common
shape that fails it.

**What taste decides.** How many witnesses are enough, and whether an address heti cannot reach
counts against an identifier, are a person's to state — so they live in the same `config.toml` the
standing witness set does, and a lockbox with no policy has no opinion.

The acceptance record is what makes the flag a flag rather than a recomputation. The weaknesses
stay true after somebody decides to live with them, so software re-checking would re-flag forever;
what is stored is the decision, and the re-set policy is that a weakness named in the record does
not set the flag and one that is not does.
"""


from __future__ import annotations

from .conftest import RECOVERY

import os

import pytest

from heti.anchored import produce
from heti.tui import config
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


def policy(home, body: str) -> None:
    """A lockbox's own copy of the settings, which is the only one ever consulted."""
    with open(os.path.join(home, config.FILE), "w", encoding="utf-8") as sink:
        sink.write(body)


@pytest.fixture
def box(home, passcode):
    with produce.Lockbox.create(recovery=RECOVERY, path=home, passcode=passcode, timeout=8.0) as opened:
        yield opened


def only(box):
    found = list(box.facets())
    assert len(found) == 1, found
    return found[0]


# --- what the protocol decides ----------------------------------------------------------------
#
# Directly, because the arithmetic deserves its own rows and because minting against witnesses
# needs witnesses that really answer — `mint` refuses to designate one with no known endpoint
# (@6rhk39t8), so the shapes below could not be reached through a command without a live pool.


class _State:
    """One identifier's key state, as much of it as fitness reads."""

    def __init__(self, witnesses: int, threshold: int) -> None:
        self.witnesses = tuple(f"B{n}" for n in range(witnesses))
        self.witness_threshold = threshold


@pytest.mark.parametrize(
    ("witnesses", "toad"),
    [(1, 1), (2, 2), (3, 3), (4, 3), (5, 4), (6, 4), (7, 5), (10, 7)],
)
def test_a_threshold_the_protocol_is_satisfied_with_is_no_weakness(witnesses, toad):
    from heti.tui.fitness import weaknesses_of

    assert weaknesses_of(_State(witnesses, toad), None) == ()


@pytest.mark.parametrize(
    ("witnesses", "toad"),
    [(2, 1), (3, 2), (4, 2), (5, 3), (7, 4), (10, 6)],
)
def test_a_threshold_below_what_the_protocol_needs_is_a_weakness(witnesses, toad):
    """The relation is keripy's, not this file's: `(n+f+1)/2 <= m <= n-f` subject to
    `n >= 3f+1`, computed by `ample`. heti calls it so that a protocol correction arrives with
    a keripy bump rather than drifting quietly."""
    from heti.tui.fitness import weaknesses_of

    assert weaknesses_of(_State(witnesses, toad), None) == ("toad",)


def test_designating_no_witnesses_is_not_a_duplicity_problem():
    """An identifier with no witnesses has no threshold to get wrong. Whether having none is
    weak at all is taste, and a lockbox with no policy has no opinion about it."""
    from heti.tui.fitness import weaknesses_of

    assert weaknesses_of(_State(0, 0), None) == ()


def test_the_protocols_check_runs_whatever_the_settings_say(tmp_path):
    """Nothing turns it on and nothing turns it off, because nothing about it is a preference."""
    from heti.tui.fitness import weaknesses_of

    path = os.path.join(str(tmp_path), config.FILE)
    with open(path, "w", encoding="utf-8") as sink:
        sink.write("[fitness]\nmin_witnesses = 0\n")

    assert weaknesses_of(_State(2, 1), config.read(path)) == ("toad",)


# --- what taste decides ----------------------------------------------------------------------


def test_a_policy_that_asks_for_witnesses_flags_an_identifier_with_none(box, home,
                                                                        console_factory):
    policy(home, "[fitness]\nmin_witnesses = 2\n")
    session = _session(console_factory, box)

    _run("mint --no-witnesses --role buyer", session)

    assert only(box).naming.alias == "me-buyer,4"


def test_a_lockbox_with_no_policy_has_no_opinion_about_how_many_is_enough(box,
                                                                          console_factory):
    session = _session(console_factory, box)

    _run("mint --no-witnesses --role buyer", session)

    assert only(box).naming.alias == "me-buyer", (
        "whether none is too few is a judgment nobody here has made"
    )


@pytest.mark.parametrize(
    "body",
    [
        "[fitness]\nmin_witnesses = -1\n",
        "[fitness]\nmin_witnesses = true\n",
        '[fitness]\nmin_witnesses = "two"\n',
        "[fitness]\nminimum_witnesses = 2\n",
        "[fitness]\n",
        'fitness = 2\n',
    ],
)
def test_a_policy_a_person_mistyped_is_refused_and_says_which_file(tmp_path, raises_code, body):
    """The same posture the other two tables have: a key heti skipped would take a person's
    decision with it, and no screen would ever say so."""
    from heti.tui import errors

    path = os.path.join(str(tmp_path), config.FILE)
    with open(path, "w", encoding="utf-8") as sink:
        sink.write(body)

    with raises_code(errors.CONFIG_MALFORMED) as caught:
        config.read(path)
    assert str(caught.value).startswith(path[:60])


# --- the acceptance record, and the re-set policy --------------------------------------------


def test_accepting_a_weakness_clears_the_flag(box, home, console_factory):
    """§6.4's mandatory half. Clearing is a deliberate act and never a side effect."""
    policy(home, "[fitness]\nmin_witnesses = 2\n")
    session = _session(console_factory, box)
    _run("mint --no-witnesses --role buyer", session)
    assert only(box).naming.alias == "me-buyer,4"

    status, out, _ = _run("flags me-buyer,4 --accept", session)

    assert status == 0
    assert only(box).naming.alias == "me-buyer"
    assert "witnesses" in out, "the screen names what was accepted"


def test_an_accepted_weakness_does_not_come_back_when_it_is_re_checked(box, home,
                                                                       console_factory):
    """The facts stay true after somebody decides to live with them, so software that
    re-checked without a record would re-flag forever."""
    policy(home, "[fitness]\nmin_witnesses = 2\n")
    session = _session(console_factory, box)
    _run("mint --no-witnesses --role buyer", session)
    _run("flags me-buyer,4 --accept", session)

    _run("flags", session)

    assert only(box).naming.alias == "me-buyer"


def test_a_weakness_nobody_accepted_sets_the_flag_again(box, home, console_factory):
    """The other half of the re-set policy. An acceptance covers what was accepted and never
    whatever turns up next — here, the policy itself getting stricter."""
    session = _session(console_factory, box)
    _run("mint --no-witnesses --role buyer", session)
    assert only(box).naming.alias == "me-buyer"

    policy(home, "[fitness]\nmin_witnesses = 5\n")
    _run("flags", session)

    assert only(box).naming.alias == "me-buyer,4"


def test_the_flags_screen_says_which_weakness_the_digit_is_about(box, home, console_factory):
    """A digit that says only "unfit" leaves somebody with nothing to fix."""
    policy(home, "[fitness]\nmin_witnesses = 2\n")
    session = _session(console_factory, box)
    _run("mint --no-witnesses --role buyer", session)

    status, out, _ = _run("flags me-buyer,4", session)

    assert status == 0
    assert "witness" in out.lower()


def test_accepting_when_there_is_nothing_to_accept_says_so(box, console_factory):
    session = _session(console_factory, box)
    _run("mint --no-witnesses --role buyer", session)

    status, out, _ = _run("flags me-buyer --accept", session)

    assert status == 0
    assert "nothing" in out.lower()


def test_the_maintenance_view_calls_an_unfit_entry_work(box, home, console_factory):
    policy(home, "[fitness]\nmin_witnesses = 2\n")
    session = _session(console_factory, box)
    _run("mint --no-witnesses --role buyer", session)

    status, out, _ = _run("flags", session)

    assert status == 0
    assert "accept" in out
