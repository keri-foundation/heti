"""U16: the ceremony over every other act — rotation, departure, issuance, revocation, grant.

The four verbs are the ones `test_multisig.py` already covers for an inception (`@7eqlgph8`):
propose, review, join, assemble, with no lead among them. What this module owns is that
**`review`, `join` and `assemble` serve every kind**, because the library's do — a person hands
`review` a file without knowing what is in it, and that is the design rather than a convenience —
and that the new proposing verbs exist at all:

    multisig rotate <alias> <file>          a rotation, including a departure
    multisig issue <schema> <file>          a credential issued jointly, in a registry of its own
    multisig revoke <said> <file>           a revocation, jointly

Each takes what its single-signer counterpart takes plus the file the proposal is written to,
file last. `rotate` names its target because `rotate <alias>` does; the other two act as the
identifier `use` chose, because `issue` and `revoke` do — and because the refusal a person
arrives from is printed while they are already acting as the group.

There is no registry ceremony. A joint issuance incepts the credential's own registry and blinds
its `issued` state in the one anchor the members sign (`this.i` @8phxpyt7), so nothing has to be
opened before the first credential, and the registry's salt travels in the proposal sealed to
every member's keys. That salt is what lets a member check the blinded update commits to the
credential on screen, which is why `multisig join` refuses a file whose sealed copies it cannot
open or whose update says something else.

**Two screens carry the weight**, and they get golden rows rather than substring checks:

* `multisig review` on a **rotation**, which is where somebody decides whether to hand over
  control of an identifier they already hold. It shows the roster change — who joins, who stays,
  who is leaving — and per leaver whether they signed *this copy*. Tick `7qgq` binds every word
  of it: `consented` is a fact about the bytes in hand and never about the world, a leaver who
  has not signed this copy is never reported as refusing, and nothing anywhere may say
  "departed", "left", "resigned", "agreed" or "consented" over a *gathered* KEL, because a
  finished departure is byte-identical to an ejection there.
* `multisig review` on an **issuance**, which is what a member is asked to put the group's name
  to: what is being attested, and under which schema.

**One lockbox, no witnesses — and that is a measurement, not an assumption.** Measured
2026-08-18: a two-or-three-member group proposed with `--threshold 1` is COMPLETE the moment it
is derived, because the proposer's own signature already meets the threshold and keripy promotes
the inception out of escrow — so every act that needs a live group runs offline here in
milliseconds. If that ever proves an artifact of this build, this bundle moves to the witness
`Pool` that `test_network_commands.py` owns and gets slow; it does not get wrong.

What one lockbox cannot do is produce a *second member's* signature, because keripy keys habs by
prefix and the cached group hab holds a fixed member hab (tick `6vtg`). So the one row that needs
a leaver's own endorsement — a departure whose leaver has signed the copy in hand — lives in
`test_network_commands.py`, with two real lockboxes and real witnesses.
"""

from .conftest import RECOVERY

import asyncio
import re

import pytest
from entviz.terminal import ansi
from entviz.terminal import pill as entviz_pill
from entviz.terminal import whois as entviz_whois
from keri.core import scheming

from heti.anchored import produce
from heti.tui.commands import run_line
from heti.tui.session import Session

from .test_untrusted import HOSTILE, OBEYED

NONE = dict(witnesses=(), toad=0)

MALFORMED = "e.input.format.command.f"
NO_LOCKBOX = "e.state.missing.session.lockbox.f"
NO_FACET = "e.state.missing.session.facet.f"

FORBIDDEN = re.compile(r"\b(departed|resigned|agreed|consent(?:ed|s|ing)?)\b", re.IGNORECASE)
"""What tick `7qgq` forbids everywhere. Swept over the whole suite by `conftest.py`; named here
too because the rows below assert it of screens they render on purpose."""

GATHERED = re.compile(r"\b(left|leaves|leaving|leave|depart\w*)\b", re.IGNORECASE)
"""What may not appear on a screen reading a *gathered key history*, on top of `FORBIDDEN`.

A rotation in a KEL says a member was **removed** and cannot say more: the accepted event is the
same whether the member signed or not, and the signatures that told them apart are not kept. So
`kel`, `status`, `identifiers`, `whois` and `pending` may not use the vocabulary of leaving at
all — while `multisig review`, which reads an artifact with its signatures still attached, may
say "positioned to leave", because that is what the artifact carries.
"""


def _pill(value: str) -> str:
    return ansi(entviz_pill(value), color="none")


def _whois(value: str) -> str:
    return ansi(entviz_whois(value), color="none")


def _run(line, session):
    status = run_line(line, session)
    return status, session.console.out.getvalue(), session.console.err.getvalue()


def _schema(*fields, **words) -> bytes:
    """A credential-shaped schema declaring `fields` as flat strings, in the order given —
    `test_issue.py`'s helper, because the wizard's own behaviour is tested there."""
    return scheming.Schemer(sed={
        "$id": "", "type": "object",
        "properties": {"a": {"type": "object", "properties": {
            name: {"type": "string"} for name in fields
        }}},
    } | words).raw


@pytest.fixture
def box(home, passcode):
    with produce.Lockbox.create(recovery=RECOVERY, path=home, passcode=passcode) as opened:
        yield opened


@pytest.fixture
def parties(box):
    """Four of this lockbox's own identifiers: three members and somebody outside the roster."""
    marta = asyncio.run(box.mint(alias="9-marta-as-founder", **NONE))
    tomas = asyncio.run(box.mint(alias="9-tomas-as-cfo", **NONE))
    carol = asyncio.run(box.mint(alias="9-carol-as-clerk", **NONE))
    outsider = asyncio.run(box.mint(alias="9-outsider", **NONE))
    return marta, tomas, carol, outsider


@pytest.fixture
def session(box, console_factory):
    def _make(active=None, color=False, answers=()):
        made = Session(console=console_factory(color=color, answers=answers))
        made.lockbox = box
        made.active = active
        return made

    return _make


@pytest.fixture
def board(box, parties, session, tmp_path):
    """A COMPLETE three-member multisig, as marta's membership in it, and every member's own
    identifier ready to rotate it.

    `--threshold 1` is what makes this offline: the proposer's signature already meets it, so the
    inception is promoted rather than escrowed, and the group has key state to act from. The
    next threshold is 1 as well, so one member rotating their own identifier exposes enough
    prior-next commitment for the group to rotate at all (`_demand_prior_next`).
    """
    marta = parties[0]
    proposal = tmp_path / "board.cesr"
    assert run_line(
        f"multisig propose 9-the-board {proposal} --member 9-marta-as-founder "
        f"--member 9-tomas-as-cfo --member 9-carol-as-clerk --threshold 1 --next-threshold 1",
        session(marta),
    ) == 0
    assert run_line(f"multisig assemble 9-the-board {proposal}", session(marta)) == 0
    group = box.facet(alias="9-the-board")
    assert group.complete, "the fixture's whole premise: a live group, offline"
    asyncio.run(marta.rotate())
    # Acting for the group is acting through a member's membership (@7z63w6ld): marta proposed,
    # so marta's is the one every row below acts through. The group itself is `.group`.
    return next(m for m in marta.memberships() if m.group.aid == group.aid)


@pytest.fixture
def departure(board, parties, session, tmp_path):
    """A proposed departure: carol leaves, marta and tomas stay with half the weight each.

    Weighted because a departure has to be: the leaver's key goes into the signing list at weight
    0, and weight 0 has no m-of-n form. Not assembled — marta's half does not meet the new
    threshold — which is the state a member reviewing it is actually in.
    """
    path = tmp_path / "departure.cesr"
    assert run_line(
        f"multisig rotate 9-the-board {path} --member 9-marta-as-founder "
        f"--member 9-tomas-as-cfo --threshold 1/2,1/2 --departing 9-carol-as-clerk",
        session(parties[0]),
    ) == 0
    return path


@pytest.fixture
def grade(box):
    return box.learn_schema(raw=_schema("grade", "note", title="Membership"))


@pytest.fixture
def issuance(board, grade, parties, session, tmp_path):
    """A proposed issuance: the group attests a grade about carol."""
    path = tmp_path / "issuance.cesr"
    live = session(board, answers=("gold", "steady", "yes"))
    assert run_line(
        f"multisig issue {grade} {path} --to 9-carol-as-clerk", live,
    ) == 0, live.console.err.getvalue()
    return path


# --- U16.1: the verbs, and the shapes they take ---

def test_multisig_names_every_ceremony_it_has(console_factory):
    status, _, err = _run("multisig sign a b", Session(console=console_factory()))
    assert status == 2
    assert MALFORMED in err
    for ceremony in ("propose", "review", "join", "assemble", "rotate", "issue", "revoke",
                     "grant"):
        assert ceremony in err


@pytest.mark.parametrize("line, shape", [
    ("multisig rotate only", "multisig rotate <alias> <file>"),
    ("multisig rotate a b c", "multisig rotate <alias> <file>"),
    ("multisig issue only", "multisig issue <schema> <file>"),
    ("multisig issue a b c", "multisig issue <schema> <file>"),
    ("multisig revoke only", "multisig revoke <said> <file>"),
    ("multisig revoke a b c", "multisig revoke <said> <file>"),
])
def test_each_new_ceremony_says_the_shape_it_takes(line, shape, console_factory):
    status, _, err = _run(line, Session(console=console_factory()))
    assert status == 2
    assert shape in err


def test_there_is_no_registry_ceremony_any_more(console_factory):
    """`multisig registry create` is retired with the model it served: a joint issuance makes
    its own registry. The word is refused the way any act the ceremony lacks is refused, by
    naming the ones it has."""
    status, _, err = _run("multisig registry create f", Session(console=console_factory()))
    assert status == 2
    assert MALFORMED in err
    assert "issue" in err


@pytest.mark.parametrize("line", [
    "multisig rotate 9-the-board f",
    "multisig issue EAAA f",
    "multisig revoke EAAA f",
])
def test_no_new_ceremony_runs_without_a_lockbox(line, console_factory):
    status, _, err = _run(line, Session(console=console_factory()))
    assert status == 2
    assert NO_LOCKBOX in err


@pytest.mark.parametrize("line", [
    "multisig issue EAAA f",
    "multisig revoke EAAA f",
])
def test_the_capacity_ceremonies_refuse_without_a_capacity(line, parties, session):
    status, _, err = _run(line, session())
    assert status == 2
    assert NO_FACET in err


@pytest.mark.parametrize("line, ceremony", [
    ("multisig issue EAAA f", "issue"),
    ("multisig revoke EAAA f", "revoke"),
])
def test_a_ceremony_refuses_an_identifier_held_alone_and_names_the_verb_that_applies(
    line, ceremony, parties, session,
):
    """The mirror of the refusal a person arrives from. `issue` sends somebody holding a
    multisig to `multisig issue`; this sends somebody holding an identifier alone back, because
    there is nobody to circulate a proposal to."""
    status, _, err = _run(line, session(parties[0]))
    assert status == 2
    assert "e.state.conflict.facet.solo.f" in err
    assert f"`{ceremony}`" in err


def test_rotate_refuses_an_identifier_held_alone(parties, session, tmp_path):
    status, _, err = _run(
        f"multisig rotate 9-marta-as-founder {tmp_path / 'r'}", session(parties[0]),
    )
    assert status == 2
    assert "e.state.conflict.facet.solo.f" in err
    assert "`rotate`" in err


def test_every_new_verb_is_offered_and_documented():
    from heti.tui.commands import _SURFACE, completions, help_text

    offered = completions()["multisig"]
    for act in ("rotate", "issue", "revoke"):
        assert act in offered
    assert "registry" not in offered, "nothing completes to a ceremony that is gone"
    shapes = [usage for usage, _ in _SURFACE]
    for shape in ("multisig rotate <alias> <file>", "multisig issue <schema> <file>",
                  "multisig revoke <said> <file>"):
        assert any(usage.startswith(shape) for usage in shapes), shape
        assert shape in help_text()


# --- U16.2: rotate — judged before anything is derived ---

def test_a_departure_without_weights_is_refused_here_rather_than_by_a_typeerror(
    board, parties, session, tmp_path,
):
    """The library answers this with a `TypeError`, which is right for a programmer and would
    leave through no error door at all — it is not a `BakoboError`, so the REPL would show a
    traceback. `_whole`'s precedent: judge it on the line."""
    target = tmp_path / "r.cesr"
    status, _, err = _run(
        f"multisig rotate 9-the-board {target} --member 9-marta-as-founder --threshold 2 "
        f"--departing 9-carol-as-clerk",
        session(parties[0]),
    )
    assert status == 2
    assert MALFORMED in err
    assert "weight" in err
    assert not target.exists()


def test_departing_somebody_who_is_not_a_member_is_refused_by_name(board, parties, session,
                                                                   tmp_path):
    status, _, err = _run(
        f"multisig rotate 9-the-board {tmp_path / 'r'} --member 9-marta-as-founder "
        f"--threshold '[\"1\"]' --departing 9-outsider",
        session(parties[0]),
    )
    assert status == 2
    assert "e.input.format.member.leaver.f" in err


def test_naming_one_member_as_both_staying_and_leaving_is_refused_by_name(board, parties,
                                                                          session, tmp_path):
    status, _, err = _run(
        f"multisig rotate 9-the-board {tmp_path / 'r'} --member 9-marta-as-founder "
        f"--member 9-carol-as-clerk --threshold 1/2,1/2 --departing 9-carol-as-clerk",
        session(parties[0]),
    )
    assert status == 2
    assert "e.input.format.member.leaving.f" in err


def test_a_rotation_leaving_nobody_with_rotation_authority_is_refused_by_name(board, parties,
                                                                              session,
                                                                              tmp_path):
    status, _, err = _run(
        f"multisig rotate 9-the-board {tmp_path / 'r'} --threshold '[\"1\"]' "
        f"--departing 9-marta-as-founder --departing 9-tomas-as-cfo "
        f"--departing 9-carol-as-clerk",
        session(parties[0]),
    )
    assert status == 2
    assert "e.input.range.roster.f" in err


def test_a_rotation_whose_members_have_not_rotated_is_refused_by_name(box, parties, session,
                                                                      tmp_path):
    """A group's new keys are its members' CURRENT keys and its commitment is over their NEXT
    ones, so until enough members rotate their own identifiers the group cannot rotate at all.
    keripy accepts this silently and escrows it forever, which is why heti refuses it."""
    marta = parties[0]
    proposal = tmp_path / "unrotated.cesr"
    assert run_line(
        f"multisig propose 9-the-firm {proposal} --member 9-marta-as-founder "
        f"--member 9-tomas-as-cfo --threshold 1 --next-threshold 2", session(marta),
    ) == 0
    assert run_line(f"multisig assemble 9-the-firm {proposal}", session(marta)) == 0

    status, _, err = _run(
        f"multisig rotate 9-the-firm {tmp_path / 'r'}", session(marta),
    )

    assert status == 2
    assert "e.state.pending.member-keys.r" in err


def test_rotate_will_not_write_over_a_file_and_derives_nothing_when_it_will_not(
    board, parties, session, tmp_path,
):
    target = tmp_path / "taken.cesr"
    target.write_bytes(b"somebody's ceremony")
    before = board.group.key_state.sn

    status, _, err = _run(
        f"multisig rotate 9-the-board {target}", session(parties[0]),
    )

    assert status == 2
    assert "e.state.conflict.file.f" in err
    assert target.read_bytes() == b"somebody's ceremony"
    assert board.group.key_state.sn == before, "nothing was derived"


def test_rotate_writes_over_when_told_to(board, parties, session, tmp_path):
    target = tmp_path / "taken.cesr"
    target.write_bytes(b"stale")
    status, _, err = _run(
        f"multisig rotate 9-the-board {target} --force", session(parties[0]),
    )
    assert (status, err) == (0, "")
    assert target.read_bytes() != b"stale"


def test_rotate_echoes_the_capacity_and_says_what_to_send(board, parties, session, tmp_path):
    target = tmp_path / "rotation.cesr"
    status, out, err = _run(f"multisig rotate 9-the-board {target}", session(parties[0]))

    assert (status, err) == (0, "")
    assert out.startswith("Acting as 9-the-board.\n")
    assert f"Wrote {len(target.read_bytes())} bytes to {target}.\n" in out
    assert "Send that file to every other member." in out
    assert "`multisig assemble 9-the-board <rotation-file> <signature-file>...`" in out


# --- U16.3: the rotation review screen, which is where control is handed over ---

def test_review_of_a_departure_renders_the_whole_roster_change(box, board, parties, departure,
                                                               session, assert_plain_parity):
    """The screen this tranche exists for, whole. Who stays, who is leaving, and — per leaver —
    whether they have signed THIS COPY, with what that does and does not mean spelled out
    (tick `7qgq`, `@9m5urzxh`). The members are in the order the artifact carries and are never
    sorted: the same members in another order are another event.
    """
    marta, tomas, carol, _ = parties
    names = {marta.aid: "9-marta-as-founder", tomas.aid: "9-tomas-as-cfo",
             carol.aid: "9-carol-as-clerk"}
    # The member this lockbox speaks for is the group's own member hab, which is marta's:
    # whichever handle a caller passes, the acting member is resolved from the group.
    standing = {marta.aid: "you",
                tomas.aid: "another identifier of yours",
                carol.aid: "another identifier of yours"}
    weights = {marta.aid: "1/2", tomas.aid: "1/2", carol.aid: "0"}
    change = {marta.aid: "stays", tomas.aid: "stays", carol.aid: "leaving"}
    ordered = sorted(names)
    prior = board.group.key_state.said

    def render(color):
        live = session(board, color=color)
        assert run_line(f"multisig review {departure}", live) == 0, \
            live.console.err.getvalue()
        return live.console.out.getvalue()

    plain = assert_plain_parity(render)
    width = max(len(names[aid]) for aid in ordered)
    drawn = max(entviz_pill(aid).width for aid in ordered)
    weight_width = max(len(weights[aid]) for aid in ordered)
    standing_width = max(len(standing[aid]) for aid in ordered)
    moved_width = len("keys unchanged")
    rows = "".join(
        f"  {at + 1}.  {names[aid].ljust(width)}  "
        f"{_pill(aid)}{' ' * (drawn - entviz_pill(aid).width)}  "
        f"{weights[aid].ljust(weight_width)}  {standing[aid].ljust(standing_width)}  "
        f"{'keys unchanged'.ljust(moved_width)}  {change[aid]}\n"
        for at, aid in enumerate(ordered)
    )
    assert plain == (
        f"A multisig rotation, proposed by 9-marta-as-founder  {_pill(marta.aid)}.\n"
        "It changes who holds 9-the-board and what it takes to act as it. Reading this "
        "commits you to nothing; joining is what signs.\n"
        "\n"
        "The identifier this rotation changes:\n"
        f"{_whois(board.group.aid)}\n"
        "\n"
        f"It is key event 1 in that identifier's key history, and it follows the event "
        f"{prior}.\n"
        "\n"
        "Its members after this rotation, in the order this event fixes — the same members in "
        "another order are another event:\n"
        f"{rows}"
        "\n"
        "Signing anything it does takes members whose weights add to at least 1, as the table "
        "gives them.\n"
        "Rotating its keys again takes weights adding to at least 1 among the 2 members who "
        "keep rotation authority.\n"
        "\n"
        "Positioned to leave: 9-carol-as-clerk. This event carries their key at weight 0, "
        "which exposes the commitment they made on the way in and leaves them no say "
        "afterwards.\n"
        "9-carol-as-clerk has not signed this copy.\n"
        "What that does and does not mean: heti can tell you what these bytes carry, and "
        "nothing else. A copy they signed may not have reached you yet, and heti has no way to "
        "learn that anybody refused — so this is never a report that they said no. If the "
        "remaining weights meet the threshold this event can be assembled whether or not they "
        "ever sign, and once it is in the key history nobody can tell the two apart.\n"
        "\n"
        "No witnesses are added or dropped, so the machines that receipt its events stay as "
        "they were.\n"
        f"Joining signs this rotation as 9-the-board and commits you to the members and "
        f"thresholds above. Run `multisig join {departure} <out-file>` when they are what you "
        f"expect.\n"
    )


def test_a_leaver_who_signed_the_copy_in_hand_is_said_so_and_no_further(box, board, parties,
                                                                        session, tmp_path):
    """The other side of `consented`, and the one that must not overclaim. A member proposing
    their OWN departure signs the copy they wrote, so this copy carries the one fact heti can
    have — and the screen says it does not survive assembly, because in the key history the
    event is the same whether they signed or not (tick `7qgq`)."""
    marta = parties[0]
    path = tmp_path / "my-own-departure.cesr"
    assert run_line(
        f"multisig rotate 9-the-board {path} --member 9-tomas-as-cfo "
        f"--member 9-carol-as-clerk --threshold 1/2,1/2 --departing 9-marta-as-founder",
        session(marta),
    ) == 0

    status, out, err = _run(f"multisig review {path}", session(board))

    assert (status, err) == (0, "")
    assert out.splitlines()[1] == (
        "It hands your own place in 9-the-board over: you are the member it positions to "
        "leave. Joining is what puts your signature on this copy, and that signature is the "
        "only record heti keeps of your part in it."
    )
    assert "9-marta-as-founder has signed this copy." in out
    assert ("That is what these bytes carry, and it does not survive assembly: once this "
            "rotation is in the key history the event is the same whether they signed or "
            "not.") in out
    assert FORBIDDEN.search(out) is None


def test_the_rotation_screen_says_nothing_that_would_invent_consent(board, departure, session):
    """Tick `7qgq` as a row of its own, on the screen where the temptation lives: the artifact
    may be described as *positioning* somebody to leave, because that is what it carries, and
    nothing may claim they agreed to it."""
    live = session(board)
    assert run_line(f"multisig review {departure}", live) == 0
    out = live.console.out.getvalue()

    assert FORBIDDEN.search(out) is None
    assert "Positioned to leave: 9-carol-as-clerk." in out
    assert "has not signed this copy" in out
    assert "never a report that they said no" in out


def test_a_reader_the_rotation_does_not_name_is_told_there_is_nothing_here_to_sign(
    box, board, parties, session, tmp_path, passcode,
):
    """A stranger's reading. The screen cannot tell "you were removed" from "you were never in
    it" out of a lockbox that holds no roster in force, so it says the one thing it knows —
    the inception screen's own sentence, unchanged. (The ejection wording, which needs the
    roster in force, is exercised where a received artifact exists: `test_network_commands.py`.)
    """
    marta = parties[0]
    path = tmp_path / "rotation.cesr"
    assert run_line(f"multisig rotate 9-the-board {path}", session(marta)) == 0

    with produce.Lockbox.create(recovery=RECOVERY, path=str(tmp_path / "stranger"), passcode=passcode) as elsewhere:
        theirs = asyncio.run(elsewhere.mint(alias="9-somebody-else", **NONE))
        outside = Session(console=session().console)
        outside.lockbox, outside.active = elsewhere, theirs
        status, out, err = _run(f"multisig review {path}", outside)

    assert (status, err) == (0, "")
    assert out.endswith(
        "You are not among its members, so there is nothing here for you to sign. Whoever "
        "sent it either meant somebody else or built the wrong list of members.\n"
    )
    assert "Run `multisig join" not in out


def test_a_rotation_that_adds_a_member_says_which_one_is_new(box, board, parties, session,
                                                             tmp_path):
    marta, _, _, outsider = parties
    path = tmp_path / "wider.cesr"
    assert run_line(
        f"multisig rotate 9-the-board {path} --member 9-marta-as-founder "
        f"--member 9-tomas-as-cfo --member 9-carol-as-clerk --member 9-outsider "
        f"--threshold 2", session(marta),
    ) == 0

    status, out, err = _run(f"multisig review {path}", session(board))

    assert (status, err) == (0, "")
    rows = [line for line in out.splitlines() if line.startswith(("  1.", "  2.", "  3.", "  4."))]
    assert sum(row.endswith("  joining") for row in rows) == 1
    assert sum(row.endswith("  stays") for row in rows) == 3
    assert [row for row in rows if row.endswith("  joining")][0].startswith("  ")
    assert "9-outsider" in [row for row in rows if row.endswith("  joining")][0]


def test_a_lockbox_that_does_not_hold_the_group_says_it_cannot_say_who_is_new(
    box, board, parties, session, tmp_path, passcode,
):
    """"Cannot tell" said honestly rather than rendered as "no" (`@9m5urzxh`): which members are
    new is a question about the roster in force, and an outsider holds no roster to compare."""
    marta = parties[0]
    path = tmp_path / "rotation.cesr"
    assert run_line(f"multisig rotate 9-the-board {path}", session(marta)) == 0

    with produce.Lockbox.create(recovery=RECOVERY, path=str(tmp_path / "stranger"), passcode=passcode) as elsewhere:
        theirs = asyncio.run(elsewhere.mint(alias="9-somebody-else", **NONE))
        outside = Session(console=session().console)
        outside.lockbox, outside.active = elsewhere, theirs
        status, out, err = _run(f"multisig review {path}", outside)

    assert (status, err) == (0, "")
    assert ("This lockbox does not hold this identifier, so I cannot say which of these "
            "members are new.") in out
    assert "stays" not in out and "joining" not in out


def test_a_hostile_member_alias_reaches_the_rotation_screen_as_text(box, board, parties,
                                                                    departure, session):
    parties[2].rename(alias=HOSTILE)
    status, out, err = _run(f"multisig review {departure}", session(board))

    assert (status, err) == (0, "")
    assert not any(character in out for character in OBEYED)
    rows = [line for line in out.splitlines() if line.startswith(("  1.", "  2.", "  3."))]
    assert len(rows) == 3, "a member is one row, whatever its alias says"


# --- U16.4: a group that cannot act yet ---

def test_an_issuance_cannot_be_proposed_before_the_group_can_act(box, parties, session, grade,
                                                                 tmp_path):
    """A group still collecting its inception signatures has no key history to anchor into, so
    the credential's registry has nowhere to be incepted."""
    marta, tomas, _, _ = parties
    proposal = tmp_path / "pending.cesr"
    assert run_line(
        f"multisig propose 9-the-pending {proposal} --member 9-marta-as-founder "
        f"--member 9-tomas-as-cfo --threshold 2", session(marta),
    ) == 0
    group = box.facet(alias="9-the-pending")
    pending = next(m for m in marta.memberships() if m.group.aid == group.aid)
    live = session(pending, answers=("gold", "steady", "yes"))

    status, _, err = _run(f"multisig issue {grade} {tmp_path / 'i'}", live)

    assert status == 2
    assert "e.state.pending.signatures.r" in err
    assert not (tmp_path / "i").exists()


# --- U16.5: the issuance screen, which is what the group's name goes on ---

def test_issue_asks_for_each_field_and_shows_what_is_about_to_be_proposed(board, grade,
                                                                          session, tmp_path):
    target = tmp_path / "issuance.cesr"
    live = session(board, answers=("gold", "steady", "yes"))

    status, out, err = _run(f"multisig issue {grade} {target} --to 9-carol-as-clerk", live)

    assert (status, err) == (0, "")
    assert "About to propose issuing under Membership, as 9-the-board:" in out
    assert "grade: gold" in out
    assert "A multisig issuance" in out
    assert f"Wrote {len(target.read_bytes())} bytes to {target}.\n" in out


def test_answering_nothing_at_the_review_proposes_nothing_and_writes_nothing(board, grade,
                                                                             session, tmp_path):
    target = tmp_path / "abandoned.cesr"
    live = session(board, answers=("gold", "steady", ""))

    status, out, err = _run(f"multisig issue {grade} {target} --to 9-carol-as-clerk", live)

    assert (status, err) == (0, "")
    assert "Nothing was proposed, and nothing was written down." in out
    assert not target.exists()


def test_review_of_an_issuance_shows_what_is_attested_and_under_which_schema(
    box, board, parties, issuance, grade, session, assert_plain_parity,
):
    """What a member is being asked to put the group's name to. The credential's own SAID, the
    schema it is under, who it is about, the registry it would open, and every field it states —
    because a member who cannot see the claim cannot judge it."""
    carol = parties[2]
    regid = board.review(proposal=issuance.read_bytes()).regid

    def render(color):
        live = session(board, color=color)
        assert run_line(f"multisig review {issuance}", live) == 0, live.console.err.getvalue()
        return live.console.out.getvalue()

    plain = assert_plain_parity(render)
    # Proposed by the MEMBER, exactly as a rotation is: even a TEL act's envelope is sent as
    # the member hab inside the group, so this is the same name in the same place on every
    # screen of the ceremony.
    assert plain.startswith(
        f"A multisig issuance, proposed by 9-marta-as-founder  {_pill(parties[0].aid)}.\n"
        "Signing it puts 9-the-board's name to the credential below — jointly, so it is your "
        "word as much as theirs. Reading this commits you to nothing; joining is what signs.\n"
        "\n"
        "The credential this would issue:\n"
    )
    assert "Under Membership — the schema this lockbox holds" in plain
    # The registry is the credential's own and opens with it, so nobody has named it: it is
    # shown by its identifier, whole, and then its pill, rather than by an invented name. It is
    # already held here because a threshold of one let the anchor land as it was derived.
    assert (f"Issued by 9-the-board  {_pill(board.group.aid)}, in its registry "
            f"{regid}  {_pill(regid)}.") in plain
    assert f"Issued to 9-carol-as-clerk  {_pill(carol.aid)}." in plain
    assert "What it says:\n  grade: gold\n  note: steady\n" in plain
    assert ("What you would actually sign is key event 1 in 9-the-board's key history: an "
            "entry that seals this credential and the registry entry recording it.") in plain


def test_an_issuance_under_a_schema_this_lockbox_does_not_hold_says_so_loudly(
    box, board, grade, issuance, session, tmp_path, passcode,
):
    """A member signing under a schema they cannot read cannot check the credential at all, so
    the screen says that rather than rendering a title it does not have."""
    with produce.Lockbox.create(recovery=RECOVERY, path=str(tmp_path / "unlearned"), passcode=passcode) as other:
        theirs = asyncio.run(other.mint(alias="9-somebody-else", **NONE))
        outside = Session(console=session().console)
        outside.lockbox, outside.active = other, theirs
        status, out, err = _run(f"multisig review {issuance}", outside)

    assert (status, err) == (0, "")
    assert "Under a schema this lockbox does not hold" in out
    assert "cannot show you what it requires" in out


def test_a_hostile_attribute_value_reaches_the_issuance_screen_capped_and_inert(
    box, board, session, tmp_path,
):
    """An attribute value is the first place in heti where a counterparty writes prose another
    person reads in order to decide something. The cap is asserted rather than assumed: `safe`
    applies one, and a screen that stopped reading values through it would show a value long
    enough to push the rest of the credential off the terminal."""
    from heti.tui.safe import FIELD_CAP

    schema = box.learn_schema(raw=_schema("note", title="Notes"))
    target = tmp_path / "hostile.cesr"
    shouted = HOSTILE + "A" * (FIELD_CAP * 2)
    live = session(board, answers=(shouted, "yes"))
    assert run_line(f"multisig issue {schema} {target}", live) == 0, \
        live.console.err.getvalue()

    status, out, err = _run(f"multisig review {target}", session(board))

    assert (status, err) == (0, "")
    assert not any(character in out for character in OBEYED)
    stated = [line for line in out.splitlines() if line.startswith("  note: ")][0]
    assert len(stated) <= FIELD_CAP + len("  note: ") + 60, stated
    assert "more characters, not shown" in stated


# --- U16.6: the revocation ceremony ---

def test_review_of_a_revocation_names_the_credential_and_claims_nothing_about_it(
    box, board, grade, issuance, session, tmp_path,
):
    assert run_line(f"multisig assemble 9-the-board {issuance}", session(board)) == 0
    said = board.review(proposal=issuance.read_bytes()).said_acdc
    target = tmp_path / "revocation.cesr"
    assert run_line(f"multisig revoke {said} {target}", session(board)) == 0

    status, out, err = _run(f"multisig review {target}", session(board))

    assert (status, err) == (0, "")
    assert "A multisig revocation, proposed by" in out
    assert said in out
    assert "says nothing about why" in out
    assert "The holder is not told by this" in out


def test_revoking_a_credential_the_group_never_issued_is_refused_by_name(
    board, session, tmp_path,
):
    """The registry is found through the group's own copy of the credential, so a SAID the group
    keeps nothing under has no registry to revoke in, and is refused as never issued."""
    status, _, err = _run(
        f"multisig revoke EBelQskn5B8W5CF6NeuDnyETFUCPcB4pHCL31SChQh9Z {tmp_path / 'r'}",
        session(board),
    )
    assert status == 2
    assert "e.state.missing.credential.f" in err


# --- U16.7: join and assemble, over every kind ---

@pytest.mark.parametrize("kind, expected", [
    ("departure", "you signed this rotation"),
    ("issuance", "you signed this issuance"),
])
def test_join_says_what_kind_of_act_the_signature_went_on(kind, expected, request, board,
                                                          session, tmp_path):
    source = request.getfixturevalue(kind)
    target = tmp_path / f"{kind}-join.cesr"

    status, out, err = _run(f"multisig join {source} {target}", session(board))

    assert (status, err) == (0, ""), err
    assert expected in out.lower()
    assert target.exists()


def _proposed_with(monkeypatch, board, grade, path, *, sealing):
    """An issuance proposal whose sealed salts were made by ``sealing`` instead of honestly.

    The two rows below need a file a dishonest or mistaken proposer composed, and one lockbox
    cannot make one through the verbs. So the proposal is built by the library with two things
    swapped for the moment it is built: the salts it seals, and the proposer keeping its own copy
    of the salt. Without the second, every member in this lockbox would read the proposer's
    copy and never look at what the file carries — which is exactly what a member in a lockbox
    of their own does.
    """
    from heti.anchored.produce import blinding, grouping

    honest = grouping._sealed_to_members
    with monkeypatch.context() as patched:
        patched.setattr(grouping, "_sealed_to_members",
                        lambda lockbox, gid, salt: sealing(honest, lockbox, gid, salt))
        patched.setattr(blinding, "keep", lambda **_: None)
        path.write_bytes(board.propose_issuance(schema=grade, attributes={"grade": "gold"}))
    return path


def test_join_refuses_a_proposal_whose_salt_it_cannot_open(monkeypatch, board, grade, parties,
                                                           session, tmp_path):
    """The salt travels sealed to every member's keys, and it is what lets a member check the
    blinded update against the credential on screen. A file whose sealed copies none of this
    member's keys open is one nobody here can check, so `join` signs nothing and says why in the
    person's register."""
    outsider = parties[3]
    path = _proposed_with(
        monkeypatch, board, grade, tmp_path / "unopenable.cesr",
        sealing=lambda honest, lockbox, gid, salt: _sealed_to(outsider, salt),
    )
    target = tmp_path / "unopenable-join.cesr"

    status, out, err = _run(f"multisig join {path} {target}", session(board))

    assert status == 2
    assert "e.state.missing.salt.sealed.f" in err
    assert "none of the copies opens with yours" in err
    assert not target.exists()


def test_join_refuses_a_proposal_whose_update_commits_to_something_else(
    monkeypatch, board, grade, session, tmp_path,
):
    """Sealed honestly to the members, but a different salt from the one the update was blinded
    with — so the salt opens, and reproducing the update from it for this credential and
    `issued` does not give the update the file carries. Signing would put the group's name to a
    record the screen never showed."""
    from heti.anchored.produce import blinding

    path = _proposed_with(
        monkeypatch, board, grade, tmp_path / "misblinded.cesr",
        sealing=lambda honest, lockbox, gid, salt: honest(lockbox, gid, blinding.mint()),
    )
    target = tmp_path / "misblinded-join.cesr"

    status, out, err = _run(f"multisig join {path} {target}", session(board))

    assert status == 2
    assert "e.state.conflict.blind.proposal.f" in err
    assert "says one thing and commits to another" in err
    assert not any(character in err for character in OBEYED)
    assert not target.exists()


def _sealed_to(facet, salt):
    """``salt`` sealed to ``facet``'s current keys and nobody else's."""
    from heti.anchored.produce import blinding

    return blinding.sealed(keys=facet.key_state.keys, salt=salt)


def test_assemble_reports_a_rotation_that_is_still_short_of_signatures(board, departure,
                                                                       session):
    status, out, err = _run(f"multisig assemble 9-the-board {departure}", session(board))

    assert (status, err) == (0, "")
    assert "9-the-board has not changed its keys yet" in out
    rows = [line for line in out.splitlines() if line.startswith(("  1.", "  2.", "  3."))]
    assert len(rows) == 3
    assert sum(row.endswith("  signed") for row in rows) == 1


def test_assemble_moves_the_key_history_when_the_signatures_meet_the_threshold(
    box, board, parties, session, tmp_path,
):
    """A departure that the survivors alone can carry: marta holds all the signing weight and
    tomas keeps rotation authority with none, which is a shape only weights can express."""
    marta = parties[0]
    path = tmp_path / "landing.cesr"
    assert run_line(
        f"multisig rotate 9-the-board {path} --member 9-marta-as-founder "
        f"--member 9-tomas-as-cfo --threshold 1,0 --departing 9-carol-as-clerk",
        session(marta),
    ) == 0

    status, out, err = _run(f"multisig assemble 9-the-board {path}", session(board))

    assert (status, err) == (0, "")
    assert "9-the-board has moved to key event 1" in out
    assert box.facet(alias="9-the-board").key_state.sn == 1
    assert FORBIDDEN.search(out) is None
    assert "removed" in out


def test_no_screen_over_a_gathered_key_history_speaks_of_leaving(box, board, parties, session,
                                                                  tmp_path):
    """Tick `7qgq`'s hard edge. Once a departure is IN the key history it is byte-identical to
    an ejection, and the signatures that told them apart are gone — so every screen that reads
    the history back may say a member was removed and nothing more. This is the positive test
    for a negative clause: it fails if any of them ever learns the vocabulary of leaving."""
    marta = parties[0]
    path = tmp_path / "landed.cesr"
    assert run_line(
        f"multisig rotate 9-the-board {path} --member 9-marta-as-founder "
        f"--member 9-tomas-as-cfo --threshold 1,0 --departing 9-carol-as-clerk",
        session(marta),
    ) == 0
    assert run_line(f"multisig assemble 9-the-board {path}", session(board)) == 0

    seen = ""
    for line in ("kel 9-the-board", "kel 9-the-board --full", "status 9-the-board",
                 "identifiers", "whois 9-the-board", "pending", "contacts"):
        live = session(board)
        run_line(line, live)
        seen += live.console.out.getvalue() + live.console.err.getvalue()

    assert FORBIDDEN.search(seen) is None
    found = GATHERED.search(seen)
    assert found is None, f"a screen over a gathered key history said {found and found.group(0)!r}"


def test_assembling_an_issuance_opens_the_credentials_own_registry(board, grade, issuance,
                                                                   session):
    """The registry arrives with the credential, and it is the one the proposal named — the
    group owns exactly that registry afterwards, made by the issuance and by nothing before it."""
    regid = board.review(proposal=issuance.read_bytes()).regid

    assert run_line(f"multisig assemble 9-the-board {issuance}", session(board)) == 0
    status, out, err = _run("registries", session(board))

    assert (status, err) == (0, "")
    assert [registry.regid for registry in board.registries()] == [regid]
    assert regid in out


def test_assemble_of_an_issuance_shows_the_credential_and_says_where_it_is_kept(board, grade,
                                                                                issuance, session):
    """The credential is rendered from the artifact and the screen names where the copy went.

    Which identifier holds it is the one thing a person cannot see from where they stand, because
    it is the GROUP rather than whoever they are acting as (@8qjtuw68) — so the screen says it
    rather than pointing at a listing and leaving them to find out it is empty here."""
    status, out, err = _run(f"multisig assemble 9-the-board {issuance}", session(board))

    assert (status, err) == (0, "")
    assert "9-the-board issued a credential jointly" in out
    assert "grade: gold" in out
    assert "It is kept under 9-the-board" in out
    assert "`multisig grant`" in out, "and how it reaches the party it is about"
    (kept,) = board.credentials(role=produce.ISSUED)
    assert kept.said == board.review(proposal=issuance.read_bytes()).said_acdc


def test_assemble_says_plainly_when_the_name_it_was_given_had_nothing_to_name(board, grade,
                                                                              issuance, session):
    """The wart `multisig assemble <alias>` carries: a person is not meant to know the kind
    before handing the file over, so the argument's MEANING depends on the kind, and for an
    issuance there is nothing for it to name. Said out loud rather than silently ignored."""
    status, out, err = _run(f"multisig assemble 9-anything {issuance}", session(board))

    assert (status, err) == (0, "")
    assert ("The name you gave is not used for this kind of act: an issuance is recorded in "
            "the registry it names, so there was nothing here to name.") in out


# --- U16.8: the two crashes this tranche is the right place to fix ---

def test_rotate_on_a_multisig_names_the_ceremony_instead_of_crashing(board, parties, session):
    """Measured 2026-08-18: `rotate <multisig-alias>` reached keripy and raised
    `AttributeError: 'NoneType' object has no attribute 'nxt'` — an uncaught traceback out of a
    REPL, from typing the obvious thing."""
    status, _, err = _run("rotate 9-the-board", session(parties[0]))

    assert status == 2
    assert "e.state.conflict.facet.multisig.f" in err
    assert "`multisig rotate 9-the-board <file>`" in err


def test_abandon_on_a_multisig_refuses_rather_than_crashing(board, parties, session):
    """The same shape of crash — `TypeError: BaseHab.rotate() got an unexpected keyword argument
    'ncount'` — and no ceremony to relocate it to: abandoning a multisig jointly is unbuilt, so
    this refuses in the shape `grant` already uses for signing as a group (tick `2qbd`)."""
    live = session(parties[0], answers=("abandoned",))
    status, _, err = _run("abandon 9-the-board", live)

    assert status == 2
    assert "e.feature.unsupported.multisig.sign.f" in err


# --- U16.9: what waits, and the register the screens speak ---

def test_a_rotation_in_flight_reads_as_words_in_the_queue(board, departure, session):
    status, out, err = _run("pending", session(board))

    assert (status, err) == (0, "")
    assert "multisig-rotation" not in out, "the library's word, not the person's"
    assert "its members' signatures on a key change" in out


def test_no_new_screen_speaks_the_theory_register(box, board, grade, issuance, departure,
                                                  session):
    seen = ""
    for line in (f"multisig review {departure}", f"multisig review {issuance}",
                 f"multisig assemble 9-the-board {issuance}"):
        live = session(board)
        run_line(line, live)
        seen += live.console.out.getvalue() + live.console.err.getvalue()

    assert not re.search(r"facet", seen, re.IGNORECASE)
    assert not re.search(r"\bAIDs?\b", seen)
    assert "multisig" in seen
    for euphemism in ("jointly controlled", "shared identifier", "group identifier"):
        assert euphemism not in seen.lower(), "@2u7yextt: the screens say multisig, in that word"


# --- U16.10: the branches only a file somebody else composed can reach ---

def test_an_issuance_that_dates_itself_says_so_and_attributes_it(box, board, session, tmp_path):
    """A credential may state its own issuance time, and the screen attributes it to the
    credential rather than asserting it. Built through the library, because the wizard never
    asks for an envelope field — this is the shape a file from another tool arrives in, which
    is the case `multisig review` exists to render honestly."""
    schema = box.learn_schema(raw=_schema("grade", title="Dated"))
    path = tmp_path / "dated.cesr"
    path.write_bytes(board.propose_issuance(
        schema=schema, attributes={"grade": "gold", "dt": "2026-08-18T00:00:00.000000+00:00"},
    ))

    status, out, err = _run(f"multisig review {path}", session(board))

    assert (status, err) == (0, "")
    assert "Issued at 2026-08-18T00:00:00.000000+00:00, by its own account." in out


def test_an_issuance_that_states_nothing_says_that_rather_than_showing_an_empty_list(
    box, board, session, tmp_path,
):
    """A credential whose attribute block carries no claim at all. The screen says so, because
    a heading with nothing under it reads as a rendering that failed."""
    schema = box.learn_schema(raw=_schema(title="Bare"))
    path = tmp_path / "bare.cesr"
    path.write_bytes(board.propose_issuance(schema=schema, attributes={}))

    status, out, err = _run(f"multisig review {path}", session(board))

    assert (status, err) == (0, "")
    assert "It states no attributes of its own." in out
    assert "What it says:" not in out


def test_issuing_under_a_schema_this_lockbox_has_only_been_pointed_at_is_refused(box, board,
                                                                                session,
                                                                                tmp_path):
    """Pointed at is not held: nothing here can say what issuing would ask for, let alone check
    what was answered — the same refusal single-signer `issue` makes."""
    said = "EBelQskn5B8W5CF6NeuDnyETFUCPcB4pHCL31SChQh9Z"
    box.note_schema(said=said, oobi=f"http://host:7723/oobi/{said}")

    status, _, err = _run(f"multisig issue {said} {tmp_path / 'x'}", session(board))

    assert status == 2
    assert "e.state.missing.schema.f" in err


def test_a_rotation_with_nobody_leaving_reports_only_that_it_landed(box, board, parties,
                                                                    session, tmp_path):
    """The other half of the assembled-rotation screen: an ordinary key change, where there is
    no leaver and therefore nothing to say about consent at all."""
    path = tmp_path / "plain.cesr"
    assert run_line(f"multisig rotate 9-the-board {path}", session(parties[0])) == 0

    status, out, err = _run(f"multisig assemble 9-the-board {path}", session(board))

    assert (status, err) == (0, "")
    assert "9-the-board has moved to key event 1" in out
    assert "removed" not in out
    assert FORBIDDEN.search(out) is None


# --- U16.6: the grant, whose product leaves the group ---


@pytest.fixture
def issued(board, grade, issuance, session):
    """A credential the group has actually issued, so there is something to hand over.

    The proposal fixture stops one step short on purpose — most rows want the artifact rather than
    the act — but a grant conveys what is RETAINED, so this one has to finish the ceremony.
    """
    assert run_line(f"multisig assemble 9-the-board {issuance}", session(board)) == 0
    (kept,) = board.credentials(role=produce.ISSUED)
    return kept.said


def test_grant_writes_a_proposal_and_says_who_it_would_go_to(board, issued, session, tmp_path):
    """The proposing verb, shaped like its single-signer counterpart plus the file.

    `grant <said> --to <alias> <file>` is what a person types alone; this takes the same words and
    writes a proposal instead of a grant, because the group's endorsement has to be collected
    before anybody can act on it.
    """
    path = tmp_path / "handover.cesr"

    status, out, err = _run(
        f"multisig grant {issued} --to 9-carol-as-clerk {path}", session(board),
    )

    assert (status, err) == (0, "")
    assert path.exists()
    assert "9-carol-as-clerk" in out
    assert "multisig join" in out, "the next person's command is named"


def test_review_of_a_grant_shows_the_credential_and_who_would_receive_it(board, issued, session,
                                                                        tmp_path):
    """The consent surface for a grant: what is being handed over, and to whom.

    A member endorsing this is not attesting the credential — that already happened — but putting
    the group's name to letting a particular party hold it. Both halves have to be on the screen,
    because the recipient is the whole of what is new.
    """
    path = tmp_path / "handover.cesr"
    assert run_line(f"multisig grant {issued} --to 9-carol-as-clerk {path}",
                    session(board)) == 0

    status, out, err = _run(f"multisig review {path}", session(board))

    assert (status, err) == (0, "")
    assert "grade: gold" in out, "what the credential says"
    assert "9-carol-as-clerk" in out, "and who would end up holding it"
    assert "multisig join" in out


def test_assemble_of_a_grant_writes_the_artifact_the_other_party_needs(board, issued, session,
                                                                      tmp_path):
    """The one ceremony whose output leaves the group, so the one that needs somewhere to put it.

    `--out` is meaningless for the other four kinds, which land in this lockbox's own store — a
    grant lands nowhere at all until somebody sends it, so the screen's job is to say the file is
    ready and that heti will not move it.
    """
    path, out_path = tmp_path / "handover.cesr", tmp_path / "for-carol.cesr"
    assert run_line(f"multisig grant {issued} --to 9-carol-as-clerk {path}",
                    session(board)) == 0

    status, out, err = _run(
        f"multisig assemble 9-anything {path} --out {out_path}", session(board),
    )

    assert (status, err) == (0, "")
    assert out_path.exists() and out_path.stat().st_size > 0
    assert "admit" in out, "what the other party types is named"


def test_assembling_a_grant_without_somewhere_to_put_it_is_refused(board, issued, session,
                                                                   tmp_path):
    """A grant assembled into nowhere would be work a person cannot use, so it refuses first."""
    path = tmp_path / "handover.cesr"
    assert run_line(f"multisig grant {issued} --to 9-carol-as-clerk {path}",
                    session(board)) == 0

    status, out, err = _run(f"multisig assemble 9-anything {path}", session(board))

    assert status == 2
    assert MALFORMED in err
    assert "--out" in err


def test_out_is_refused_for_the_kinds_that_land_in_this_lockbox(board, grade, issuance, session,
                                                               tmp_path):
    """The mirror: `--out` on an act that produces nothing to send says so rather than ignoring
    the flag, because a silently dropped flag is a person believing a file was written."""
    status, out, err = _run(
        f"multisig assemble 9-the-board {issuance} --out {tmp_path / 'nope.cesr'}",
        session(board),
    )

    assert status == 2
    assert MALFORMED in err


def test_granting_a_credential_this_identifier_does_not_hold_is_refused(board, grade, session,
                                                                        tmp_path):
    """The bytes have to come from what the group retains, so a SAID it never kept refuses."""
    status, out, err = _run(
        f"multisig grant EBelQskn5B8W5CF6NeuDnyETFUCPcB4pHCL31SChQh9Z --to 9-carol-as-clerk "
        f"{tmp_path / 'nope.cesr'}",
        session(board),
    )

    assert status == 2
    assert "e.state.missing.credential.f" in err


def test_grant_says_the_shape_it_takes(board, session, tmp_path):
    """Two words and a flag, and the refusal names all three rather than only counting them."""
    status, out, err = _run(f"multisig grant {tmp_path / 'only.cesr'}", session(board))

    assert status == 2
    assert MALFORMED in err
    assert "--to <alias>" in err


def test_grant_without_a_recipient_says_a_grant_is_handed_to_somebody(board, issued, session,
                                                                     tmp_path):
    """`--to` is not decoration: a grant addresses one party, and there is nobody to guess."""
    status, out, err = _run(
        f"multisig grant {issued} {tmp_path / 'nowhere.cesr'}", session(board),
    )

    assert status == 2
    assert MALFORMED in err
    assert "--to" in err


def test_grant_is_refused_for_an_identifier_this_party_holds_alone(box, parties, session,
                                                                  tmp_path):
    """`multisig grant` is the ceremony form, so a single signer is sent back to `grant`."""
    status, out, err = _run(
        f"multisig grant EBelQskn5B8W5CF6NeuDnyETFUCPcB4pHCL31SChQh9Z --to 9-carol-as-clerk "
        f"{tmp_path / 'nope.cesr'}",
        session(parties[0]),
    )

    assert status == 2
    assert "grant" in err


# --- acting for a multisig through a membership (@6z382ntl) ---


def test_use_on_a_multisig_with_several_members_here_will_not_guess(board, box, session):
    """Three of this lockbox's identifiers are members, and none is being acted as, so heti
    refuses to pick which contributes rather than picking whichever keripy cached (tick 6vtg)."""
    live = session()
    status, _, err = _run("use 9-the-board", live)
    assert status == 2
    assert "e.state.conflict.facet.members.f" in err
    assert live.active is None


def test_use_on_a_multisig_acts_as_the_member_already_chosen(board, parties, session):
    live = session()
    assert run_line("use 9-tomas-as-cfo", live) == 0
    status, out, _ = _run("use 9-the-board", live)
    assert status == 0
    assert out.endswith("Acting as 9-the-board.\n")
    assert isinstance(live.active, produce.Membership)
    assert live.active.member.aid == parties[1].aid, "tomas, the one already being acted as"


def test_backup_keeps_acting_for_the_multisig_through_the_same_member(
        board, box, parties, passcode, console_factory, tmp_path):
    """The capacity survives the close and reopen a backup needs, as the same membership."""
    live = Session(console=console_factory(secrets=[passcode]))
    live.lockbox = box
    assert run_line("use 9-tomas-as-cfo", live) == 0
    assert run_line("use 9-the-board", live) == 0
    assert run_line(f"backup {tmp_path / 'board.zip'}", live) == 0
    assert isinstance(live.active, produce.Membership)
    assert live.active.member.aid == parties[1].aid
    assert live.acting() == "9-the-board"
    live.lockbox.close()


def test_publish_on_a_multisig_republishes_it_rather_than_crashing(board, session):
    """Hostile pass on #34, finding 3: `publish` names an identifier and a multisig resolves to
    a membership, which publishes the group's latest event like any other."""
    live = session()
    assert run_line("use 9-tomas-as-cfo", live) == 0
    status, out, err = _run("publish 9-the-board", live)
    assert status == 0, err
    assert "9-the-board's latest key event needs 0 witness receipts.\n" in out


@pytest.mark.parametrize("line", ["delegation request 9-the-board {path}",
                                  "delegation accept 9-the-board {path}"])
def test_delegation_on_a_multisig_refuses_by_name_rather_than_crashing(board, session, tmp_path,
                                                                     line):
    """The delegator half of a group's delegation is unbuilt (tick 3z26), so naming a multisig
    here is refused in words, not with an AttributeError."""
    path = tmp_path / "approval.cesr"
    path.write_bytes(b"x")
    live = session()
    assert run_line("use 9-tomas-as-cfo", live) == 0
    status, _, err = _run(line.format(path=path), live)
    assert status == 2
    assert "e.feature.unsupported.multisig.sign.f" in err


def test_acting_for_one_multisig_will_not_sign_another_groups_artifact(board, box, parties,
                                                                      session, tmp_path):
    """Copilot on #34: acting for the board, a join of some other group's proposal is refused,
    so the screen never says one group while the signature goes on another."""
    marta, _, _, outsider = parties
    path = tmp_path / "other.cesr"
    proposal = marta.propose_group(members=[marta.aid, outsider.aid], isith=2, witnesses=(),
                                   toad=0)
    path.write_bytes(proposal)
    live = session()
    assert run_line("use 9-marta-as-founder", live) == 0
    assert run_line("use 9-the-board", live) == 0
    status, _, err = _run(f"multisig join {path} {tmp_path / 'out.cesr'}", live)
    assert status == 2
    assert "e.state.conflict.gid.f" in err
