"""U14: `multisig propose|review|join|assemble` — one verb, four ceremonies, carried in files.

The ceremony is symmetric (`@7eqlgph8`): a multisig identifier is the SAID of its inception
event, that event is a pure function of the configuration, and every member holding the same
configuration derives the same identifier. So there is no lead, no role flag, and no resume
verb — assembling again with whatever signatures are in hand *is* resuming.

`review` is the consent surface and gets the most rows here. It is what a person reads before
putting a signature on somebody else's event, so it has to show every member (marked as the
person knows them), both thresholds, the witnesses, the delegator, who endorsed the copy, and
— per `@9m5urzxh` — whether each member's keys have moved off what the configuration pinned,
with "I cannot tell" said honestly rather than rendered as "no".

**One lockbox, no network, for everything but the payoff.** Members must know each other's key
state, which offline means own facets in one store. Two members of one multisig living in one
lockbox is a legitimate arrangement — nothing about it is invalid — but this build cannot carry
it through to a complete identifier: keripy keys habs by prefix, so the cached multisig hab
holds a fixed member hab and a second member's `join` re-emits the first member's endorsement
(tick 6vtg, whose fix is for join to sign with the facet it was invoked on). So the
propose/review/refusal rows run offline here, and the run that ends in a complete identifier
lives in ``test_network_commands.py``, the module that already owns the witness Pool.
"""

from .conftest import RECOVERY

import asyncio
import json

import pytest
from entviz.terminal import ansi
from entviz.terminal import pill as entviz_pill
from entviz.terminal import whois as entviz_whois

from heti.anchored import produce
from heti.tui.commands import run_line
from heti.tui.session import Session

from .test_untrusted import HOSTILE, OBEYED

NONE = dict(witnesses=(), toad=0)


def _pill(value: str) -> str:
    return ansi(entviz_pill(value), color="none")


def _whois(value: str) -> str:
    return ansi(entviz_whois(value), color="none")


def _run(line, session):
    status = run_line(line, session)
    return status, session.console.out.getvalue(), session.console.err.getvalue()


@pytest.fixture
def box(home, passcode):
    with produce.Lockbox.create(recovery=RECOVERY, path=home, passcode=passcode) as opened:
        yield opened


@pytest.fixture
def parties(box):
    """Three of this lockbox's own identifiers: two members and somebody outside the roster.

    Own facets because a member's current key is what the identifier derives from, and offline
    the only key state one store holds is its own.
    """
    marta = asyncio.run(box.mint(alias="9-marta-as-founder", **NONE))
    tomas = asyncio.run(box.mint(alias="9-tomas-as-cfo", **NONE))
    outsider = asyncio.run(box.mint(alias="9-outsider", **NONE))
    return marta, tomas, outsider


@pytest.fixture
def session(box, console_factory):
    def _make(active=None, color=False):
        made = Session(console=console_factory(color=color))
        made.lockbox = box
        made.active = active
        return made

    return _make


def _propose(session, tmp_path, parties, *, alias="9-the-board", name="proposal.cesr",
             flags=""):
    """One proposal on disk, made by the first party — the fixture every other row needs."""
    marta, tomas, _ = parties
    target = tmp_path / name
    line = (f"multisig propose {alias} {target} --member 9-marta-as-founder "
            f"--member 9-tomas-as-cfo --threshold 2 {flags}")
    assert run_line(line, session) == 0, session.console.err.getvalue()
    return target


# --- U14.1: the verb and its four ceremonies ---

def test_multisig_wants_one_of_its_four_ceremonies(console_factory):
    for line in ("multisig", "multisig sign a b"):
        status, _, err = _run(line, Session(console=console_factory()))
        assert status == 2, line
        assert "e.input.format.command.f" in err
        for ceremony in ("propose", "review", "join", "assemble"):
            assert ceremony in err, line


@pytest.mark.parametrize("line, shape", [
    ("multisig propose only", "multisig propose <alias> <file>"),
    ("multisig propose a b c", "multisig propose <alias> <file>"),
    ("multisig review", "multisig review <file>"),
    ("multisig review a b", "multisig review <file>"),
    ("multisig join one", "multisig join <in-file> <out-file>"),
    ("multisig join a b c", "multisig join <in-file> <out-file>"),
    ("multisig assemble only", "multisig assemble <alias> <in-file> <signature-file>"),
])
def test_each_ceremony_says_the_shape_it_takes(line, shape, console_factory):
    status, _, err = _run(line, Session(console=console_factory()))
    assert status == 2
    assert shape in err


@pytest.mark.parametrize("line", [
    "multisig propose 9-board file --member 9-marta-as-founder --threshold 2",
    "multisig review file",
    "multisig join in out",
    "multisig assemble 9-board in",
])
def test_no_ceremony_runs_without_a_lockbox(line, console_factory):
    status, _, err = _run(line, Session(console=console_factory()))
    assert status == 2
    assert "e.state.missing.session.lockbox.f" in err


@pytest.mark.parametrize("line", [
    "multisig propose 9-board file --member 9-marta-as-founder --threshold 2",
    "multisig review file",
    "multisig join in out",
    "multisig assemble 9-board in",
])
def test_no_ceremony_runs_without_a_capacity(line, parties, session):
    """An act with no active identifier refuses rather than guessing or prompting: a prompt
    at that moment asks a person to pick a capacity while they are thinking about something
    else (docs/history/tui-design.md §3). Reading refuses too, because who *you* are is half of what
    a review answers."""
    status, _, err = _run(line, session())
    assert status == 2
    assert "e.state.missing.session.facet.f" in err


# --- U14.2: propose — the line, judged before anything is derived ---

def test_propose_needs_every_member_named(parties, session, tmp_path):
    marta, _, _ = parties
    status, _, err = _run(f"multisig propose 9-board {tmp_path / 'p'} --threshold 2",
                          session(marta))
    assert status == 2
    assert "e.input.format.command.f" in err
    assert "--member" in err


def test_propose_needs_a_threshold(parties, session, tmp_path):
    marta, _, _ = parties
    status, _, err = _run(
        f"multisig propose 9-board {tmp_path / 'p'} --member 9-marta-as-founder",
        session(marta),
    )
    assert status == 2
    assert "--threshold" in err


@pytest.mark.parametrize("threshold, expected", [
    ("two", "e.input.format.command.f"),
    ("1/2", "e.input.format.command.f"),
    ("[1/2", "e.input.format.command.f"),
    ('[["1/2","1/2"],["1"]]', "e.feature.unsupported.threshold.nested.f"),
])
def test_a_threshold_it_cannot_build_from_is_refused_by_name(threshold, expected,
                                                                   parties, session,
                                                                   tmp_path):
    """A count, a list of weights, or the JSON list a real vLEI configuration writes — and
    nothing else. The nested form is keripy's own sophistication, scoped out by `@8se38kck`
    and refused by the library rather than quietly built."""
    marta, _, _ = parties
    target = tmp_path / "p"
    status, _, err = _run(
        f"multisig propose 9-board {target} --member 9-marta-as-founder "
        f"--member 9-tomas-as-cfo --threshold '{threshold}'",
        session(marta),
    )
    assert status == 2, threshold
    assert expected in err
    assert not target.exists()


def test_a_threshold_a_person_typed_in_tens_means_what_they_typed(box, session,
                                                                        tmp_path):
    """`--threshold 10` over a roster of sixteen means ten, and this row fails if the
    decimal-to-hex translation is ever "simplified" away: keripy reads an m-of-n threshold
    as hex, so a passed-through `10` would silently mean sixteen."""
    members = [asyncio.run(box.mint(alias=f"9-member-{at:02d}", **NONE))
               for at in range(16)]
    named = " ".join(f"--member 9-member-{at:02d}" for at in range(16))
    target = tmp_path / "ten.cesr"

    status, out, err = _run(
        f"multisig propose 9-board {target} {named} --threshold 10", session(members[0]),
    )

    assert (status, err) == (0, "")
    assert "Signing anything it does takes 10 of its 16 members." in out


def test_the_same_member_named_twice_is_refused(parties, session, tmp_path):
    marta, _, _ = parties
    status, _, err = _run(
        f"multisig propose 9-board {tmp_path / 'p'} --member 9-marta-as-founder "
        f"--member 9-marta-as-founder --threshold 2",
        session(marta),
    )
    assert status == 2
    assert "e.input.format.member.dup.f" in err


def test_a_proposer_left_out_of_its_own_configuration_is_refused(parties, session,
                                                                       tmp_path):
    marta, _, outsider = parties
    status, _, err = _run(
        f"multisig propose 9-board {tmp_path / 'p'} --member 9-marta-as-founder "
        f"--member 9-tomas-as-cfo --threshold 2",
        session(outsider),
    )
    assert status == 2
    assert "e.input.format.member.absent.f" in err


def test_a_threshold_the_members_cannot_meet_is_refused(parties, session, tmp_path):
    marta, _, _ = parties
    status, _, err = _run(
        f"multisig propose 9-board {tmp_path / 'p'} --member 9-marta-as-founder "
        f"--member 9-tomas-as-cfo --threshold 3",
        session(marta),
    )
    assert status == 2
    assert "e.input.range.sith.f" in err


def test_propose_will_not_write_over_a_file_and_derives_nothing_when_it_will_not(
    parties, session, tmp_path,
):
    """The file is checked before the identifier is derived. Deriving is permanent — the
    store keeps it — so a mistyped path must not leave an identifier behind."""
    marta, _, _ = parties
    target = tmp_path / "taken.cesr"
    target.write_bytes(b"somebody's ceremony")
    before = len(session().lockbox.facets())

    status, _, err = _run(
        f"multisig propose 9-board {target} --member 9-marta-as-founder "
        f"--member 9-tomas-as-cfo --threshold 2",
        session(marta),
    )

    assert status == 2
    assert "e.state.conflict.file.f" in err
    assert target.read_bytes() == b"somebody's ceremony"
    assert len(session().lockbox.facets()) == before, "nothing was derived"


def test_propose_writes_over_when_told_to(parties, session, tmp_path):
    marta, _, _ = parties
    target = tmp_path / "taken.cesr"
    target.write_bytes(b"stale")
    status, _, err = _run(
        f"multisig propose 9-board {target} --member 9-marta-as-founder "
        f"--member 9-tomas-as-cfo --threshold 2 --force",
        session(marta),
    )
    assert (status, err) == (0, "")
    assert target.read_bytes() != b"stale"


def test_propose_echoes_the_capacity_names_the_identifier_and_says_what_to_send(
    parties, session, tmp_path,
):
    marta, _, _ = parties
    target = tmp_path / "proposal.cesr"
    live = session(marta)

    status, out, err = _run(
        f"multisig propose 9-the-board {target} --member 9-marta-as-founder "
        f"--member 9-tomas-as-cfo --threshold 2",
        live,
    )

    assert (status, err) == (0, "")
    assert out.startswith("Acting as 9-marta-as-founder.\n")
    written = target.read_bytes()
    assert f"Wrote {len(written)} bytes to {target}.\n" in out
    assert "It is called 9-the-board here from now on" in out
    assert "Send that file to every other member." in out
    assert "`multisig assemble <alias> <proposal-file> <signature-file>...`" in out
    assert live.lockbox.facet(alias="9-the-board").aid, "the identifier answers to that name"


def test_a_proposed_identifier_is_a_contact_marked_multisig(parties, session, tmp_path):
    """`@6z382ntl`, refining `@7eqlgph8`: the group appears among my contacts, marked as a
    multisig I take part in — and what appears among my own identifiers is the member I take
    part with, never the group itself."""
    marta, _, _ = parties
    _propose(session(marta), tmp_path, parties)

    status, out, err = _run("contacts", session(marta))
    _, own, _ = _run("identifiers", session(marta))

    assert (status, err) == (0, "")
    board = [line for line in out.splitlines() if line.startswith("9-the-board")]
    assert len(board) == 1
    assert board[0].endswith("multisig of 2 members, you take part")
    assert not [line for line in own.splitlines() if line.startswith("9-the-board")]
    assert [line for line in own.splitlines()
            if line.startswith("9-marta-as-founder")][0].endswith("yours alone")


def test_whois_and_status_say_a_multisig_identifier_is_one(parties, session,
                                                                 tmp_path):
    marta, _, _ = parties
    _propose(session(marta), tmp_path, parties)

    _, whois_out, _ = _run("whois 9-the-board", session(marta))
    status, status_out, err = _run("status 9-the-board", session(marta))

    assert whois_out.startswith(
        "9-the-board — a multisig of 2 members, and you take part.\n"
    )
    assert status == 2, "a multisig identifier short of its signatures has no key state"
    assert "e.state.pending.signatures.r" in err


# --- U14.3: review — the consent surface ---

def test_review_renders_the_whole_configuration(parties, session, tmp_path,
                                                      assert_plain_parity):
    """The screen a person decides on, whole. Members in the order the artifact carries and
    never sorted, because the same members in another order derive another identifier
    (`@8se38kck`); alias first, pill second, `Pill.width` for the padding."""
    marta, tomas, _ = parties
    source = _propose(session(marta), tmp_path, parties)
    gid = session(marta).lockbox.facet(alias="9-the-board").aid
    ordered = sorted([marta.aid, tomas.aid])
    names = {marta.aid: "9-marta-as-founder", tomas.aid: "9-tomas-as-cfo"}

    def render(color):
        live = session(marta, color=color)
        assert run_line(f"multisig review {source}", live) == 0
        return live.console.out.getvalue()

    plain = assert_plain_parity(render)
    standings = {marta.aid: "you", tomas.aid: "another identifier of yours"}
    width = max(len(names[aid]) for aid in ordered)
    drawn = max(entviz_pill(aid).width for aid in ordered)
    standing_width = max(len(standings[aid]) for aid in ordered)
    rows = "".join(
        f"  {at + 1}.  {names[aid].ljust(width)}  "
        f"{_pill(aid)}{' ' * (drawn - entviz_pill(aid).width)}  "
        f"{standings[aid].ljust(standing_width)}  keys unchanged\n"
        for at, aid in enumerate(ordered)
    )
    assert plain == (
        f"A multisig identifier, proposed by 9-marta-as-founder  {_pill(marta.aid)}.\n"
        "Its keys would be held by 2 parties, 9-marta-as-founder among them. Reading this "
        "commits you to nothing; joining is what signs.\n"
        "\n"
        "The identifier this configuration derives:\n"
        f"{_whois(gid)}\n"
        "\n"
        "Its members, in the order this configuration fixes — the same members in another "
        "order are another identifier:\n"
        f"{rows}"
        "\n"
        "Signing anything it does takes 2 of its 2 members.\n"
        "Rotating its keys later takes the same.\n"
        "\n"
        "No witnesses are named, so no other machine has to receipt what it does.\n"
        "It has no delegator, so no identifier above it has to approve what it does.\n"
        "Joining signs this configuration as 9-marta-as-founder and commits you to the "
        f"identifier above. Run `multisig join {source} <out-file>` when its members and "
        "thresholds are what you expect.\n"
    )


def test_review_writes_nothing_and_takes_no_force(parties, session, tmp_path):
    marta, _, _ = parties
    source = _propose(session(marta), tmp_path, parties)
    before = source.read_bytes()

    status, _, err = _run(f"multisig review {source} --force", session(marta))

    assert status == 2
    assert "--force" in err
    assert source.read_bytes() == before


def test_review_of_a_configuration_you_are_not_in_renders_anyway_and_says_so(
    parties, session, tmp_path,
):
    marta, _, outsider = parties
    source = _propose(session(marta), tmp_path, parties)

    status, out, err = _run(f"multisig review {source}", session(outsider))

    assert (status, err) == (0, "")
    assert "and 9-outsider is not one of them" in out
    assert out.endswith(
        "You are not among its members, so there is nothing here for you to sign. Whoever "
        "sent it either meant somebody else or built the wrong list of members.\n"
    )
    assert "multisig join" not in out


def test_a_member_with_no_key_history_here_is_cannot_tell_and_never_no(
    tmp_path, passcode, parties, session, console_factory,
):
    """`@9m5urzxh`: review reports drift as data, and a member this lockbox was never
    introduced to is an honest "I cannot tell" rather than a guess dressed as an answer."""
    marta, _, _ = parties
    source = _propose(session(marta), tmp_path, parties)
    with produce.Lockbox.create(recovery=RECOVERY, path=str(tmp_path / "stranger"),
                                passcode=passcode) as elsewhere:
        theirs = asyncio.run(elsewhere.mint(alias="9-somebody-else", **NONE))
        other = Session(console=console_factory())
        other.lockbox, other.active = elsewhere, theirs

        status, out, err = _run(f"multisig review {source}", other)

        assert (status, err) == (0, "")
        assert out.count("cannot tell") >= 2, "once per member, and once in the paragraph"
        assert "keys unchanged" not in out
        assert "This lockbox holds no key history for these members" in out


def test_a_member_whose_keys_moved_is_reported_and_the_refusal_is_named(
    parties, session, tmp_path,
):
    marta, tomas, _ = parties
    source = _propose(session(marta), tmp_path, parties)
    asyncio.run(tomas.rotate())

    status, out, err = _run(f"multisig review {source}", session(marta))

    assert (status, err) == (0, "")
    assert "keys have moved" in out
    assert "These members' keys have moved since this configuration was made: " \
           "9-tomas-as-cfo." in out
    assert "joining refuses it" in out
    assert "Run `multisig join" not in out, "there is nothing to offer somebody here"


def test_a_file_that_is_not_a_proposal_is_refused_by_name(parties, session,
                                                                tmp_path):
    marta, _, _ = parties
    rubbish = tmp_path / "rubbish.cesr"
    rubbish.write_bytes(b"this was never a proposal")

    status, _, err = _run(f"multisig review {rubbish}", session(marta))

    assert status == 2
    assert "e.input.format.proposal.f" in err


def test_a_file_that_is_not_there_is_the_operating_systems_refusal(parties, session,
                                                                         tmp_path):
    marta, _, _ = parties
    status, _, err = _run(f"multisig review {tmp_path / 'absent'}", session(marta))
    assert status == 2
    assert "e.env.filesystem.f" in err


def test_weights_are_shown_against_the_member_each_one_binds_to(box, session,
                                                                      tmp_path, parties):
    """A weighted threshold binds by index, so a weight in a summary line would say nothing
    about who holds it. vlei-qvi's own QVI configuration is written this way."""
    marta, _, _ = parties
    target = tmp_path / "weighted.cesr"
    threshold = json.dumps(["1/2", "1/2"])

    status, out, err = _run(
        f"multisig propose 9-board {target} --member 9-marta-as-founder "
        f"--member 9-tomas-as-cfo --threshold '{threshold}'",
        session(marta),
    )

    assert (status, err) == (0, "")
    assert "Signing anything it does takes members whose weights add to at least 1, as " \
           "the table gives them." in out
    rows = [line for line in out.splitlines() if line.startswith(("  1.", "  2."))]
    assert all("  1/2  " in row for row in rows), rows


def test_weights_can_be_typed_without_the_brackets(parties, session, tmp_path):
    """The JSON form is what a vLEI configuration is written in, and a comma-separated list is
    what a person types when they are not copying one. Both reach the library as the same
    flat list of weights."""
    marta, _, _ = parties
    target = tmp_path / "commas.cesr"

    status, out, err = _run(
        f"multisig propose 9-board {target} --member 9-marta-as-founder "
        f"--member 9-tomas-as-cfo --threshold 1/2,1/2",
        session(marta),
    )

    assert (status, err) == (0, "")
    assert "members whose weights add to at least 1" in out
    rows = [line for line in out.splitlines() if line.startswith(("  1.", "  2."))]
    assert all("  1/2  " in row for row in rows), rows


def test_a_next_threshold_of_its_own_is_spelled_out(parties, session, tmp_path):
    marta, _, _ = parties
    target = tmp_path / "nsith.cesr"
    status, out, err = _run(
        f"multisig propose 9-board {target} --member 9-marta-as-founder "
        f"--member 9-tomas-as-cfo --threshold 2 --next-threshold 1",
        session(marta),
    )
    assert (status, err) == (0, "")
    assert "Signing anything it does takes 2 of its 2 members.\n" in out
    assert "Rotating its keys later takes 1 of its 2 members.\n" in out


def test_a_hostile_member_alias_reaches_the_screen_as_text_and_nothing_else(
    parties, session, tmp_path,
):
    marta, tomas, _ = parties
    source = _propose(session(marta), tmp_path, parties)
    tomas.rename(alias=HOSTILE)

    status, out, err = _run(f"multisig review {source}", session(marta))

    assert (status, err) == (0, "")
    assert not any(character in out for character in OBEYED)
    named = [line for line in out.splitlines() if line.startswith(("  1.", "  2."))]
    assert len(named) == 2, "a member is one row, whatever its alias says"


# --- U14.4: join — what a signature commits you to ---

def test_join_refuses_a_configuration_that_does_not_name_you(parties, session,
                                                                   tmp_path):
    marta, _, outsider = parties
    source = _propose(session(marta), tmp_path, parties)
    target = tmp_path / "join.cesr"

    status, _, err = _run(f"multisig join {source} {target}", session(outsider))

    assert status == 2
    assert "e.input.format.member.absent.f" in err
    assert not target.exists()


def test_join_refuses_once_your_own_keys_have_moved(parties, session, tmp_path):
    """The drift `@8se38kck` exists to close: everybody else would derive a different
    identifier, and the only symptom otherwise is a signature against an event nobody can
    name."""
    marta, tomas, _ = parties
    source = _propose(session(marta), tmp_path, parties)
    asyncio.run(tomas.rotate())
    target = tmp_path / "join.cesr"

    status, _, err = _run(f"multisig join {source} {target}", session(tomas))

    assert status == 2
    assert "e.state.conflict.member.moved.f" in err
    assert not target.exists()


def test_join_will_not_write_over_a_file_and_signs_nothing_when_it_will_not(
    parties, session, tmp_path,
):
    marta, tomas, _ = parties
    source = _propose(session(marta), tmp_path, parties)
    target = tmp_path / "join.cesr"
    target.write_bytes(b"somebody's ceremony")

    status, _, err = _run(f"multisig join {source} {target}", session(tomas))

    assert status == 2
    assert "e.state.conflict.file.f" in err
    assert target.read_bytes() == b"somebody's ceremony"


# --- U14.5: assemble — folding, and the honest report of what is still owed ---

def test_an_incomplete_assembly_is_the_normal_way_through_rather_than_a_failure(
    parties, session, tmp_path, assert_plain_parity,
):
    marta, tomas, _ = parties
    source = _propose(session(marta), tmp_path, parties)
    gid = session(marta).lockbox.facet(alias="9-the-board").aid

    def render(color):
        live = session(marta, color=color)
        assert run_line(f"multisig assemble 9-the-board {source}", live) == 0
        return live.console.out.getvalue()

    plain = assert_plain_parity(render)
    assert plain.startswith(
        "Acting as 9-marta-as-founder.\n"
        "9-the-board is not complete yet, which is the normal way through a ceremony "
        "rather than a failure.\n"
        "The identifier it will be, once enough of its members have signed:\n"
    )
    assert f"\n{_whois(gid)}\n" in plain, "the identifier, on its whois line"
    assert ("Its configuration takes 2 of its 2 members, and 1 of them signed in what you "
            "handed me:\n") in plain, "what it asks for and what is in hand, both said"
    rows = [line for line in plain.splitlines() if line.startswith(("  1.", "  2."))]
    assert len(rows) == 2
    assert sum(row.endswith("  not signed") for row in rows) == 1
    assert sum(row.endswith("  signed") for row in rows) == 1
    assert plain.endswith(
        "Assembling again with more signature files is how you resume; there is no "
        "separate command for it.\n"
    )


def test_assemble_names_the_identifier_it_is_folding_into(parties, session,
                                                                tmp_path):
    marta, _, _ = parties
    source = _propose(session(marta), tmp_path, parties, alias="9-nameless")
    live = session(marta)

    assert run_line(f"multisig assemble 9-the-board {source}", live) == 0

    assert live.lockbox.facet(alias="9-the-board").aid, "the alias given is the one it keeps"


def test_a_signature_for_another_ceremony_is_refused_by_name(parties, session,
                                                                   tmp_path):
    marta, tomas, outsider = parties
    ours = _propose(session(marta), tmp_path, parties, alias="9-board", name="ours.cesr")
    theirs = tmp_path / "theirs.cesr"
    assert run_line(
        f"multisig propose 9-other-board {theirs} --member 9-marta-as-founder "
        f"--member 9-outsider --threshold 2", session(marta),
    ) == 0

    status, _, err = _run(f"multisig assemble 9-board {ours} {theirs}", session(marta))

    assert status == 2
    assert "e.state.conflict.gid.f" in err


def test_assemble_refuses_once_your_own_keys_have_moved(parties, session, tmp_path):
    marta, tomas, _ = parties
    source = _propose(session(marta), tmp_path, parties)
    asyncio.run(marta.rotate())

    status, _, err = _run(f"multisig assemble 9-the-board {source}", session(marta))

    assert status == 2
    assert "e.state.conflict.member.moved.f" in err


def test_assemble_reads_every_file_it_was_given(parties, session, tmp_path):
    marta, _, _ = parties
    source = _propose(session(marta), tmp_path, parties)

    status, _, err = _run(
        f"multisig assemble 9-the-board {source} {tmp_path / 'absent'}", session(marta),
    )

    assert status == 2
    assert "e.env.filesystem.f" in err


# --- U14.6: the register the screens speak ---

def test_no_screen_here_speaks_the_theory_register(parties, session, tmp_path):
    """The UI says identifier, contact, alias — and multisig, which Daniel settled as a term
    a person is expected to learn. It never says facet, and it never says AID
    (docs/history/tui-design.md §5). The register's own test covers the rewording table; these are
    the screens beside it."""
    import re

    marta, _, _ = parties
    source = _propose(session(marta), tmp_path, parties)
    seen = ""
    for line in (f"multisig review {source}", "identifiers", "whois 9-the-board",
                 f"multisig assemble 9-the-board {source}"):
        live = session(marta)
        run_line(line, live)
        seen += live.console.out.getvalue() + live.console.err.getvalue()

    assert not re.search(r"facet", seen, re.IGNORECASE)
    assert not re.search(r"\bAIDs?\b", seen)


# --- U14.7: the branches a smaller configuration never reaches ---

def test_a_delegated_configuration_names_who_has_to_approve_it(parties, session, tmp_path):
    marta, _, outsider = parties
    target = tmp_path / "delegated.cesr"

    status, out, err = _run(
        f"multisig propose 9-board {target} --member 9-marta-as-founder "
        f"--member 9-tomas-as-cfo --threshold 2 --delegator 9-outsider",
        session(marta),
    )

    assert (status, err) == (0, "")
    assert f"It is delegated by 9-outsider  {_pill(outsider.aid)}, whose approval its " \
           "inception needs before it can act." in out


def test_a_multisig_of_three_says_how_many_others_hold_it(box, session, tmp_path, parties):
    marta, _, _ = parties
    target = tmp_path / "three.cesr"
    assert run_line(
        f"multisig propose 9-board {target} --member 9-marta-as-founder "
        f"--member 9-tomas-as-cfo --member 9-outsider --threshold 2", session(marta),
    ) == 0

    _, out, _ = _run("contacts", session(marta))

    assert [line for line in out.splitlines() if line.startswith("9-board")][0].endswith(
        "multisig of 3 members, you take part"
    )


def test_a_member_you_know_only_as_a_contact_is_marked_as_one(tmp_path, passcode, parties,
                                                              session, console_factory):
    """The strongest thing this screen does against a roster somebody else composed: an alias
    a counterparty suggested and nobody checked reads as one, beside a member confirmed over a
    channel the person trusts."""
    from heti.anchored.produce.facets import OtherFacet

    marta, tomas, _ = parties
    source = _propose(session(marta), tmp_path, parties)
    with produce.Lockbox.create(recovery=RECOVERY, path=str(tmp_path / "stranger"),
                                passcode=passcode) as elsewhere:
        theirs = asyncio.run(elsewhere.mint(alias="9-somebody-else", **NONE))
        checked = OtherFacet(lockbox=elsewhere, aid=marta.aid)
        checked.rename(alias="9-marta-as-founder")
        checked.confirm()
        OtherFacet(lockbox=elsewhere, aid=tomas.aid).rename(alias="9-tomas-as-cfo")
        other = Session(console=console_factory())
        other.lockbox, other.active = elsewhere, theirs

        status, out, err = _run(f"multisig review {source}", other)

    assert (status, err) == (0, "")
    assert "a contact you confirmed" in out
    assert "a contact you have not confirmed" in out


def test_a_threshold_that_is_no_kind_of_number_is_shown_as_it_stands():
    """A threshold heti wrote is hexadecimal; one that arrived in somebody else's proposal is
    whatever they wrote, and a screen shows what it cannot decode rather than crashing over
    it. Called directly, because heti's own door refuses to produce one."""
    from heti.tui.commands import _threshold_words

    assert _threshold_words("half", 3) == "half of its 3 members"
    assert _threshold_words("a", 16) == "10 of its 16 members"
