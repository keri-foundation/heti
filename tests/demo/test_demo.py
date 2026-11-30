"""The demo, and the two oracles it needs rather than one.

A golden transcript is tests-written-to-fit by construction: the file is generated from the
code's own output, so it agrees with whatever the code did, including whatever it did wrong. It
is still worth having — it is the only thing that can catch a screen becoming unreadable, and it
is the artifact a person reviews as prose — but it cannot be the whole check.

So the demo carries three, and they fail in different ways:

1. **The findings.** Facts read out of the lockboxes during the run — what Bob ends up holding,
   what Carol ends up keeping — independent of how anything was rendered.
2. **The surprises.** Every line refused that the story did not mean to be refused. This one has
   already earned its place twice: a missing `learn` and a missing `resolve` each turned an act
   into an error while the run still reported success.
3. **The residue.** Anything the scrub failed to take out, which means the transcript is not
   comparable across runs whatever else it says.

The expensive part runs once for the module. Everything cheap — the scrub, the port allocator,
the entry point's argument handling — is tested without standing a witness up at all.
"""

import pathlib
import re
from types import SimpleNamespace

import pytest

from heti.demo import run as demo_run
from heti.demo import witnesses as demo_witnesses
from heti.demo.scrub import Scrub, residue, scrub

GOLDEN = pathlib.Path(__file__).resolve().parents[2] / "docs" / "demo-transcript.txt"


@pytest.fixture(scope="module")
async def performance(tmp_path_factory):
    """One whole run of the demo, shared by every row that needs it.

    Module-scoped on purpose: it stands up real witnesses and drives three lockboxes through the
    entire credential life, which is worth doing once and not once per assertion.
    """
    home = tmp_path_factory.mktemp("demo")
    return await demo_run.perform(home=home)


# --- oracle 2 and 3: the run did what it said, and can be compared at all ---


async def test_no_line_was_refused_that_the_story_did_not_mean_to_be(performance):
    assert performance.surprises == ()


async def test_the_scrub_left_nothing_behind(performance):
    assert performance.residue == ()


# --- oracle 1: the findings, which do not depend on any rendering ---


async def test_bob_ends_up_holding_exactly_the_credential_alice_issued(performance):
    """The issuee holds it, and it is the one the story is about — read from the lockbox."""
    assert performance.findings["bob_holds"] == (performance.said,)


async def test_carol_verifies_and_keeps_nothing(performance):
    """@368skmjs: retention is holding, and holding is being the issuee. Carol is neither, so
    a credential presented to her is verified and forgotten."""
    assert performance.findings["carol_keeps"] == 0


async def test_bobs_receipt_is_real_bytes(performance):
    assert performance.findings["receipt_bytes"] > 0


async def test_both_members_end_up_holding_the_same_jointly_issued_credential(performance):
    """The multisig act's own finding, and the strongest claim it can honestly make.

    Two people at two terminals, each driving their own lockbox, each folding the other's
    signature — and the credential that comes out has one SAID, read out of both lockboxes
    rather than out of the transcript. What it does not show on its own is a third party
    verifying it; that is the row above, and it took a fifth ceremony to reach.
    """
    alice_copy, bob_copy = performance.findings["jointly_issued"]
    assert alice_copy is not None
    assert alice_copy == bob_copy


async def test_carol_ends_up_holding_the_credential_the_board_granted(performance):
    """The payoff of the whole multisig story, read out of Carol's lockbox rather than a screen.

    Somebody who was never part of the ceremony, whose lockbox fetched the board's key history
    for itself, holding a credential a group issued and handed over jointly. Before tick `2qbd`
    this was unreachable: a grant carries its signature on the message, so the group could attest
    a credential and then never convey it to anybody at all (tick `46gf`).
    """
    assert performance.findings["carol_holds_the_boards"] == (
        performance.findings["jointly_issued"][0],
    )


async def test_both_members_keep_the_jointly_issued_credential_under_the_group(performance):
    """Tick `24mh`: a joint issuance used to leave nothing behind at all.

    So `credentials --issued` was empty at every member and no screen could show the credential
    again. Read out of the two lockboxes rather than out of the transcript, and read under the
    BOARD at both of them, since there is no board lockbox for it to be under (@8qjtuw68).
    """
    issued = performance.findings["jointly_issued"][0]
    assert performance.findings["jointly_kept"] == ((issued,), (issued,))


# --- the golden transcript, reviewed as prose and compared as bytes ---


_ROW = re.compile(r"^(  )\d+\.(  .*)$")
"""A numbered row in one of the ceremony's member tables — the one thing in this transcript that
cannot be made stable, and the reason `comparable` exists."""


def comparable(text: str) -> str:
    """The transcript with member-table rows put in a fixed order, so two runs can be compared.

    A multisig roster is sorted by the members' identifiers, which are fresh key material every
    run — so Alice and Bob swap places between runs, and no scrub can fix that: the scrub
    substitutes values it knows, and this is an *order* rather than a value. Normalising it here
    rather than in the shipped file is deliberate. The file says what the run actually did, and
    the sentence above each table — "in the order this configuration fixes" — stays true of it;
    sorting the rows on disk would make that sentence a lie about a document nobody could check.

    What this stops checking is which member is row 1. What it keeps checking is every word of
    every row, every other line of every screen, and the fact that the rows are there at all.

    Public rather than private because `tests/demo/regold.py` compares its two runs with it. A
    regenerator that normalised the transcript its own way could drift from this one and write a
    golden the suite then rejects, which is the defect tick `2prv` records.
    """
    lines = []
    block: list[str] = []
    for line in text.splitlines(keepends=True):
        found = _ROW.match(line.rstrip("\n"))
        if found:
            block.append(f"{found.group(1)}n.{found.group(2)}\n")
            continue
        lines.extend(sorted(block))
        block = []
        lines.append(line)
    lines.extend(sorted(block))
    return "".join(lines)


async def test_the_transcript_matches_the_one_that_ships(performance):
    """If this fails, read the diff before regenerating the file. A changed screen is the thing
    this is here to notice."""
    assert comparable(performance.scrubbed) == comparable(GOLDEN.read_text())


async def test_the_transcript_shows_the_whole_story(performance):
    """A handful of load-bearing sentences, so the golden cannot be regenerated into agreeing
    with a run that quietly stopped doing the interesting parts."""
    shown = performance.scrubbed
    assert "is its issuee, so it is kept here" in shown
    assert "is not its issuee, so nothing about it is kept" in shown
    # A registry is made by issuing, one per credential, so the story shows there being none
    # before Alice issues rather than a choice between several (`this.i` @7dcltme4).
    assert "owns no registries. Each credential it issues gets one of its own." in shown
    assert "grade: gold" in shown
    # create generates the passcode and shows it (`this.i` @58jdqk6c); the transcript names it
    # rather than printing it, so a secret never appears as itself.
    assert "Your passcode is «alice's passcode»." in shown
    # The nested wizard actually walked something nested, asked a list its length, and
    # resolved a macro rather than the person typing a timestamp out.
    assert "standing.committees — how many?" in shown
    assert "standing.committees[0]" in shown
    assert "since: <NOW>" in shown and "sponsor: <ME>" in shown
    assert "Issue this? (blank abandons)" in shown
    # And the revocation window, which is the one thing here that prose cannot teach: the same
    # command at two terminals, disagreeing correctly.
    assert "The holder has NOT been told" in shown
    assert "Standing, checked just now: revoked" in shown
    assert "Standing, checked just now: issued" in shown
    assert "A spurn is not a verdict" in shown
    # The queue, doing the job it exists for. Every earlier version of this demo ran `pending`
    # only when nothing was in flight, which showed the feature looking pointless.
    assert "Waiting on somebody else:" in shown
    assert "its members' signatures  1 of 2" in shown
    # And the fourth kind of row: a credential act the group is committing to, read
    # from its key state because an interaction event carries no roster of its own.
    assert "its members' signatures on a credential act  1 of 2" in shown
    assert "its members' signatures on a key change  1 of 2" in shown
    # The group taking back what it issued, and the group's keys changing — the ceremony's
    # shape holding across an establishment event as well as TEL ones.
    assert "A multisig revocation, proposed by" in shown
    # And the refusal that teaches why `refresh` exists: rotating changes what your OWN
    # lockbox knows, and everybody else still holds the key they last fetched.
    assert "The members haven't rotated their own identifiers yet" in shown
    # The multisig act: the word itself (@2u7yextt), the guardrail that relocates a single
    # signer's verb to the ceremony, and the claim the act does not make.
    assert "multisig" in shown
    assert "The act that starts that is `multisig issue`" in shown
    assert "A multisig issuance, proposed by" in shown
    # Tick `46gf` closed: the multisig story now reaches somebody outside the group, and the
    # claim it makes is the one only a ceremony can make — the BOARD is the presenter.
    assert "Presented by" in shown
    # Tick `24mh`, both halves: the group's own listing of what it issued, and the group
    # re-checking that credential after taking it back. Neither screen could exist while a
    # joint issuance was retained nowhere.
    assert "The credentials the-board,6 issued:" in shown
    assert "Club Membership — a credential the-board,6 issued." in shown
    # And the fifth ceremony, whose product is the only one that leaves the lockbox: the
    # board hands its credential to somebody who was never part of any of it.
    assert "A multisig grant, under the-board,6" in shown
    assert "the file is ready to send" in shown


async def test_the_transcript_never_claims_a_gathered_history_shows_consent(performance):
    """Tick `7qgq`, over the one artifact that ships: the transcript is prose a reader trusts,
    and it is rendered by the same screens the suite sweeps."""
    import re

    forbidden = re.compile(r"\b(departed|resigned|agreed|consent(?:ed|s|ing)?)\b",
                           re.IGNORECASE)
    found = forbidden.search(performance.scrubbed)
    assert found is None, found and found.group(0)


# --- regenerating the golden, which is the one thing the suite cannot do for itself ---
#
# Tick `2prv`: the file above is generated, so somebody has to generate it, and every session
# that re-derived the procedure got it wrong in one of two ways — trusting a single run, or
# comparing raw bytes across two. `tests/demo/regold.py` is that procedure, and these rows are
# its refusals. They are cheap because the decision is a function of two finished runs: the
# expensive part (performing the demo) is the caller's job, not the decision's.


def _ran(scrubbed, *, surprises=(), residue=()):
    """What `regold` needs of a `Performance`, without standing a witness up to get one."""
    return SimpleNamespace(scrubbed=scrubbed, surprises=surprises, residue=residue)


_ROSTER = "The board's members, in the order this configuration fixes:\n"
"""Followed below by rows of the shape `_ROW` matches, which is what makes the pair of
transcripts differ in an order rather than a value."""


def test_the_golden_is_not_rewritten_when_the_two_runs_disagree(tmp_path):
    """The refusal the whole tool exists for. One run agreeing with itself proves nothing about
    reproducibility, and a golden written from an unreproducible run breaks the suite for
    whoever touches the demo next."""
    from .regold import regold

    golden = tmp_path / "demo-transcript.txt"
    golden.write_text("the screen that ships\n")
    told = []

    code = regold(_ran("one screen\n"), _ran("another screen\n"), golden, say=told.append)

    assert code == 1
    assert golden.read_text() == "the screen that ships\n"
    spoken = "\n".join(told)
    assert "disagree" in spoken
    assert "-one screen" in spoken and "+another screen" in spoken


def test_two_runs_that_differ_only_in_roster_order_agree(tmp_path):
    """And the file is left exactly as it was, rather than churned to whichever order this
    run happened to draw. This is why the tool imports the suite's `comparable` instead of
    carrying its own: a regenerator that compared raw bytes would refuse here forever."""
    from .regold import regold

    golden = tmp_path / "demo-transcript.txt"
    golden.write_text(f"{_ROSTER}  1.  alice\n  2.  bob\n")
    told = []

    code = regold(
        _ran(f"{_ROSTER}  1.  bob\n  2.  alice\n"),
        _ran(f"{_ROSTER}  1.  alice\n  2.  bob\n"),
        golden,
        say=told.append,
    )

    assert code == 0
    assert golden.read_text() == f"{_ROSTER}  1.  alice\n  2.  bob\n"
    assert "agree" in "\n".join(told)


def test_a_run_that_surprised_the_story_never_becomes_the_golden(tmp_path):
    """Two runs can agree perfectly about a transcript in which something was refused that the
    story meant to succeed. Agreement is reproducibility, not correctness."""
    from .regold import regold

    golden = tmp_path / "demo-transcript.txt"
    golden.write_text("the screen that ships\n")
    told = []

    code = regold(
        _ran("a new screen\n", surprises=("[alice] frobnicate",)),
        _ran("a new screen\n"),
        golden,
        say=told.append,
    )

    assert code == 1
    assert golden.read_text() == "the screen that ships\n"
    assert "[alice] frobnicate" in "\n".join(told)


def test_a_run_the_scrub_did_not_finish_never_becomes_the_golden(tmp_path):
    """Residue means a value that is fresh every run got through, so the transcript is not
    comparable at all — including with itself tomorrow."""
    from .regold import regold

    golden = tmp_path / "demo-transcript.txt"
    golden.write_text("the screen that ships\n")
    told = []

    code = regold(
        _ran("a new screen\n"),
        _ran("a new screen\n", residue=("EAAA",)),
        golden,
        say=told.append,
    )

    assert code == 1
    assert golden.read_text() == "the screen that ships\n"
    assert "EAAA" in "\n".join(told)


def test_the_golden_is_rewritten_when_the_screens_really_changed(tmp_path):
    from .regold import regold

    golden = tmp_path / "demo-transcript.txt"
    golden.write_text("the old screen\n")

    assert regold(_ran("a new screen\n"), _ran("a new screen\n"), golden, say=lambda _: None) == 0
    assert golden.read_text() == "a new screen\n"


def test_a_golden_that_does_not_exist_yet_is_written(tmp_path):
    from .regold import regold

    golden = tmp_path / "demo-transcript.txt"

    assert regold(_ran("a screen\n"), _ran("a screen\n"), golden, say=lambda _: None) == 0
    assert golden.read_text() == "a screen\n"


# --- the scrub, on its own ---


def test_a_named_value_and_its_pill_are_both_replaced():
    from heti.tui.pill import render_pill

    said = "EOd3-w7ASSTMXADiAV1c8iN9UujLzRAZInQxo8E0N8Ia"
    scrubbing = Scrub()
    scrubbing.name(said, "it", drawn=True)
    text = f"{said} and {render_pill(said).plain}\n"

    cleaned = scrubbing(text)

    assert said not in cleaned
    assert "«it»" in cleaned and "«pill it»" in cleaned


def test_a_value_that_is_not_drawn_is_replaced_without_asking_for_a_pill():
    """A path is not an entropy value, and entviz fails closed on one — so `drawn` is stated
    rather than guessed. This row is the reason it is a parameter at all."""
    scrubbing = Scrub()
    scrubbing.name("/tmp/somewhere/alice", "alice's lockbox")
    assert scrubbing("at /tmp/somewhere/alice\n") == "at «alice's lockbox»\n"


def test_an_empty_value_is_never_named():
    scrubbing = Scrub()
    assert scrubbing.name("", "nothing") == ""
    assert scrubbing("unchanged\n") == "unchanged\n"


def test_the_longest_value_is_replaced_first():
    """A SAID inside a URL must be replaced as the URL, not broken in half by the SAID."""
    said = "E" + "A" * 43
    url = f"http://host/oobi/{said}/controller"
    cleaned = scrub(f"{url}\n", named={said: "the said", url: "the address"})
    assert cleaned == "«the address»\n"


def test_timestamps_and_ports_go_by_shape_because_they_cannot_be_enumerated():
    cleaned = scrub("at 2026-08-18T04:05:06.000123+00:00 on 127.0.0.1:41234\n", named={})
    assert cleaned == "at «when» on 127.0.0.1:«port»\n"


def test_residue_reports_a_value_that_got_through():
    said = "E" + "B" * 43
    assert residue(f"look {said}\n") == (said,)


def test_residue_reports_a_pill_whose_value_was_never_named():
    assert residue("honours ▄▆█▅ EGkW\n")[-1].startswith("an unnamed value's pill")


def test_residue_is_empty_for_a_clean_transcript():
    assert residue("nothing to see here\n") == ()


# --- the port allocator's retry, which cannot be provoked by asking the OS ---


def test_a_port_already_handed_out_is_not_handed_out_twice(monkeypatch):
    """The loop exists for a real race — the OS offering a number a previous caller has not
    bound yet — which no test can arrange. So the probe is a seam, and this is what makes the
    retry a covered branch instead of a pragma."""
    offered = iter([41234, 41234, 41235])
    monkeypatch.setattr(demo_witnesses, "_probe", lambda: next(offered))
    monkeypatch.setattr(demo_witnesses, "_HANDED_OUT", set())

    first = demo_witnesses.free_port()
    second = demo_witnesses.free_port()

    assert (first, second) == (41234, 41235)


def test_a_real_probe_returns_a_usable_port():
    assert 1024 < demo_witnesses._probe() <= 65535


# --- the two paths a healthy run never takes ---


async def test_an_unexpected_refusal_is_recorded_as_a_surprise(tmp_path):
    """The branch that exists so a broken run cannot look finished. A healthy demo never
    reaches it, which is exactly why it needs provoking rather than waiting for."""
    demo = demo_run._Demo(tmp_path)
    demo.joins("alice")

    assert await demo.typed("alice", "frobnicate") == 2

    assert demo.surprises == ["[alice] frobnicate"]
    assert "NOT SUPPOSED TO BE REFUSED" in demo.stream.getvalue()


async def test_a_line_the_story_means_to_be_refused_is_not_a_surprise(tmp_path):
    demo = demo_run._Demo(tmp_path)
    demo.joins("alice")

    assert await demo.typed("alice", "frobnicate", refused=True) == 2

    assert demo.surprises == []
    assert "NOT SUPPOSED TO BE REFUSED" not in demo.stream.getvalue()


def test_closing_is_safe_for_a_party_whose_lockbox_never_opened(tmp_path):
    """`create` can fail, and the run still has to leave every lockbox it did open shut."""
    demo = demo_run._Demo(tmp_path)
    demo.joins("alice")
    assert demo.parties["alice"].session.lockbox is None

    demo.close()


def test_the_first_name_a_value_is_given_is_the_one_that_sticks():
    """A group identifier IS the SAID of its inception event (`@7eqlgph8`), so a sweep over a
    group's key history re-offers a value that already has a better name — and last-wins turned
    "the board's identifier" into "the board's key event 0" everywhere it appeared.

    First-wins, because the earliest name is given where the value was *learned*, which is where
    the demo knows what it is. A sweep is a safety net and should never talk over one.
    """
    scrubbing = Scrub()
    scrubbing.name("EAAA", "the board's identifier")
    scrubbing.name("EAAA", "the board's key event 0")

    assert scrubbing("EAAA\n") == "«the board's identifier»\n"
