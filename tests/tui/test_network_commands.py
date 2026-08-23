"""The network verbs — resolve and refresh (V1a), witness, mint and publish (V1b) —
against real witnesses.

The ONE Pool-based module in tests/tui, deliberately: the harness stands up genuine
keripy witnesses behind relays, which is the right cost exactly where the network path
itself is under test; every rendering and refusal path lives in ``test_contacts.py`` and
``test_lifecycle.py`` without it. V1b needs it for three claims and no others — that
`witness` really learns an address, that `mint` really designates what it learned, and
that `publish` really finishes a mint that fell short of its toad. Everything else in the
identifier lifecycle, delegation ceremony included, is witnessless and lives next door.

The Pool comes from the produce suite (``tests/produce/witnesses.py``) — tick ``2rpm`` is
about publishing it properly, and this module is part of the pressure tick ``3izs`` gates
on.

The commands bridge to the async library with ``asyncio.run`` on the calling thread, so
each command here runs under ``asyncio.to_thread``: the test's own loop must stay free to
serve the Pool while the command waits on it. That is the production shape too — the REPL
thread and a witness are different schedulers.
"""

import asyncio

import pytest
from produce.witnesses import DROP, PASS, Pool

from heti.anchored import produce
from heti.tui.commands import run_line
from heti.tui.session import Session

from .conftest import uncolored_pill, uncolored_whois


@pytest.fixture
async def pool():
    running = await Pool(count=2).start()
    try:
        yield running
    finally:
        await running.stop()


@pytest.fixture
def box(home, passcode):
    with produce.Lockbox.create(path=home, passcode=passcode, timeout=8.0) as opened:
        yield opened


@pytest.fixture
def impatient(tmp_path, passcode):
    """A lockbox that gives up on a silent witness sooner, for the one test that waits on
    one — the produce suite's own 4 seconds, and the TUI has no timeout knob to pass."""
    with produce.Lockbox.create(path=str(tmp_path / "impatient"), passcode=passcode,
                                timeout=4.0) as opened:
        yield opened


@pytest.fixture
def stranger(tmp_path, passcode):
    """A second party, with its own lockbox — somebody else, not a mock of one."""
    with produce.Lockbox.create(path=str(tmp_path / "stranger"), passcode=passcode,
                                timeout=8.0) as opened:
        yield opened


async def introduce(stranger, pool, *, toad=2):
    """The other party's witnessed facet, and the OOBI a stranger would hand over."""
    witnesses = tuple([await stranger.learn_witness(oobi=pool.oobi(aid))
                       for aid in pool.aids])
    facet = await stranger.mint(witnesses=witnesses, toad=toad, alias="me")
    return facet, f"{pool.relays[witnesses[0]].url}oobi/{facet.aid}/witness/{witnesses[0]}"


async def _typed(line, session):
    """One command, off the loop this test is serving the witnesses from."""
    status = await asyncio.to_thread(run_line, line, session)
    return status, session.console.out.getvalue(), session.console.err.getvalue()


async def test_resolve_adds_the_contact_and_shows_it_unconfirmed(box, stranger, pool,
                                                                 console_factory):
    theirs, oobi = await introduce(stranger, pool)
    session = Session(console=console_factory())
    session.lockbox = box

    status, out, err = await _typed(f'resolve "{oobi}" --alias "the other party"', session)

    assert (status, err) == (0, "")
    assert out.startswith("the other party — somebody else's identifier, not yet confirmed.\n")
    assert f"\n{uncolored_whois(theirs.aid)}\n" in out, "the full AID, on its whois line"
    assert f"\n{oobi}\n" in out, "each OOBI on a line to itself"
    assert "starts unconfirmed; `confirm` records that a human checked." in out
    contact = box.facet(alias="the other party")
    assert contact.aid == theirs.aid
    assert contact.confirmed is False


async def test_resolve_without_an_alias_names_the_entry_by_its_identifier(box, stranger,
                                                                          pool,
                                                                          console_factory):
    theirs, oobi = await introduce(stranger, pool)
    session = Session(console=console_factory())
    session.lockbox = box

    status, out, _ = await _typed(f'resolve "{oobi}"', session)

    assert status == 0
    assert out.startswith(
        f"{theirs.aid} — somebody else's identifier, not yet confirmed.\n"
    ), "no alias was given, so nothing invents one"


async def test_resolve_passes_an_unanswered_oobi_through_untranslated(box, stranger, pool,
                                                                      console_factory):
    _, oobi = await introduce(stranger, pool)
    pool.set(pool.aids[0], DROP)
    session = Session(console=console_factory())
    session.lockbox = box

    status, out, err = await _typed(f'resolve "{oobi}"', session)

    assert (status, out) == (2, "")
    assert "e.env.oobi.timeout.r" in err
    assert "Retrying may help" in err
    assert box.facets() == (), "nothing was written, which is what makes the retry honest"


async def test_refresh_reports_the_movement_and_keeps_the_confirmation(box, stranger, pool,
                                                                       console_factory):
    theirs, oobi = await introduce(stranger, pool)
    contact = await box.add_other(oobi=oobi, alias="9-them-as-seller")
    contact.confirm()
    await theirs.rotate()
    session = Session(console=console_factory())
    session.lockbox = box

    status, out, err = await _typed("refresh 9-them-as-seller", session)

    assert (status, err) == (0, "")
    assert out == (
        "Refreshed 9-them-as-seller: sequence number 0 → 1.\n"
        "A refresh never changes whether the entry is confirmed: that records who is "
        "behind the identifier, not where it lives.\n"
    )
    assert contact.confirmed is True, "@6rhk39t8: a human confirmed who, not where"


async def test_contacts_includes_a_reachable_own_identifier_marked_as_own(box, pool,
                                                                          console_factory):
    """An own identifier joins the contacts once it has resolvable OOBIs — which takes a
    witness whose address is known, so this arm lives here rather than in the pure
    rendering module."""
    witnesses = tuple([await box.learn_witness(oobi=pool.oobi(aid)) for aid in pool.aids])
    mine = await box.mint(witnesses=witnesses, toad=2, alias="9-me-as-buyer")
    assert mine.oobis != (), "the precondition: the identifier is reachable"
    session = Session(console=console_factory())
    session.lockbox = box

    status, out, err = await _typed("contacts", session)

    assert (status, err) == (0, "")
    assert out == f"9-me-as-buyer  {uncolored_pill(mine.aid)}  own\n"


# --- V1b: learning where a witness lives, designating it, and finishing the receipts ---

async def test_witness_learns_where_one_lives_and_says_which_one_it_was(box, pool,
                                                                        console_factory):
    session = Session(console=console_factory())
    session.lockbox = box
    known = pool.aids[0]

    status, out, err = await _typed(f'witness "{pool.oobi(known)}"', session)

    assert (status, err) == (0, "")
    assert out == (
        "I know where that witness lives now.\n"
        "Its full identifier, on a line of its own:\n"
        f"{known}\n"
        "Designating it is a separate act, and a permanent one: name that identifier to "
        "`mint --witness` or `rotate --add`.\n"
    )


async def test_mint_designates_the_witnesses_the_session_learned(box, pool,
                                                                 console_factory):
    """The two commands meeting: an address learned by `witness` is what `mint` designates,
    and the identifier that results is reachable — which is what puts it in `contacts`."""
    learning = Session(console=console_factory())
    learning.lockbox = box
    for aid in pool.aids:
        assert (await _typed(f'witness "{pool.oobi(aid)}"', learning))[0] == 0

    minting = Session(console=console_factory())
    minting.lockbox = box
    named = " ".join(f"--witness {aid}" for aid in pool.aids)
    status, out, err = await _typed(f"mint --alias 9-me-as-buyer {named} --toad 2", minting)

    assert (status, err) == (0, "")
    mine = box.facet(alias="9-me-as-buyer")
    assert mine.key_state.witnesses == tuple(pool.aids)
    assert mine.key_state.witness_threshold == 2
    assert out.startswith("9-me-as-buyer — your own identifier.\n")
    assert f"\n{uncolored_whois(mine.aid)}\n" in out, "the full identifier, on its whois line"
    assert "Reachable at:" in out, "witnessed, so it has OOBIs to show"


async def test_publish_finishes_a_mint_that_fell_short_of_its_toad(impatient, pool,
                                                                   console_factory):
    """The one situation `publish` exists for. The mint refuses — and the identifier is in
    the key history either way, which is exactly why there is something left to finish."""
    witnesses = tuple([await impatient.learn_witness(oobi=pool.oobi(aid))
                       for aid in pool.aids])
    pool.set(witnesses[1], DROP)
    named = " ".join(f"--witness {aid}" for aid in witnesses)
    minting = Session(console=console_factory())
    minting.lockbox = impatient

    status, _, err = await _typed(f"mint --alias 9-me-as-buyer {named} --toad 2", minting)

    assert status == 2
    assert "e.state.pending.witness.r" in err
    assert impatient.facet(alias="9-me-as-buyer") is not None, "minted, and short of toad"

    waiting = Session(console=console_factory())
    waiting.lockbox = impatient
    status, out, err = await _typed("publish 9-me-as-buyer", waiting)

    assert (status, err) == (0, ""), "reporting where this got to is not itself a failure"
    assert out == (
        "9-me-as-buyer's latest key event needs 2 witness receipts.\n"
        "Publishing reached 1 of them, so the event is still short.\n"
        "Run `publish 9-me-as-buyer` again once the witnesses that did not answer are "
        "reachable; the event is in this lockbox's key history either way.\n"
    )

    pool.set(witnesses[1], PASS)
    finishing = Session(console=console_factory())
    finishing.lockbox = impatient
    status, out, err = await _typed("publish 9-me-as-buyer", finishing)

    assert (status, err) == (0, "")
    assert out == (
        "9-me-as-buyer's latest key event needs 2 witness receipts.\n"
        "Publishing reached 2 of them, so the event is fully witnessed.\n"
    )


async def test_a_witness_written_down_by_name_is_the_one_mint_designates(box, pool,
                                                                         console_factory):
    """The consequence @93zcwvcs names, end to end and against real witnesses.

    `witness <url>` learns an address, `remember` writes the identifier down under a name with
    nothing resolved, and `mint --witness wan` then designates *that* identifier — proved by the
    witness's own database holding a receipt for the event, rather than by heti reporting on
    itself. The second witness is named in full in the same line, so the two spellings are shown
    reaching one designation.
    """
    session = Session(console=console_factory())
    session.lockbox = box
    named, in_full = pool.aids
    for aid in pool.aids:
        assert (await _typed(f'witness "{pool.oobi(aid)}"', session))[0] == 0
    assert (await _typed(f"remember {named} wan", session))[0] == 0

    status, _, err = await _typed(
        f"mint --alias 9-me-as-buyer --witness wan --witness {in_full} --toad 2", session,
    )

    assert (status, err) == (0, "")
    mine = box.facet(alias="9-me-as-buyer")
    assert mine.key_state.witnesses == (named, in_full)
    assert mine.key_state.witness_threshold == 2

    # Both witnesses receipted, which is what says the alias designated a real one: a set of
    # two at a threshold of two cannot be met by anybody heti merely believes it named.
    finishing = Session(console=console_factory())
    finishing.lockbox = box
    _, out, _ = await _typed("publish 9-me-as-buyer", finishing)
    assert "Publishing reached 2 of them, so the event is fully witnessed.\n" in out


async def test_refresh_with_nothing_new_says_unchanged(box, stranger, pool,
                                                       console_factory):
    _, oobi = await introduce(stranger, pool)
    await box.add_other(oobi=oobi, alias="9-them-as-seller")
    session = Session(console=console_factory())
    session.lockbox = box

    status, out, _ = await _typed("refresh 9-them-as-seller", session)

    assert status == 0
    assert out.startswith("Refreshed 9-them-as-seller: sequence number unchanged at 0.\n")


async def test_restore_renders_what_it_could_not_carry_and_names_what_re_establishes_it(
        home, passcode, box, stranger, pool, tmp_path, console_factory):
    """V5's own reason for existing on a screen: a restore is not a pure inverse (@0sp4ygs0).

    Live witnesses, because the rows are exactly the things a witnessless lockbox has none of —
    a designated witness with an address, and a contact resolved over an OOBI. What the screen
    owes is one row each, named the way every other listing names a party, and the act that
    re-establishes each kind.
    """
    theirs, oobi = await introduce(stranger, pool)
    witnesses = tuple([await box.learn_witness(oobi=pool.oobi(aid)) for aid in pool.aids])
    await box.mint(witnesses=witnesses, toad=2, alias="9-me-as-buyer")
    await box.add_other(oobi=oobi, alias="9-them-as-seller")

    archive = str(tmp_path / "lockbox.zip")
    session = Session(console=console_factory(secrets=[passcode]))
    session.lockbox = box
    assert (await _typed(f"backup {archive}", session))[0] == 0
    session.lockbox.close()

    restoring = Session(console=console_factory(secrets=[passcode]))
    status, out, err = await _typed(f"restore {archive} {tmp_path / 'back'}", restoring)

    assert (status, err) == (0, "")
    assert "Establish these again:" in out
    assert "9-them-as-seller" in out and "contact" in out
    for witness in witnesses:
        assert witness in out, "a witness has no alias here, so it is named in full"
    assert "`refresh <alias>`" in out and "`witness <url>`" in out
    assert theirs.aid not in out.split("Establish these again:")[0]


async def test_two_lockboxes_carry_one_multisig_ceremony_through_to_a_complete_identifier(
        box, stranger, pool, tmp_path, console_factory):
    """The payoff row: propose here, review and join there, assemble back here.

    Two real lockboxes, because that is the shape a ceremony actually has and because a test
    that fakes a counterparty tests heti's imagination — the claim under test is precisely
    that two independent parties agree without talking. Live witnesses, because members learn
    each other's key state through witness-hosted OOBIs and the multisig's own inception is
    receipted like any other event.

    What the screens owe, and what is asserted: the joining member reads a configuration that
    names them and says nothing has moved; joining reports what it committed them to; and
    assembling says the identifier is complete rather than leaving a person to infer it.
    """
    witnesses = tuple([await box.learn_witness(oobi=pool.oobi(aid)) for aid in pool.aids])
    await stranger.learn_witness(oobi=pool.oobi(pool.aids[0]))
    await stranger.learn_witness(oobi=pool.oobi(pool.aids[1]))
    mine = await box.mint(witnesses=witnesses, toad=2, alias="9-marta-as-founder")
    theirs = await stranger.mint(witnesses=witnesses, toad=2, alias="9-tomas-as-cfo")
    await box.add_other(oobi=theirs.oobis[0], alias="9-tomas-as-cfo")
    await stranger.add_other(oobi=mine.oobis[0], alias="9-marta-as-founder")

    proposal, signature = str(tmp_path / "proposal.cesr"), str(tmp_path / "join.cesr")
    proposing = Session(console=console_factory())
    proposing.lockbox, proposing.active = box, mine
    designated = " ".join(f"--witness {witness}" for witness in witnesses)

    status, out, err = await _typed(
        f"multisig propose 9-the-board {proposal} --member 9-marta-as-founder "
        f"--member 9-tomas-as-cfo --threshold 2 {designated} --toad 2", proposing,
    )
    assert (status, err) == (0, ""), out
    assert "Acting as 9-marta-as-founder." in out

    joining = Session(console=console_factory())
    joining.lockbox, joining.active = stranger, theirs
    status, read, err = await _typed(f"multisig review {proposal}", joining)
    assert (status, err) == (0, ""), read
    assert "9-tomas-as-cfo among them" in read
    assert "keys unchanged" in read and "cannot tell" not in read
    assert f"Run `multisig join {proposal} <out-file>`" in read

    joined = Session(console=console_factory())
    joined.lockbox, joined.active = stranger, theirs
    status, out, err = await _typed(f"multisig join {proposal} {signature}", joined)
    assert (status, err) == (0, ""), out
    assert out.startswith("Acting as 9-tomas-as-cfo.\n")
    assert "which commits you to the identifier it derives" in out
    assert "It appears among your own identifiers from now on" in out

    assembling = Session(console=console_factory())
    assembling.lockbox, assembling.active = box, mine
    status, out, err = await _typed(
        f"multisig assemble 9-the-board {proposal} {signature}", assembling,
    )

    assert (status, err) == (0, ""), out
    assert "9-the-board is complete" in out
    assert box.facet(alias="9-the-board").complete is True


async def test_a_member_reading_a_rotation_that_removes_them_is_told_before_anything_else(
        box, stranger, pool, tmp_path, console_factory):
    """The screen a person meets when somebody else proposes taking their place away.

    Two lockboxes and live witnesses, because these are the two things one lockbox cannot
    produce: an artifact that *arrives* from another party, and a witness designation to change.
    The rotation ejects the joining member — no departure, no signature of theirs anywhere — and
    what their screen owes them is that fact in its second line rather than in a table.

    `--next-threshold 1` at inception is what makes an ejection lawful at all: a member left out
    of the new roster exposes no prior-next commitment, so the survivors must satisfy that
    threshold alone (`_demand_prior_next`, and the spec rule at spec-body.md:1479).
    """
    witnesses = tuple([await box.learn_witness(oobi=pool.oobi(aid)) for aid in pool.aids])
    for aid in pool.aids:
        await stranger.learn_witness(oobi=pool.oobi(aid))
    mine = await box.mint(witnesses=witnesses, toad=2, alias="9-marta-as-founder")
    theirs = await stranger.mint(witnesses=witnesses, toad=2, alias="9-tomas-as-cfo")
    await box.add_other(oobi=theirs.oobis[0], alias="9-tomas-as-cfo")
    await stranger.add_other(oobi=mine.oobis[0], alias="9-marta-as-founder")

    proposal, signature = str(tmp_path / "icp.cesr"), str(tmp_path / "join.cesr")
    designated = " ".join(f"--witness {witness}" for witness in witnesses)
    proposing = Session(console=console_factory())
    proposing.lockbox, proposing.active = box, mine
    assert (await _typed(
        f"multisig propose 9-the-board {proposal} --member 9-marta-as-founder "
        f"--member 9-tomas-as-cfo --threshold 2 --next-threshold 1 {designated} --toad 2",
        proposing,
    ))[0] == 0
    joining = Session(console=console_factory())
    joining.lockbox, joining.active = stranger, theirs
    assert (await _typed(f"multisig join {proposal} {signature}", joining))[0] == 0
    for party, active, first, second in ((box, mine, proposal, signature),
                                         (stranger, theirs, signature, proposal)):
        settling = Session(console=console_factory())
        settling.lockbox, settling.active = party, active
        assert (await _typed(
            f"multisig assemble 9-the-board {first} {second}", settling,
        ))[0] == 0
    # A group's new keys are its members' current keys, so both members rotate their own first.
    await mine.rotate()
    await theirs.rotate()

    rotation = str(tmp_path / "ejection.cesr")
    ejecting = Session(console=console_factory())
    ejecting.lockbox, ejecting.active = box, mine
    status, out, err = await _typed(
        f"multisig rotate 9-the-board {rotation} --member 9-marta-as-founder "
        f"--threshold 1 --cut {witnesses[1]} --toad 1", ejecting,
    )
    assert (status, err) == (0, ""), out

    reading = Session(console=console_factory())
    reading.lockbox, reading.active = stranger, theirs
    status, seen, err = await _typed(f"multisig review {rotation}", reading)

    assert (status, err) == (0, ""), seen
    assert seen.splitlines()[1] == (
        "It removes you from 9-the-board: you are not among the members it sets, and this "
        "event does not carry your key at all — so there is nothing here for you to sign, and "
        "nothing a signature of yours could do about it."
    ), seen
    assert f"It drops the witness {witnesses[1]}" in seen
    assert "1 of them must receipt every key event" in seen
    assert "Run `multisig join" not in seen


async def test_a_tel_ceremony_short_of_signatures_says_what_it_is_waiting_for(
        box, stranger, pool, tmp_path, console_factory):
    """The ordinary middle of a ceremony, which one lockbox cannot produce.

    A registry, an issuance and a revocation each ride on an entry in the group's key history,
    and until enough members have signed that entry nothing has happened at all: no registry,
    no credential, no revocation. Two real lockboxes are what makes that state reachable — with
    a two-of-two group, one member's own signature never meets the threshold — and the screen
    owes a person the difference between "in flight" and "done", per act.

    Run as one story rather than three, because each act needs the one before it to have
    settled: you cannot issue in a registry that is not open, or revoke what was never issued.
    """
    from keri.core import scheming

    witnesses = tuple([await box.learn_witness(oobi=pool.oobi(aid)) for aid in pool.aids])
    for aid in pool.aids:
        await stranger.learn_witness(oobi=pool.oobi(aid))
    mine = await box.mint(witnesses=witnesses, toad=2, alias="9-marta-as-founder")
    theirs = await stranger.mint(witnesses=witnesses, toad=2, alias="9-tomas-as-cfo")
    await box.add_other(oobi=theirs.oobis[0], alias="9-tomas-as-cfo")
    await stranger.add_other(oobi=mine.oobis[0], alias="9-marta-as-founder")
    schema = scheming.Schemer(sed={
        "$id": "", "type": "object", "title": "Membership",
        "properties": {"a": {"type": "object", "properties": {"grade": {"type": "string"}}}},
    }).raw
    for party in (box, stranger):
        party.learn_schema(raw=schema)
    said = box.schemas()[0].said

    def sitting(party, facet):
        session = Session(console=console_factory(answers=("gold", "yes")))
        session.lockbox, session.active = party, facet
        return session

    proposal, signature = str(tmp_path / "icp.cesr"), str(tmp_path / "join.cesr")
    designated = " ".join(f"--witness {witness}" for witness in witnesses)
    proposing = Session(console=console_factory())
    proposing.lockbox, proposing.active = box, mine
    assert (await _typed(
        f"multisig propose 9-the-board {proposal} --member 9-marta-as-founder "
        f"--member 9-tomas-as-cfo --threshold 2 --next-threshold 1 {designated} --toad 2",
        proposing,
    ))[0] == 0
    joining = Session(console=console_factory())
    joining.lockbox, joining.active = stranger, theirs
    assert (await _typed(f"multisig join {proposal} {signature}", joining))[0] == 0
    for party, active, first, second in ((box, mine, proposal, signature),
                                         (stranger, theirs, signature, proposal)):
        settling = Session(console=console_factory())
        settling.lockbox, settling.active = party, active
        assert (await _typed(
            f"multisig assemble 9-the-board {first} {second}", settling,
        ))[0] == 0
    # A group's new keys are its members' current keys, so both members rotate their own first.
    await mine.rotate()
    await theirs.rotate()

    rotation = str(tmp_path / "ejection.cesr")
    ejecting = Session(console=console_factory())
    ejecting.lockbox, ejecting.active = box, mine
    status, out, err = await _typed(
        f"multisig rotate 9-the-board {rotation} --member 9-marta-as-founder "
        f"--threshold 1 --cut {witnesses[1]} --toad 1", ejecting,
    )
    assert (status, err) == (0, ""), out

    reading = Session(console=console_factory())
    reading.lockbox, reading.active = stranger, theirs
    status, seen, err = await _typed(f"multisig review {rotation}", reading)

    assert (status, err) == (0, ""), seen
    assert seen.splitlines()[1] == (
        "It removes you from 9-the-board: you are not among the members it sets, and this "
        "event does not carry your key at all — so there is nothing here for you to sign, and "
        "nothing a signature of yours could do about it."
    ), seen
    assert f"It drops the witness {witnesses[1]}" in seen
    assert "1 of them must receipt every key event" in seen
    assert "Run `multisig join" not in seen


async def test_a_tel_ceremony_short_of_signatures_says_what_it_is_waiting_for(
        box, stranger, pool, tmp_path, console_factory):
    """The ordinary middle of a ceremony, which one lockbox cannot produce.

    A registry, an issuance and a revocation each ride on an entry in the group's key history,
    and until enough members have signed that entry nothing has happened at all: no registry,
    no credential, no revocation. Two real lockboxes are what makes that state reachable — with
    a two-of-two group, one member's own signature never meets the threshold — and the screen
    owes a person the difference between "in flight" and "done", per act.

    Run as one story rather than three, because each act needs the one before it to have
    settled: you cannot issue in a registry that is not open, or revoke what was never issued.
    """
    from keri.core import scheming

    witnesses = tuple([await box.learn_witness(oobi=pool.oobi(aid)) for aid in pool.aids])
    for aid in pool.aids:
        await stranger.learn_witness(oobi=pool.oobi(aid))
    mine = await box.mint(witnesses=witnesses, toad=2, alias="9-marta-as-founder")
    theirs = await stranger.mint(witnesses=witnesses, toad=2, alias="9-tomas-as-cfo")
    await box.add_other(oobi=theirs.oobis[0], alias="9-tomas-as-cfo")
    await stranger.add_other(oobi=mine.oobis[0], alias="9-marta-as-founder")
    schema = scheming.Schemer(sed={
        "$id": "", "type": "object", "title": "Membership",
        "properties": {"a": {"type": "object", "properties": {"grade": {"type": "string"}}}},
    }).raw
    for party in (box, stranger):
        party.learn_schema(raw=schema)
    said = box.schemas()[0].said

    def sitting(party, facet):
        session = Session(console=console_factory(answers=("gold", "yes")))
        session.lockbox, session.active = party, facet
        return session

    async def ceremony(name, line, alias):
        """Propose here, assemble alone — then join there and assemble with both."""
        proposal, signature = str(tmp_path / f"{name}.cesr"), str(tmp_path / f"{name}-in.cesr")
        status, out, err = await _typed(line.format(file=proposal), sitting(box, mine))
        assert (status, err) == (0, ""), out
        status, alone, err = await _typed(
            f"multisig assemble {alias} {proposal}", sitting(box, mine),
        )
        assert (status, err) == (0, ""), alone
        assert (await _typed(f"multisig join {proposal} {signature}",
                             sitting(stranger, theirs)))[0] == 0
        for party, facet, first, second in ((box, mine, proposal, signature),
                                            (stranger, theirs, signature, proposal)):
            status, out, err = await _typed(
                f"multisig assemble {alias} {first} {second}", sitting(party, facet),
            )
            assert (status, err) == (0, ""), out
        return alone, out

    proposal, signature = str(tmp_path / "icp.cesr"), str(tmp_path / "icp-in.cesr")
    designated = " ".join(f"--witness {witness}" for witness in witnesses)
    assert (await _typed(
        f"multisig propose 9-the-board {proposal} --member 9-marta-as-founder "
        f"--member 9-tomas-as-cfo --threshold 2 {designated} --toad 2", sitting(box, mine),
    ))[0] == 0
    assert (await _typed(f"multisig join {proposal} {signature}",
                         sitting(stranger, theirs)))[0] == 0
    for party, facet, first, second in ((box, mine, proposal, signature),
                                        (stranger, theirs, signature, proposal)):
        assert (await _typed(f"multisig assemble 9-the-board {first} {second}",
                             sitting(party, facet)))[0] == 0
    board = box.facet(alias="9-the-board")
    theirboard = stranger.facet(alias="9-the-board")

    async def as_the_group(name, line, alias):
        """The same ceremony, acting as the shared identifier rather than as one member."""
        proposal, signature = str(tmp_path / f"{name}.cesr"), str(tmp_path / f"{name}-in.cesr")
        status, out, err = await _typed(line.format(file=proposal), sitting(box, board))
        assert (status, err) == (0, ""), out
        status, alone, err = await _typed(
            f"multisig assemble {alias} {proposal}", sitting(box, board),
        )
        assert (status, err) == (0, ""), alone
        assert (await _typed(f"multisig join {proposal} {signature}",
                             sitting(stranger, theirboard)))[0] == 0
        for party, facet, first, second in ((box, board, proposal, signature),
                                            (stranger, theirboard, signature, proposal)):
            status, out, err = await _typed(
                f"multisig assemble {alias} {first} {second}", sitting(party, facet),
            )
            assert (status, err) == (0, ""), out
        return alone, out

    waiting, settled = await as_the_group(
        "registry", "multisig registry create {file} --alias 9-membership", "9-membership",
    )
    assert "That registry is not open yet" in waiting
    assert "9-the-board owns a new registry" in settled

    waiting, settled = await as_the_group(
        "issuance", f"multisig issue {said} {{file}} --to 9-tomas-as-cfo", "9-the-board",
    )
    assert "Nothing is issued yet" in waiting
    assert "9-the-board issued a credential jointly" in settled
    credential = box.facet(alias="9-the-board").registries()[0]

    said_acdc = board.review_group(
        proposal=open(str(tmp_path / "issuance.cesr"), "rb").read(),
    ).said_acdc
    # The fifth act, and the one `as_the_group` cannot carry: a grant's product is the only one
    # that leaves this lockbox, so assembling it takes `--out` and the other four refuse that
    # flag by name. Before the revocation, because a group cannot hand over what it has taken
    # back — and this is the only place the incomplete half of the grant screen is reachable,
    # since one lockbox can never produce a second member's endorsement (tick `6vtg`).
    handover, endorsed = str(tmp_path / "grant.cesr"), str(tmp_path / "grant-in.cesr")
    early, ready = str(tmp_path / "early.cesr"), str(tmp_path / "ready.cesr")
    assert (await _typed(
        f"multisig grant {said_acdc} --to 9-tomas-as-cfo {handover}", sitting(box, board),
    ))[0] == 0
    status, waiting, err = await _typed(
        f"multisig assemble 9-the-board {handover} --out {early}", sitting(box, board),
    )
    assert (status, err) == (0, ""), waiting
    assert "cannot be sent yet" in waiting
    assert (await _typed(f"multisig join {handover} {endorsed}",
                         sitting(stranger, theirboard)))[0] == 0
    status, settled, err = await _typed(
        f"multisig assemble 9-the-board {handover} {endorsed} --out {ready}",
        sitting(box, board),
    )
    assert (status, err) == (0, ""), settled
    assert "the file is ready to send" in settled

    waiting, settled = await as_the_group(
        "revocation", f"multisig revoke {said_acdc} {{file}}", "9-the-board",
    )
    assert "Nothing is revoked yet" in waiting
    assert "revoked that credential in" in settled
    assert credential.regid in settled or "9-membership" in settled
