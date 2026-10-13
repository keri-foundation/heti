"""V1b: the identifier lifecycle — witness, mint, publish, rotate, abandon, delegation.

Real lockboxes in tmp paths, the produce suite's own pattern; witnessless mint
(``witnesses=(), toad=0``) keeps everything here free of the network. That covers more of
this vertical than it did of V1a's: a *delegation* needs no witnesses either, so the whole
four-verb ceremony — request, approve, accept, and the rotation that needs approving all
over again — runs here between two real lockboxes with nothing faked and no harness. The
produce suite's K rows use live witnesses because they are also proving the delegator's
witness-signature obligations; this module is proving screens.

What genuinely needs a witness lives in ``test_network_commands.py``, the one Pool-based
module: learning where a witness lives, designating one at mint, and finishing a mint that
fell short of its toad.

The tests that reach the library's async verbs are written as synchronous functions,
because the command bridge runs ``asyncio.run`` on the calling thread and a test that
already holds a loop could never call it directly.
"""

from .conftest import RECOVERY

import contextlib
import io

from entviz.terminal import whois as entviz_whois

from heti.anchored import produce
from heti.anchored.produce.facets import OtherFacet
from heti.tui.commands import run_line
from heti.tui.console import Console
from heti.tui.session import Session

from .conftest import uncolored_whois

NONE = dict(witnesses=(), toad=0)
A_WITNESS = "B" + "M" * 43
"""A non-transferable AID, shaped the way a witness's is, that nothing has an address for."""


def _session(console_factory, box=None, **kwargs):
    session = Session(console=console_factory(**kwargs))
    session.lockbox = box
    return session


def _run(line, session):
    status = run_line(line, session)
    return status, session.console.out.getvalue(), session.console.err.getvalue()


# --- witness: an address is learned, and designating is a separate act ---

def test_witness_without_a_lockbox_is_refused(console_factory):
    status, _, err = _run("witness http://x/oobi/B/controller", _session(console_factory))
    assert status == 2
    assert "e.state.missing.session.lockbox.f" in err


def test_witness_wants_exactly_one_url(console_factory):
    for line in ("witness", "witness one two"):
        status, _, err = _run(line, _session(console_factory))
        assert status == 2, line
        assert "witness <url>" in err


def test_witness_translates_a_url_the_library_calls_a_contract_breach(home, passcode,
                                                                      console_factory):
    """The same door ``resolve`` uses: the library refuses a non-OOBI URL with a
    ``TypeError``, because its contract is with a programmer, and this dispatcher's
    contract is with a person typing."""
    with produce.Lockbox.create(recovery=RECOVERY, path=home, passcode=passcode) as box:
        status, _, err = _run("witness not-a-url", _session(console_factory, box))
        assert status == 2
        assert "e.input.format.command.f" in err
        assert "/oobi/<aid>[/<role>[/<eid>]]" in err


# --- mint: the shapes, refused before anything is created ---

def test_mint_without_a_lockbox_is_refused(console_factory):
    status, _, err = _run("mint", _session(console_factory))
    assert status == 2
    assert "e.state.missing.session.lockbox.f" in err


def test_mint_takes_flags_and_nothing_else(home, passcode, console_factory):
    with produce.Lockbox.create(recovery=RECOVERY, path=home, passcode=passcode) as box:
        status, _, err = _run("mint stray", _session(console_factory, box))
        assert status == 2
        assert "e.input.format.command.f" in err
        assert box.facets() == (), "nothing was created"


def test_mint_refuses_a_flag_it_does_not_have(home, passcode, console_factory):
    with produce.Lockbox.create(recovery=RECOVERY, path=home, passcode=passcode) as box:
        status, _, err = _run("mint --witnesses x", _session(console_factory, box))
        assert status == 2
        assert "--witnesses" in err


def test_mint_refuses_a_flag_with_nothing_after_it(home, passcode, console_factory):
    with produce.Lockbox.create(recovery=RECOVERY, path=home, passcode=passcode) as box:
        status, _, err = _run("mint --alias", _session(console_factory, box))
        assert status == 2
        assert "e.input.format.command.f" in err


def test_mint_refuses_the_same_single_flag_twice(home, passcode, console_factory):
    with produce.Lockbox.create(recovery=RECOVERY, path=home, passcode=passcode) as box:
        status, _, err = _run("mint --alias one --alias two", _session(console_factory, box))
        assert status == 2
        assert "twice" in err


def test_mint_refuses_a_threshold_that_is_not_a_whole_number(home, passcode,
                                                             console_factory):
    """Refused at this door, so the library's own contract door — a ``TypeError`` meant
    for a programmer — is never reached by a person typing."""
    with produce.Lockbox.create(recovery=RECOVERY, path=home, passcode=passcode) as box:
        for typed in ("--toad two", "--toad -1", "--toad 1.5"):
            status, _, err = _run(f"mint {typed}", _session(console_factory, box))
            assert status == 2, typed
            assert "e.input.format.command.f" in err


def test_mint_translates_the_librarys_demand_for_a_threshold(home, passcode,
                                                             console_factory):
    """heti computes no threshold on a caller's behalf, and says so through a
    ``TypeError``. A person gets the same refusal through the person-facing door."""
    with produce.Lockbox.create(recovery=RECOVERY, path=home, passcode=passcode) as box:
        status, _, err = _run(f"mint --witness {A_WITNESS}", _session(console_factory, box))
        assert status == 2
        assert "e.input.format.command.f" in err
        assert "toad" in err


def test_mint_refuses_a_witness_named_by_its_address(home, passcode, console_factory):
    with produce.Lockbox.create(recovery=RECOVERY, path=home, passcode=passcode) as box:
        status, _, err = _run("mint --witness http://witness.example/oobi/B/controller "
                              "--toad 1", _session(console_factory, box))
        assert status == 2
        assert "e.input.format.witness.url.f" in err
        assert "`witness <url>`" in err


def test_mint_names_a_witness_the_way_everything_else_is_named(home, passcode,
                                                               console_factory):
    """The shared resolver: an alias this lockbox holds resolves to the identifier behind
    it, and the refusal that follows names that identifier — which is what proves the
    resolution happened before the library was asked anything."""
    with produce.Lockbox.create(recovery=RECOVERY, path=home, passcode=passcode) as box:
        OtherFacet(lockbox=box, aid=A_WITNESS).rename(alias="the-witness")
        status, _, err = _run("mint --witness the-witness --toad 1",
                              _session(console_factory, box))
        assert status == 2
        assert "e.state.missing.endpoint.f" in err
        assert A_WITNESS in err


def test_mint_passes_an_unknown_witness_through_to_the_librarys_own_judgment(home, passcode,
                                                                             console_factory):
    with produce.Lockbox.create(recovery=RECOVERY, path=home, passcode=passcode) as box:
        status, _, err = _run("mint --witness nonsense --toad 1",
                              _session(console_factory, box))
        assert status == 2
        assert "e.input.format.witness.aid.f" in err


def test_mint_refuses_a_threshold_no_witness_set_could_meet(home, passcode,
                                                            console_factory):
    with produce.Lockbox.create(recovery=RECOVERY, path=home, passcode=passcode) as box:
        status, _, err = _run("mint --toad 2", _session(console_factory, box))
        assert status == 2
        assert "e.input.range.toad.f" in err


# --- mint: what it creates, and the screen it shows ---

def test_mint_shows_the_whole_entry_it_created(home, passcode, console_factory,
                                               assert_plain_parity):
    """Unlike every V1a screen this one is not a read: each rendering mints a different
    identifier, so the identifier and the pill drawn from it are normalized out of both
    renderings before they are compared. The property under test is unaffected — the
    substitution is the same on each side — and the screen names the value exactly once,
    on the whois line, which is what the golden below asserts (@52lcyt3r).

    The normalization runs after the escapes are stripped, because a painted whois line
    breaks the value into spans and no substitution could find it there."""
    with produce.Lockbox.create(recovery=RECOVERY, path=home, passcode=passcode) as box:
        minted = []

        def render(color):
            before = {facet.aid for facet in box.facets()}
            session = _session(console_factory, box, color=color)
            assert run_line("mint --alias 9-me-as-buyer", session) == 0
            (made,) = {facet.aid for facet in box.facets()} - before
            minted.append(made)
            return session.console.out.getvalue()

        def normalize(text):
            # Runs over BOTH rungs, which no longer draw the same glyphs, so each form is
            # substituted out by name (`this.i` @j8j0tlw0).
            for made in minted:
                text = text.replace(entviz_whois(made).plain, "<whois line>")
                text = text.replace(uncolored_whois(made), "<whois line>")
                text = text.replace(made, "<identifier>")
            return text

        plain = assert_plain_parity(render, normalize)
        assert plain == (
            "9-me-as-buyer — your own identifier.\n"
            "<whois line>\n"
            "No OOBIs are on record for it.\n"
            "An alias carries no security claim; compare the full value, never a piece "
            "of it.\n"
        )


def test_mint_without_an_alias_names_the_identifier_by_itself(home, passcode,
                                                              console_factory):
    with produce.Lockbox.create(recovery=RECOVERY, path=home, passcode=passcode) as box:
        status, out, err = _run("mint", _session(console_factory, box))
        assert (status, err) == (0, "")
        made = box.facets()[0]
        assert made.alias is None
        assert out.startswith(f"{made.aid} — your own identifier.\n")


def test_mint_takes_an_alias_with_spaces_in_it(home, passcode, console_factory):
    with produce.Lockbox.create(recovery=RECOVERY, path=home, passcode=passcode) as box:
        status, out, _ = _run('mint --alias "Marta at Acme"', _session(console_factory, box))
        assert status == 0
        assert out.startswith("Marta at Acme — your own identifier.\n")
        assert box.facet(alias="Marta at Acme") is not None


def test_mint_can_forbid_delegating_for_good(home, passcode, console_factory):
    with produce.Lockbox.create(recovery=RECOVERY, path=home, passcode=passcode) as box:
        status, _, err = _run("mint --alias 9-root --do-not-delegate",
                              _session(console_factory, box))
        assert (status, err) == (0, "")
        assert "DND" in box.facet(alias="9-root").key_state.traits


def test_mint_against_a_delegator_says_what_it_is_waiting_for(home, passcode,
                                                              console_factory):
    with produce.Lockbox.create(recovery=RECOVERY, path=home, passcode=passcode) as box:
        top = _mine(box, "boss")
        status, out, err = _run("mint --alias 9-sub --delegator boss",
                                _session(console_factory, box))
        assert (status, err) == (0, "")
        sub = box.facet(alias="9-sub")
        assert sub.key_state.delegator == top.aid
        assert sub.approved is False
        assert out.endswith(
            "This identifier awaits its delegator's approval, and nothing signed under it "
            "can be verified until that approval arrives.\n"
            "Send the request with `delegation request 9-sub <file>`, and finish with "
            "`delegation accept 9-sub <file>` when your delegator answers.\n"
        )


def test_mint_names_a_delegator_by_alias_or_by_prefix(home, passcode, console_factory):
    with produce.Lockbox.create(recovery=RECOVERY, path=home, passcode=passcode) as box:
        top = _mine(box, "boss")
        status, _, err = _run(f"mint --alias 9-sub --delegator {top.aid[:8]}",
                              _session(console_factory, box))
        assert (status, err) == (0, "")
        assert box.facet(alias="9-sub").key_state.delegator == top.aid


def test_mint_refuses_a_delegator_this_lockbox_has_never_heard_of(home, passcode,
                                                                  console_factory):
    """A delegator must be somebody this lockbox holds an entry for. keripy answers a
    delegator that is not an AID with a ``ValidationError`` rather than a refusal heti
    could render, so the resolution happens here and fails closed."""
    with produce.Lockbox.create(recovery=RECOVERY, path=home, passcode=passcode) as box:
        status, _, err = _run("mint --delegator nobody", _session(console_factory, box))
        assert status == 2
        assert "e.state.missing.facet.f" in err
        assert box.facets() == ()


# --- publish: finishing a mint that fell short of its toad ---

def test_publish_without_a_lockbox_is_refused(console_factory):
    status, _, err = _run("publish mine", _session(console_factory))
    assert status == 2
    assert "e.state.missing.session.lockbox.f" in err


def test_publish_wants_an_alias(console_factory):
    status, _, err = _run("publish", _session(console_factory))
    assert status == 2
    assert "publish <alias>" in err


def test_publish_of_somebody_elses_identifier_is_refused(home, passcode, console_factory):
    with produce.Lockbox.create(recovery=RECOVERY, path=home, passcode=passcode) as box:
        OtherFacet(lockbox=box, aid=A_WITNESS).rename(alias="9-them-as-seller")
        status, _, err = _run("publish 9-them-as-seller", _session(console_factory, box))
        assert status == 2
        assert "e.state.conflict.facet.theirs.f" in err


def test_publish_of_nobody_is_the_librarys_own_refusal(home, passcode, console_factory):
    with produce.Lockbox.create(recovery=RECOVERY, path=home, passcode=passcode) as box:
        status, _, err = _run("publish gone", _session(console_factory, box))
        assert status == 2
        assert "e.state.missing.facet.f" in err


def test_publish_reports_what_the_event_needs_and_what_it_reached(home, passcode,
                                                                  console_factory,
                                                                  assert_plain_parity):
    """A witnessless identifier needs nothing and has everything, which is the same
    report as a satisfied witnessed one — the count is the answer either way. Each
    rendering gets its own lockbox, so the two are over identical state."""
    def render(color):
        with produce.Lockbox.create(recovery=RECOVERY, path=f"{home}-{color}", passcode=passcode) as box:
            _mine(box, "9-me-as-buyer")
            session = _session(console_factory, box, color=color)
            assert run_line("publish 9-me-as-buyer", session) == 0
            return session.console.out.getvalue()

    assert assert_plain_parity(render) == (
        "9-me-as-buyer's latest key event needs 0 witness receipts.\n"
        "Publishing reached 0 of them, so the event is fully witnessed.\n"
    )


# --- rotate: silence means as before, and the capacity is on screen ---

def test_rotate_without_a_lockbox_is_refused(console_factory):
    status, _, err = _run("rotate mine", _session(console_factory))
    assert status == 2
    assert "e.state.missing.session.lockbox.f" in err


def test_rotate_wants_an_alias(console_factory):
    status, _, err = _run("rotate", _session(console_factory))
    assert status == 2
    assert "rotate <alias>" in err


def test_rotate_of_somebody_elses_identifier_is_refused(home, passcode, console_factory):
    with produce.Lockbox.create(recovery=RECOVERY, path=home, passcode=passcode) as box:
        OtherFacet(lockbox=box, aid=A_WITNESS).rename(alias="9-them-as-seller")
        status, _, err = _run("rotate 9-them-as-seller", _session(console_factory, box))
        assert status == 2
        assert "e.state.conflict.facet.theirs.f" in err


def test_rotate_carries_the_witnesses_forward_and_echoes_the_capacity(home, passcode,
                                                                      console_factory,
                                                                      assert_plain_parity):
    def render(color):
        with produce.Lockbox.create(recovery=RECOVERY, path=f"{home}-{color}", passcode=passcode) as box:
            _mine(box, "9-me-as-buyer")
            session = _session(console_factory, box, color=color)
            assert run_line("rotate 9-me-as-buyer", session) == 0
            return session.console.out.getvalue()

    assert assert_plain_parity(render) == (
        "Acting as 9-me-as-buyer.\n"
        "Rotated 9-me-as-buyer to sequence number 1.\n"
        "Signing keys: 1, threshold 1\n"
        "Witnesses: 0, threshold 0 — carried forward, because silence means as before.\n"
    )


def test_rotate_says_when_the_witness_posture_was_asked_for(home, passcode,
                                                            console_factory):
    with produce.Lockbox.create(recovery=RECOVERY, path=home, passcode=passcode) as box:
        _mine(box, "9-me-as-buyer")
        status, out, err = _run("rotate 9-me-as-buyer --toad 0",
                                _session(console_factory, box))
        assert (status, err) == (0, "")
        assert out.endswith("Witnesses: 0, threshold 0 — as you asked.\n")


def test_rotate_refuses_a_witness_named_by_its_address(home, passcode, console_factory):
    with produce.Lockbox.create(recovery=RECOVERY, path=home, passcode=passcode) as box:
        _mine(box, "9-me-as-buyer")
        status, _, err = _run("rotate 9-me-as-buyer --add http://w.example/oobi/B/controller",
                              _session(console_factory, box))
        assert status == 2
        assert "e.input.format.witness.url.f" in err


def test_rotate_refuses_cutting_a_witness_that_was_never_designated(home, passcode,
                                                                    console_factory):
    with produce.Lockbox.create(recovery=RECOVERY, path=home, passcode=passcode) as box:
        _mine(box, "9-me-as-buyer")
        status, _, err = _run(f"rotate 9-me-as-buyer --cut {A_WITNESS}",
                              _session(console_factory, box))
        assert status == 2
        assert "e.input.format.witness.absent.f" in err


def test_rotate_refuses_a_threshold_that_is_not_a_whole_number(home, passcode,
                                                               console_factory):
    with produce.Lockbox.create(recovery=RECOVERY, path=home, passcode=passcode) as box:
        _mine(box, "9-me-as-buyer")
        status, _, err = _run("rotate 9-me-as-buyer --toad half",
                              _session(console_factory, box))
        assert status == 2
        assert "e.input.format.command.f" in err


def test_rotate_refuses_a_flag_it_does_not_have(home, passcode, console_factory):
    with produce.Lockbox.create(recovery=RECOVERY, path=home, passcode=passcode) as box:
        _mine(box, "9-me-as-buyer")
        status, _, err = _run("rotate 9-me-as-buyer --keys 3", _session(console_factory, box))
        assert status == 2
        assert "--keys" in err


def test_rotate_of_an_abandoned_identifier_is_the_librarys_own_refusal(home, passcode,
                                                                       console_factory):
    import asyncio

    with produce.Lockbox.create(recovery=RECOVERY, path=home, passcode=passcode) as box:
        asyncio.run(_mine(box, "done").abandon())
        status, _, err = _run("rotate done", _session(console_factory, box))
        assert status == 2
        assert "e.state.conflict.abandoned.f" in err


def test_rotate_of_a_delegated_identifier_says_it_needs_approving_again(home, tmp_path,
                                                                        passcode,
                                                                        console_factory):
    """Every delegated establishment event is sealed, not just the first (produce's K7), so
    the screen says what the rotation is now waiting for and who has it."""
    with produce.Lockbox.create(recovery=RECOVERY, path=home, passcode=passcode) as box, \
            produce.Lockbox.create(recovery=RECOVERY, path=str(tmp_path / "boss"), passcode=passcode) as boss:
        _approved_delegatee(box, boss, "9-sub")
        status, out, err = _run("rotate 9-sub", _session(console_factory, box))
        assert (status, err) == (0, "")
        assert box.facet(alias="9-sub").approved is False
        assert out.endswith(
            "This rotation is an establishment event of its own, so it awaits your "
            "delegator's approval all over again.\n"
            "Send the request with `delegation request 9-sub <file>`, and finish with "
            "`delegation accept 9-sub <file>` when your delegator answers.\n"
        )


# --- abandon: one way, no undo, and a word to type ---

def test_abandon_without_a_lockbox_is_refused(console_factory):
    status, _, err = _run("abandon mine", _session(console_factory))
    assert status == 2
    assert "e.state.missing.session.lockbox.f" in err


def test_abandon_wants_an_alias(console_factory):
    status, _, err = _run("abandon", _session(console_factory))
    assert status == 2
    assert "abandon <alias>" in err


def test_abandon_of_somebody_elses_identifier_is_refused(home, passcode, console_factory):
    with produce.Lockbox.create(recovery=RECOVERY, path=home, passcode=passcode) as box:
        OtherFacet(lockbox=box, aid=A_WITNESS).rename(alias="9-them-as-seller")
        status, _, err = _run("abandon 9-them-as-seller", _session(console_factory, box))
        assert status == 2
        assert "e.state.conflict.facet.theirs.f" in err


def test_abandon_walks_the_ceremony_and_gives_the_identifier_up(home, passcode,
                                                                console_factory,
                                                                assert_plain_parity):
    prompts = []

    def render(color):
        with produce.Lockbox.create(recovery=RECOVERY, path=f"{home}-{color}", passcode=passcode) as box:
            _mine(box, "9-me-as-buyer")
            session = _session(console_factory, box, color=color,
                               answers=["abandoned"], prompts=prompts)
            assert run_line("abandon 9-me-as-buyer", session) == 0
            assert box.facet(alias="9-me-as-buyer").key_state.abandoned is True
            return session.console.out.getvalue()

    assert assert_plain_parity(render) == (
        "Acting as 9-me-as-buyer.\n"
        "Abandoning 9-me-as-buyer commits it to no next keys at all: it can never rotate, "
        "anchor or delegate again, and no later key event will ever be accepted into its "
        "history.\n"
        "Nothing in KERI undoes this — not you, not a witness, not a new key.\n"
        "Abandoned 9-me-as-buyer at sequence number 1.\n"
        "It can still sign, and every verifier now sees an identifier whose history ended "
        "there.\n"
    )
    assert prompts == ["Type the word abandoned to go through with it: ",
                       "Recovery code: "] * 2


def test_abandon_requires_the_exact_word(home, passcode, console_factory):
    with produce.Lockbox.create(recovery=RECOVERY, path=home, passcode=passcode) as box:
        _mine(box, "9-me-as-buyer")
        for typed in ("Abandoned", " abandoned ", "abandon", "y", ""):
            session = _session(console_factory, box, answers=[typed])
            status, _, err = _run("abandon 9-me-as-buyer", session)
            assert status == 2, typed
            assert "e.input.missing.confirmation.abandoned.f" in err
        assert box.facet(alias="9-me-as-buyer").key_state.abandoned is False


def test_abandon_treats_the_end_of_input_as_declining(home, passcode):
    with produce.Lockbox.create(recovery=RECOVERY, path=home, passcode=passcode) as box:
        _mine(box, "9-me-as-buyer")

        def gone(prompt):
            raise EOFError

        console = Console(out=io.StringIO(), err=io.StringIO(), ask=gone)
        session = Session(console=console)
        session.lockbox = box
        assert run_line("abandon 9-me-as-buyer", session) == 2
        assert "e.input.missing.confirmation.abandoned.f" in console.err.getvalue()
        assert box.facet(alias="9-me-as-buyer").key_state.abandoned is False


def test_abandon_of_an_identifier_already_given_up_asks_nothing(home, passcode,
                                                                console_factory):
    """The library refuses the mutation anyway, and asking a question whose answer cannot
    matter is worse than refusing early: the refusal is the library's own code, raised
    here so no ceremony is walked for nothing."""
    import asyncio

    with produce.Lockbox.create(recovery=RECOVERY, path=home, passcode=passcode) as box:
        asyncio.run(_mine(box, "done").abandon())
        prompts = []
        session = _session(console_factory, box, answers=["abandoned"], prompts=prompts)
        status, out, err = _run("abandon done", session)
        assert (status, out) == (2, "")
        assert "e.state.conflict.abandoned.f" in err
        assert prompts == []


# --- delegation: two parties, two files, and no transport of heti's own ---

def test_delegation_wants_one_of_its_three_ceremonies(console_factory):
    for line in ("delegation", "delegation sign a b"):
        status, _, err = _run(line, _session(console_factory))
        assert status == 2, line
        assert "e.input.format.command.f" in err
        assert "request" in err and "approve" in err and "accept" in err


def test_delegation_request_wants_an_alias_and_a_file(console_factory):
    for line in ("delegation request", "delegation request only",
                 "delegation request a b c"):
        status, _, err = _run(line, _session(console_factory))
        assert status == 2, line
        assert "delegation request <alias> <file>" in err


def test_delegation_request_without_a_lockbox_is_refused(tmp_path, console_factory):
    status, _, err = _run(f"delegation request 9-sub {tmp_path / 'r'}",
                          _session(console_factory))
    assert status == 2
    assert "e.state.missing.session.lockbox.f" in err


def test_delegation_request_of_somebody_elses_identifier_is_refused(home, tmp_path,
                                                                    passcode,
                                                                    console_factory):
    with produce.Lockbox.create(recovery=RECOVERY, path=home, passcode=passcode) as box:
        OtherFacet(lockbox=box, aid=A_WITNESS).rename(alias="9-them-as-seller")
        status, _, err = _run(f"delegation request 9-them-as-seller {tmp_path / 'r'}",
                              _session(console_factory, box))
        assert status == 2
        assert "e.state.conflict.facet.theirs.f" in err


def test_delegation_request_of_an_identifier_with_no_delegator_is_refused(home, tmp_path,
                                                                          passcode,
                                                                          console_factory):
    with produce.Lockbox.create(recovery=RECOVERY, path=home, passcode=passcode) as box:
        _mine(box, "9-root")
        target = tmp_path / "request.cesr"
        status, _, err = _run(f"delegation request 9-root {target}",
                              _session(console_factory, box))
        assert status == 2
        assert "e.state.conflict.not-delegated.f" in err
        assert not target.exists(), "nothing is written for a ceremony that never starts"


def test_delegation_request_writes_the_bytes_and_names_the_next_step(tmp_path, passcode,
                                                                     console_factory,
                                                                     assert_plain_parity):
    """A request is a read of a key history, so both renderings are over one identifier —
    only the path they write to differs, and it is normalized out along with the length,
    which the test below pins against the library's own bytes."""
    with _ceremony(tmp_path, passcode) as (box, _, _, sub):
        def render(color):
            target = tmp_path / f"request-{color}.cesr"
            session = _session(console_factory, box, color=color)
            assert run_line(f"delegation request 9-sub {target}", session) == 0
            return (session.console.out.getvalue()
                    .replace(str(target), "<file>")
                    .replace(str(len(sub.approval_request())), "<n>"))

        assert assert_plain_parity(render) == (
            "Wrote <n> bytes to <file>.\n"
            "That file is your delegator's to approve. When they hand one back, finish "
            "with `delegation accept 9-sub <file>`.\n"
        )


def test_delegation_request_writes_exactly_what_the_library_produced(tmp_path, passcode,
                                                                     console_factory):
    with _ceremony(tmp_path, passcode) as (box, _, _, sub):
        target = tmp_path / "request.cesr"
        status, out, err = _run(f"delegation request 9-sub {target}",
                                _session(console_factory, box))
        assert (status, err) == (0, "")
        assert target.read_bytes() == sub.approval_request()
        assert out.startswith(f"Wrote {len(sub.approval_request())} bytes to {target}.\n")


def test_delegation_request_will_not_write_over_a_file_unless_told_to(tmp_path, passcode,
                                                                      console_factory):
    with _ceremony(tmp_path, passcode) as (box, _, _, sub):
        target = tmp_path / "request.cesr"
        target.write_bytes(b"somebody else's ceremony")
        status, _, err = _run(f"delegation request 9-sub {target}",
                              _session(console_factory, box))
        assert status == 2
        assert "e.state.conflict.file.f" in err
        assert "--force" in err
        assert target.read_bytes() == b"somebody else's ceremony"

        status, _, err = _run(f"delegation request 9-sub {target} --force",
                              _session(console_factory, box))
        assert (status, err) == (0, "")
        assert target.read_bytes() == sub.approval_request()


def test_delegation_request_reports_a_path_the_filesystem_refuses(tmp_path, passcode,
                                                                  console_factory):
    with _ceremony(tmp_path, passcode) as (box, _, _, _):
        target = tmp_path / "nowhere" / "request.cesr"
        status, _, err = _run(f"delegation request 9-sub {target}",
                              _session(console_factory, box))
        assert status == 2
        assert "e.env.filesystem.f" in err
        assert not target.parent.exists(), "the path given is the only path written"


def test_delegation_approve_wants_two_files(console_factory):
    for line in ("delegation approve", "delegation approve one",
                 "delegation approve a b c"):
        status, _, err = _run(line, _session(console_factory))
        assert status == 2, line
        assert "delegation approve <in-file> <out-file>" in err


def test_delegation_approve_without_an_active_identifier_is_refused(tmp_path, passcode,
                                                                    console_factory):
    with _ceremony(tmp_path, passcode) as (_, boss, _, _):
        session = _session(console_factory, boss)
        status, _, err = _run(f"delegation approve {tmp_path / 'a'} {tmp_path / 'b'}",
                              session)
        assert status == 2
        assert "e.state.missing.session.facet.f" in err


def test_delegation_approve_reports_a_request_file_that_is_not_there(tmp_path, passcode,
                                                                     console_factory):
    with _ceremony(tmp_path, passcode) as (_, boss, top, _):
        session = _session(console_factory, boss)
        session.active = top
        status, _, err = _run(f"delegation approve {tmp_path / 'gone'} {tmp_path / 'out'}",
                              session)
        assert status == 2
        assert "e.env.filesystem.f" in err


def test_delegation_approve_echoes_the_capacity_and_writes_the_approval(tmp_path, passcode,
                                                                        console_factory,
                                                                        assert_plain_parity):
    """Approving is an act of the identifier one is acting as, so the capacity is on
    screen. Each rendering gets its own pair of lockboxes, because sealing a request
    changes the delegator's own key history."""
    def render(color):
        with _ceremony(tmp_path / str(color), passcode) as (_, boss, top, sub):
            source = tmp_path / f"request-{color}.cesr"
            source.write_bytes(sub.approval_request())
            target = tmp_path / f"approval-{color}.cesr"
            session = _session(console_factory, boss, color=color)
            session.active = top
            assert run_line(f"delegation approve {source} {target}", session) == 0
            return (session.console.out.getvalue()
                    .replace(str(target), "<file>")
                    .replace(str(target.stat().st_size), "<n>"))

    assert assert_plain_parity(render) == (
        "Acting as boss.\n"
        "Wrote <n> bytes to <file>.\n"
        "That file is the approval. The identifier that asked for it takes it up with "
        "`delegation accept`.\n"
    )


def test_delegation_approve_refuses_bytes_that_ask_nothing_of_a_delegator(tmp_path,
                                                                          passcode,
                                                                          console_factory):
    with _ceremony(tmp_path, passcode) as (_, boss, top, _):
        source = tmp_path / "rubbish.cesr"
        source.write_bytes(b"-_AAABAAnot a KERI event at all")
        target = tmp_path / "approval.cesr"
        session = _session(console_factory, boss)
        session.active = top
        status, _, err = _run(f"delegation approve {source} {target}", session)
        assert status == 2
        assert "e.input.format.request.f" in err
        assert not target.exists(), "nothing is written for an approval that never happened"


def test_delegation_approve_refuses_a_request_that_names_another_delegator(tmp_path,
                                                                           passcode,
                                                                           console_factory):
    import asyncio

    with _ceremony(tmp_path, passcode) as (_, boss, _, sub):
        other = asyncio.run(boss.mint(alias="other", **NONE))
        source = tmp_path / "request.cesr"
        source.write_bytes(sub.approval_request())
        session = _session(console_factory, boss)
        session.active = other
        status, _, err = _run(f"delegation approve {source} {tmp_path / 'out'}", session)
        assert status == 2
        assert "e.state.conflict.delegator.f" in err


def test_delegation_accept_wants_an_alias_and_a_file(console_factory):
    for line in ("delegation accept", "delegation accept only", "delegation accept a b c"):
        status, _, err = _run(line, _session(console_factory))
        assert status == 2, line
        assert "delegation accept <alias> <file>" in err


def test_delegation_accept_of_an_identifier_with_no_delegator_is_refused(home, tmp_path,
                                                                         passcode,
                                                                         console_factory):
    with produce.Lockbox.create(recovery=RECOVERY, path=home, passcode=passcode) as box:
        _mine(box, "9-root")
        source = tmp_path / "approval.cesr"
        source.write_bytes(b"-_AAABAA")
        status, _, err = _run(f"delegation accept 9-root {source}",
                              _session(console_factory, box))
        assert status == 2
        assert "e.state.conflict.not-delegated.f" in err


def test_delegation_accept_of_a_key_history_that_seals_nothing_is_still_pending(tmp_path,
                                                                                passcode,
                                                                                console_factory):
    with _ceremony(tmp_path, passcode) as (box, _, top, sub):
        source = tmp_path / "not-an-approval.cesr"
        source.write_bytes(top.kel())
        status, _, err = _run(f"delegation accept 9-sub {source}",
                              _session(console_factory, box))
        assert status == 2
        assert "e.state.pending.approval.r" in err
        assert sub.approved is False


def test_delegation_accept_takes_up_the_approval_and_says_so(tmp_path, passcode,
                                                             console_factory,
                                                             assert_plain_parity):
    def render(color):
        with _ceremony(tmp_path / str(color), passcode) as (box, _, top, sub):
            import asyncio

            source = tmp_path / f"approval-{color}.cesr"
            source.write_bytes(asyncio.run(top.approve(request=sub.approval_request())))
            session = _session(console_factory, box, color=color)
            assert run_line(f"delegation accept 9-sub {source}", session) == 0
            assert sub.approved is True
            return session.console.out.getvalue()

    assert assert_plain_parity(render) == (
        "9-sub took up the approval: its delegator has sealed its latest key event.\n"
        "Approved: yes.\n"
    )


def test_the_whole_ceremony_runs_over_two_lockboxes_and_two_files(tmp_path, passcode,
                                                                  console_factory):
    """The vertical, end to end and typed: a delegated mint, a request carried by file, an
    approval carried back, and an identifier that can sign at the end of it. Both parties
    are real lockboxes; heti carries nothing between them, which is the point (@8vhr5458).
    """
    with produce.Lockbox.create(recovery=RECOVERY, path=str(tmp_path / "mine"), passcode=passcode) as box, \
            produce.Lockbox.create(recovery=RECOVERY, path=str(tmp_path / "boss"), passcode=passcode) as boss:
        top = _mine(boss, "boss")
        theirs = _session(console_factory, boss)
        theirs.active = top
        ours = _session(console_factory, box)
        # The delegator's identifier reaches our lockbox the way any other party's would,
        # short of the network: what a `resolve` would have written, written here.
        OtherFacet(lockbox=box, aid=top.aid).rename(alias="the-boss")

        request, approval = tmp_path / "request.cesr", tmp_path / "approval.cesr"
        assert run_line("mint --alias 9-sub --delegator the-boss", ours) == 0
        assert run_line(f"delegation request 9-sub {request}", ours) == 0
        assert run_line(f"delegation approve {request} {approval}", theirs) == 0
        assert run_line(f"delegation accept 9-sub {approval}", ours) == 0

        sub = box.facet(alias="9-sub")
        assert sub.approved is True
        assert sub.sign(data=b"now this means something")
        assert ours.console.err.getvalue() == ""
        assert theirs.console.err.getvalue() == ""

        assert run_line("status 9-sub", ours) == 0
        assert "Approved: yes.\n" in ours.console.out.getvalue()


@contextlib.contextmanager
def _ceremony(where, passcode):
    """Two lockboxes and an unapproved delegated identifier: where a ceremony starts.

    Two, because a delegation between two facets of one lockbox is not the shape the
    library's approval path reads: keripy accepts a locally owned delegated event rather
    than escrowing it as delegable, and the delegable escrow is where `approve` looks.
    """
    where.mkdir(parents=True, exist_ok=True)  # heti never creates a parent for itself
    with produce.Lockbox.create(recovery=RECOVERY, path=str(where / "mine"), passcode=passcode) as box, \
            produce.Lockbox.create(recovery=RECOVERY, path=str(where / "boss"), passcode=passcode) as boss:
        top = _mine(boss, "boss")
        import asyncio

        sub = asyncio.run(box.mint(alias="9-sub", delegator=top.aid, **NONE))
        yield box, boss, top, sub


def _mine(box, alias):
    """One own identifier, minted the library's own way — the fixture the screens act on."""
    import asyncio

    return asyncio.run(box.mint(alias=alias, **NONE))


def _approved_delegatee(box, boss, alias):
    """A delegated identifier of ours, approved by a delegator in somebody else's lockbox.

    Two lockboxes, because a delegation between two facets of one lockbox is not the shape
    the library's approval path reads: keripy accepts a locally owned delegated event
    rather than escrowing it as delegable, and the escrow is where `approve` looks.
    """
    import asyncio

    top = asyncio.run(boss.mint(alias="boss", **NONE))
    sub = asyncio.run(box.mint(alias=alias, delegator=top.aid, **NONE))
    asyncio.run(sub.accept(approval=asyncio.run(top.approve(request=sub.approval_request()))))
    return top, sub
