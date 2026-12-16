"""U6: the command surface — every verb, its refusals, and the screens it paints.

Real lockboxes in tmp paths throughout, the produce suite's own pattern; witnessless mint
(``witnesses=(), toad=0``) keeps own facets cheap. The one construction that goes through
a non-public door is the other-party contact: ``add_other`` needs a network, so the test
builds an ``OtherFacet`` directly and gives it an alias, which puts the contact in the
same store the resolved path would use.
"""

from .conftest import PASSCODE_SHOWN, RECOVERY

import io
import os

from entviz.terminal import ansi
from entviz.terminal import pill as entviz_pill

from heti.anchored import produce
from heti.anchored.produce import errors as produce_errors
from heti.anchored.produce.facets import OtherFacet
from heti.tui import errors
from heti.tui.commands import _listing, run_line
from heti.tui.console import Console
from heti.tui.pill import render_pill
from heti.tui.session import Session

from .conftest import uncolored_pill

NONE = dict(witnesses=(), toad=0)
WRONG = "kjihgfedcba9876543210"
AN_AID = "E" + "M" * 43
A_UUID = "550e8400-e29b-41d4-a716-446655440000"
"""A value of another kind, drawn narrower than an identifier's pill — the one thing the
column layout may never assume away."""


def _pill(value):
    """What entviz draws for that value, uncolored — the listings' own last column.

    Asserted against entviz rather than against a literal: the pill is its rendering, and a
    literal here would be heti holding an opinion about a drawing it does not own.
    """
    return uncolored_pill(value)


def _session(console_factory, **kwargs):
    return Session(console=console_factory(**kwargs))


def _run(line, session):
    status = run_line(line, session)
    return status, session.console.out.getvalue(), session.console.err.getvalue()


# --- U6.1: a blank line asks for nothing and gets it ---

def test_a_blank_line_does_nothing(console_factory):
    for line in ("", "   ", "\t"):
        status, out, err = _run(line, _session(console_factory))
        assert (status, out, err) == (0, "", "")


# --- U6.2: an unknown verb is refused by name, with the known commands listed ---

def test_an_unknown_verb_names_itself_and_points_at_help(console_factory):
    # V0 listed every command here; V1a grew the surface past ARG_CAP, the bound no
    # echoed arg may exceed, so the error names the verb and `help` owns the list.
    session = _session(console_factory)
    status, out, err = _run("frobnicate", session)
    assert status == 2 and out == ""
    assert "e.input.format.command.verb.f" in err
    assert "I don't know the command frobnicate." in err
    assert "Type `help` to see every command and what it does." in err


# --- U6.3: a line shlex cannot read ---

def test_an_unclosed_quote_is_a_malformed_command(console_factory):
    status, _, err = _run('open "half a path', _session(console_factory))
    assert status == 2
    assert "e.input.format.command.f" in err
    assert "No closing quotation" in err


# --- U6.4: help ---

def test_help_lists_every_command(console_factory, assert_plain_parity):
    def render(color):
        session = _session(console_factory, color=color)
        assert run_line("help", session) == 0
        return session.console.out.getvalue()

    plain = assert_plain_parity(render)
    assert plain == (
        "The commands I know:\n"
        "\n"
        "  help                                                     Show every command and what it does.\n"
        "  open <path>                                              Open the lockbox at <path>; I ask for its passcode.\n"
        "  create <path>                                            Create a new lockbox at <path>; I make its passcode and show it once.\n"
        "  recovery                                                 Give an older lockbox a recovery code; I show it once.\n"
        "  use <alias>                                              Act as the identifier <alias> names from now on.\n"
        "  identifiers                                              List your own identifiers — the capacities you can act in.\n"
        "  contacts                                                 List your contacts — every identifier an OOBI resolution has established.\n"
        "  whois <alias-or-identifier-prefix>                       Show one entry whole: alias, kind, full identifier, OOBIs.\n"
        "  find <text>                                              Search your contacts and identifiers by alias or by prefix.\n"
        "  status <alias>                                           Summarize what an identifier's key state establishes.\n"
        "  kel <alias> [--full]                                     List an identifier's key events, one line each.\n"
        "  rename <alias-or-identifier> <new-alias>                 Change your local alias; the identifier it names is untouched.\n"
        "  resolve <url> [--alias <text>]                           Resolve somebody's OOBI into your contacts.\n"
        "  remember <identifier> <alias>                            Write down an identifier that carries its own key, under a name you choose; nothing is fetched.\n"
        "  confirm <alias>                                          Record that you checked who is behind a contact, over a trusted channel.\n"
        "  flags [<alias>] [--set <n>|--clear <n>]                  Show what the digits on a name mean and what would clear them; bare, list everything flagged.\n"
        "  refresh <alias>                                          Fetch a contact's key history again and take up what it establishes.\n"
        "  schemas [--known|--pointed]                              List the schemas this lockbox holds, and the ones it has only been pointed at.\n"
        "  schema <said-or-prefix>                                  Show one schema whole: what it says it is, and what issuing under it would ask for.\n"
        "  learn <file-or-url-or-said>                              Learn a schema — from a file, from an address, or from a pointer this lockbox already holds.\n"
        "  registries                                               List the registries of the credentials you issued, one apiece.\n"
        "  issue <schema> [--to <alias>]                            Issue a credential under a schema this lockbox holds, in a registry of its own; I ask for each field it declares.\n"
        "  grant <said> --to <alias> <file>                         Write a credential into a file for somebody to take up; --force writes over.\n"
        "  admit <grant-file> [--receipt <f>]                       Take up a credential somebody granted you, and say what it establishes.\n"
        "  spurn <grant-file> [--receipt <f>]                       Refuse a credential somebody granted you, without judging it.\n"
        "  revoke <said>                                            Revoke a credential you issued; the holder is not told.\n"
        "  credentials [--held|--issued]                            List the credentials the identifier you are acting as keeps.\n"
        "  credential <said-or-prefix>                              Show one credential whole, and check where it stands right now.\n"
        "  forget <said>                                            Stop keeping a credential here; I ask you to type a word. Forgetting is not revoking.\n"
        "  temp-witness                                             Stand up a witness of your own that serves only until this session ends, so a first identifier has something to point at.\n"
        "  witness <url>                                            Learn where a witness lives, so you can designate it by name.\n"
        "  mint [flags]                                             Create an identifier of your own: --alias <text>, --witness <alias-or-identifier> (once per witness), --toad <n>, --no-witnesses to designate none on purpose, --delegator <alias-or-identifier>, --do-not-delegate. With none of the witness flags, this lockbox's own settings decide.\n"
        "  publish <alias>                                          Finish the witness receipts an identifier's latest key event is owed.\n"
        "  rotate <alias> [flags]                                   Rotate an identifier's keys: --cut <alias-or-identifier>, --add <alias-or-identifier>, --toad <n>. Saying nothing about witnesses keeps them as they were.\n"
        "  abandon <alias>                                          Give up an identifier's future for good; I ask you to type a word.\n"
        "  delegation request <alias> <file>                        Write the request your delegator approves; --force writes over a file that is already there.\n"
        "  delegation approve <in-file> <out-file>                  Approve somebody's request as the identifier you are acting as; --force writes over.\n"
        "  delegation accept <alias> <file>                         Take up the approval your delegator handed back, so the identifier can act.\n"
        "  multisig propose <alias> <file>                          Propose a multisig identifier: --member <alias-or-identifier> (once per member, you included), --threshold <n-or-weights>, --next-threshold <n-or-weights>, --witness <alias-or-identifier>, --toad <n>, --delegator <alias-or-identifier>, --force writes over.\n"
        "  multisig review <file>                                   Read a proposal whole before you sign it: its members, its thresholds, and whether anything has moved since.\n"
        "  multisig join <in-file> <out-file>                       Sign a proposal as the identifier you are acting as; --force writes over.\n"
        "  multisig assemble <alias> <in-file> <signature-file>...  Fold the members' signatures in, and say what is still owed. Assembling again is how you resume; --out <file> for a grant, which is the one act whose result leaves here.\n"
        "  multisig rotate <alias> <file>                           Propose changing who holds a multisig identifier: --member <alias-or-identifier> (once per remaining member), --departing <alias-or-identifier> for somebody leaving, --threshold, --next-threshold, --cut, --add, --toad, --force writes over.\n"
        "  multisig issue <schema> <file>                           Propose issuing a credential jointly, in a registry of its own; --to <alias>, --force writes over.\n"
        "  multisig revoke <said> <file>                            Propose taking back a credential the group issued; --force writes over.\n"
        "  multisig grant <said> --to <alias> <file>                Propose handing a credential the group issued to somebody outside it; --force writes over. Assembling one needs --out <file>, because a grant is the only act here whose result leaves this lockbox.\n"
        "  pending                                                  List what is in flight here, and whether the next move is yours.\n"
        "  backup <path>                                            Write this lockbox to one encrypted file; --secret keys it with something other than your passcode, --force writes over.\n"
        "  restore <archive> <path>                                 Build a lockbox at <path> out of a backup, and say what it could not carry.\n"
        "  quit | exit                                              Leave heti.\n"
    )


def test_every_command_the_help_lists_is_a_command_that_dispatches(console_factory):
    """The two surfaces are written by hand and must not drift: a command missing from the
    help is undiscoverable, and a help line for a verb nothing dispatches is a lie. The
    delegation ceremonies are the one shape that is not a bare verb, so they are read
    through their own table."""
    from heti.tui.commands import COMMANDS, _DELEGATION, _MULTISIG, _SURFACE

    listed = {usage.split()[0] for usage, _ in _SURFACE} | {"exit"}
    assert listed == set(COMMANDS)
    assert {usage.split()[1] for usage, _ in _SURFACE
            if usage.startswith("delegation ")} == set(_DELEGATION)
    assert {usage.split()[1] for usage, _ in _SURFACE
            if usage.startswith("multisig ")} == set(_MULTISIG)


def test_help_takes_no_arguments(console_factory):
    status, _, err = _run("help me", _session(console_factory))
    assert status == 2
    assert "e.input.format.command.f" in err


# --- U6.5: quit and exit ---

def test_quit_and_exit_both_end_the_session_silently(console_factory):
    for verb in ("quit", "exit"):
        session = _session(console_factory)
        status, out, err = _run(verb, session)
        assert (status, out, err) == (0, "", "")
        assert session.done is True


def test_quit_takes_no_arguments(console_factory):
    session = _session(console_factory)
    status, _, err = _run("quit now", session)
    assert status == 2 and session.done is False
    assert "e.input.format.command.f" in err


# --- U6.6: open ---

def test_open_wants_exactly_one_path(console_factory):
    status, _, err = _run("open", _session(console_factory))
    assert status == 2
    assert "e.input.format.command.f" in err
    assert "open <path>" in err


def test_open_asks_for_the_passcode_without_echo(home, passcode, console_factory):
    produce.Lockbox.create(recovery=RECOVERY, path=home, passcode=passcode).close()
    prompts = []
    session = _session(console_factory, secrets=[passcode], prompts=prompts)
    status, out, _ = _run(f'open "{home}"', session)
    assert status == 0
    assert prompts == ["Passcode: "]
    assert out == f"Opened the lockbox at {os.path.realpath(home)}.\n"
    assert session.lockbox is not None and not session.lockbox.closed
    session.lockbox.close()


def test_open_passes_the_library_s_missing_lockbox_refusal_through(home, passcode, console_factory):
    session = _session(console_factory, secrets=[passcode])
    status, _, err = _run(f'open "{home}"', session)
    assert status == 2 and session.lockbox is None
    assert "e.state.missing.lockbox.f" in err


def test_open_passes_a_wrong_passcode_through_untranslated(home, passcode, console_factory):
    produce.Lockbox.create(recovery=RECOVERY, path=home, passcode=passcode).close()
    session = _session(console_factory, secrets=[WRONG])
    status, _, err = _run(f'open "{home}"', session)
    assert status == 2 and session.lockbox is None
    assert "e.id.invalid.passcode.f" in err


def test_opening_a_second_lockbox_closes_the_first_and_clears_the_capacity(
    tmp_path, passcode, console_factory,
):
    first, second = str(tmp_path / "first"), str(tmp_path / "second")
    produce.Lockbox.create(recovery=RECOVERY, path=first, passcode=passcode).close()
    produce.Lockbox.create(recovery=RECOVERY, path=second, passcode=passcode).close()

    session = _session(console_factory, secrets=[passcode, passcode])
    assert run_line(f'open "{first}"', session) == 0
    opened_first = session.lockbox
    session.active = object()  # any capacity chosen under the first lockbox

    assert run_line(f'open "{second}"', session) == 0
    assert opened_first.closed is True
    assert session.lockbox.path == os.path.realpath(second)
    assert session.active is None
    session.lockbox.close()


# --- U6.7: create ---

def test_create_wants_exactly_one_path(console_factory):
    status, _, err = _run("create one two", _session(console_factory))
    assert status == 2
    assert "create <path>" in err


def test_create_builds_a_lockbox_and_adopts_it(home, passcode, console_factory):
    session = _session(console_factory, secrets=[passcode])
    status, out, _ = _run(f'create "{home}"', session)
    assert status == 0
    assert out == (
        PASSCODE_SHOWN
        + f"Your recovery code is {RECOVERY}.\n"
        "Write it down and keep it apart from this lockbox and its backups. "
        "You need it to mint, rotate, or abandon an identifier. "
        "heti never stores it. If you lose it, none of this lockbox's identifiers "
        "can ever rotate again.\n"
        f"Created a new lockbox at {os.path.realpath(home)}.\n"
    )
    assert session.lockbox is not None and not session.lockbox.closed
    session.lockbox.close()


def test_create_generates_the_passcode_and_asks_for_none(home, console_factory):
    """A passcode is generated, never chosen (`this.i` @58jdqk6c), so create never asks for one."""
    prompts = []
    session = _session(console_factory, prompts=prompts)
    assert run_line(f'create "{home}"', session) == 0
    assert "Passcode: " not in prompts and "Type the passcode back: " in prompts
    session.lockbox.close()


def test_create_builds_nothing_when_the_passcode_is_not_typed_back(home, console_factory):
    session = _session(console_factory, passcode_answers=["wrong", "still wrong", "nope"])
    status, out, err = _run(f'create "{home}"', session)
    assert status == 2 and session.lockbox is None
    assert out.count("That did not match.") == 2
    assert "e.input.missing.confirmation.passcode.f" in err
    assert not os.path.exists(home)


def test_a_passcode_typed_back_with_stray_spaces_still_matches(home, console_factory):
    session = _session(console_factory, passcode_answers=["  0123456789abcdefghijk "])
    assert run_line(f'create "{home}"', session) == 0
    session.lockbox.close()


def test_running_out_of_input_at_the_passcode_is_not_a_confirmation(home, console_factory):
    session = _session(console_factory, passcode_answers=[])
    status, _, err = _run(f'create "{home}"', session)
    assert status == 2 and "e.input.missing.confirmation.passcode.f" in err


def test_create_will_not_write_over_an_existing_lockbox(home, passcode, console_factory):
    session = _session(console_factory, secrets=[passcode, passcode])
    assert run_line(f'create "{home}"', session) == 0
    kept = session.lockbox
    status, _, err = _run(f'create "{home}"', session)
    assert status == 2
    assert "e.state.conflict.lockbox.exists.f" in err
    assert session.lockbox is kept and not kept.closed  # the refusal changed nothing
    kept.close()


# --- U6.8: use ---

def test_use_without_a_lockbox_is_refused(console_factory):
    status, _, err = _run("use 9-me-as-buyer", _session(console_factory))
    assert status == 2
    assert "e.state.missing.session.lockbox.f" in err


def test_use_wants_an_alias(console_factory):
    status, _, err = _run("use", _session(console_factory))
    assert status == 2
    assert "use <alias>" in err


async def test_use_sets_the_capacity_and_echoes_it(home, passcode, console_factory):
    with produce.Lockbox.create(recovery=RECOVERY, path=home, passcode=passcode) as box:
        facet = await box.mint(alias="9-me-as-buyer", **NONE)
        session = _session(console_factory)
        session.lockbox = box
        status, out, _ = _run("use 9-me-as-buyer", session)
        assert status == 0
        assert out == "Acting as 9-me-as-buyer.\n"
        assert session.active is not None and session.active.aid == facet.aid


async def test_use_normalizes_what_was_typed_the_way_coia_says(home, passcode, console_factory):
    with produce.Lockbox.create(recovery=RECOVERY, path=home, passcode=passcode) as box:
        await box.mint(alias="9-marta-as-founder-at-acme", **NONE)
        session = _session(console_factory)
        session.lockbox = box
        status, out, _ = _run("use 9 Marta as Founder at Acme", session)
        assert status == 0
        assert out == "Acting as 9-marta-as-founder-at-acme.\n"


async def test_use_of_an_alias_nobody_answers_to_is_the_library_s_own_refusal(
    home, passcode, console_factory,
):
    with produce.Lockbox.create(recovery=RECOVERY, path=home, passcode=passcode) as box:
        await box.mint(alias="9-me-as-buyer", **NONE)
        session = _session(console_factory)
        session.lockbox = box
        status, _, err = _run("use 9-nobody", session)
        assert status == 2 and session.active is None
        assert "e.state.missing.facet.f" in err


async def test_use_of_an_ambiguous_alias_refuses_to_guess(home, passcode, console_factory):
    with produce.Lockbox.create(recovery=RECOVERY, path=home, passcode=passcode) as box:
        await box.mint(alias="twin", **NONE)
        await box.mint(alias="twin", **NONE)
        session = _session(console_factory)
        session.lockbox = box
        status, _, err = _run("use twin", session)
        assert status == 2 and session.active is None
        assert "e.state.conflict.alias.f" in err


def test_use_of_somebody_else_s_facet_is_refused(home, passcode, console_factory):
    with produce.Lockbox.create(recovery=RECOVERY, path=home, passcode=passcode) as box:
        OtherFacet(lockbox=box, aid=AN_AID).rename(alias="9-them-as-seller")
        session = _session(console_factory)
        session.lockbox = box
        status, _, err = _run("use 9-them-as-seller", session)
        assert status == 2 and session.active is None
        assert "e.state.conflict.facet.theirs.f" in err


# --- U6.9: identifiers and contacts — two registers, two listings ---
#
# The user-facing word for an own facet is *identifier*; a *contact* is any identifier an
# OOBI resolution has established. An own identifier with no resolvable OOBIs yet appears
# under `identifiers` and not under `contacts`; a reachable own identifier appears in
# both, marked as one's own (that arm needs witnesses, so it lives in the Pool module).

def test_identifiers_and_contacts_without_a_lockbox_are_refused(console_factory):
    for line in ("identifiers", "contacts"):
        status, _, err = _run(line, _session(console_factory))
        assert status == 2, line
        assert "e.state.missing.session.lockbox.f" in err


def test_the_listings_take_no_arguments(console_factory):
    # The V0 `facets [--mine|--others]` flags are gone: the split into two commands is
    # what the flags used to do, so anything after either verb is a malformed line.
    for line in ("identifiers --mine", "contacts --others", "contacts --bogus"):
        status, _, err = _run(line, _session(console_factory))
        assert status == 2, line
        assert "e.input.format.command.f" in err


def test_an_empty_lockbox_says_so_in_a_sentence_per_listing(home, passcode, console_factory):
    with produce.Lockbox.create(recovery=RECOVERY, path=home, passcode=passcode) as box:
        expected = {
            "identifiers": "This lockbox holds none of your own identifiers.\n",
            "contacts": "This lockbox holds no contacts.\n",
        }
        for line, sentence in expected.items():
            session = _session(console_factory)
            session.lockbox = box
            status, out, _ = _run(line, session)
            assert status == 0
            assert out == sentence


async def test_identifiers_lists_only_your_own(home, passcode, console_factory,
                                               assert_plain_parity):
    with produce.Lockbox.create(recovery=RECOVERY, path=home, passcode=passcode) as box:
        mine = await box.mint(alias="9-me-as-buyer", **NONE)
        unaliased = await box.mint(**NONE)
        OtherFacet(lockbox=box, aid=AN_AID).rename(alias="9-them-as-seller")

        def render(color):
            session = _session(console_factory, color=color)
            session.lockbox = box
            assert run_line("identifiers", session) == 0
            return session.console.out.getvalue()

        plain = assert_plain_parity(render)
        width = len(unaliased.aid)  # the widest name: a full 44-character identifier
        drawn = max(entviz_pill(facet.aid).width for facet in (mine, unaliased))

        def cell(aid):
            # The pill is no longer the last column, so it is padded like any other — by the
            # width entviz reports rather than by an assumed one.
            return _pill(aid) + " " * (drawn - entviz_pill(aid).width)

        assert plain == (
            f"{'9-me-as-buyer'.ljust(width)}  {cell(mine.aid)}  yours alone\n"
            f"{unaliased.aid}  {cell(unaliased.aid)}  yours alone\n"
        )


async def test_contacts_lists_resolved_entries_marked_and_aligned(
    home, passcode, console_factory, assert_plain_parity,
):
    """Alias first; the kind column carries each other party's confirmed state. The
    witnessless own identifier has no resolvable OOBIs, so it is not a contact yet."""
    another = "E" + "N" * 43
    with produce.Lockbox.create(recovery=RECOVERY, path=home, passcode=passcode) as box:
        await box.mint(alias="9-me-as-buyer", **NONE)
        OtherFacet(lockbox=box, aid=AN_AID).rename(alias="9-them-as-seller")
        checked = OtherFacet(lockbox=box, aid=another)
        checked.rename(alias="9-checked")
        checked.confirm()

        def render(color):
            session = _session(console_factory, color=color)
            session.lockbox = box
            assert run_line("contacts", session) == 0
            return session.console.out.getvalue()

        plain = assert_plain_parity(render)
        width = len("9-them-as-seller")
        assert plain == (
            f"{'9-checked'.ljust(width)}  {_pill(another)}  other, confirmed\n"
            f"{'9-them-as-seller'.ljust(width)}  {_pill(AN_AID)}  other, unconfirmed\n"
        )
        assert "9-me-as-buyer" not in plain


async def test_a_colored_listing_carries_entvizs_own_painted_pill(home, passcode,
                                                                  console_factory):
    """The console decides whether this stream takes color; entviz decides what color a
    pill is. So a colored screen holds entviz's own 256-color rendering byte for byte, and
    heti's ``Style`` never touches it (docs/history/tui-design.md §4)."""
    with produce.Lockbox.create(recovery=RECOVERY, path=home, passcode=passcode) as box:
        mine = await box.mint(alias="9-me-as-buyer", **NONE)
        session = _session(console_factory, color=True)
        session.lockbox = box
        assert run_line("identifiers", session) == 0
        assert ansi(entviz_pill(mine.aid), color="256") in session.console.out.getvalue()


def test_a_listing_of_two_value_types_aligns_on_the_widest_pill(assert_plain_parity):
    """A pill's printable width is a property of the value: constant within a type and
    never across types (terminal-pill.md §3.2). So a column of pills is measured from what
    entviz reports for each one, and padded — before painting — to the widest.

    The listing helper is exercised directly here because every V1 screen happens to list
    one kind of value, and the rule this asserts is what keeps that a fact about today's
    screens rather than an assumption baked into the layout.
    """
    def render(color):
        console = Console(out=io.StringIO(), err=io.StringIO(), color=color)
        _listing(console, [("a", render_pill(A_UUID), "left"),
                           ("bb", render_pill(AN_AID), "right")])
        return console.out.getvalue()

    assert render_pill(A_UUID).width < render_pill(AN_AID).width, "the precondition"
    narrow, wide = assert_plain_parity(render).splitlines()
    assert narrow.index("left") == wide.index("right")


async def test_an_unreachable_own_identifier_is_no_contact_at_all(home, passcode,
                                                                  console_factory):
    with produce.Lockbox.create(recovery=RECOVERY, path=home, passcode=passcode) as box:
        await box.mint(alias="9-me-as-buyer", **NONE)

        session = _session(console_factory)
        session.lockbox = box
        assert run_line("contacts", session) == 0
        assert session.console.out.getvalue() == "This lockbox holds no contacts.\n"
