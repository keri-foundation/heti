"""V1a: the contacts read vertical — whois, find, status, kel, rename, confirm.

Real lockboxes in tmp paths, the produce suite's own pattern; witnessless mint
(``witnesses=(), toad=0``) keeps own facets cheap. Contacts are built through the same
two non-public doors the produce suite uses — a directly constructed ``OtherFacet`` for
book-keeping cases, and ``lockbox._absorb_replies`` over a stranger's own ``kel()`` bytes
where a contact needs a real key history — because ``add_other`` needs a network, and the
network lives in ``test_network_commands.py`` alone.

``resolve``'s shape refusals live here too: they are decided before any connection is
opened, so they cost no harness. The tests that reach the library's async verbs are
written as synchronous functions, because the command bridge runs ``asyncio.run`` on the
calling thread and a test that already holds a loop could never call it directly.
"""

from .conftest import RECOVERY

import io

from heti.anchored import produce
from heti.anchored.produce.facets import OtherFacet
from heti.anchored.produce.lockbox import _absorb_replies
from heti.tui.commands import run_line
from heti.tui.console import Console
from heti.tui.session import Session

from .conftest import uncolored_pill, uncolored_whois

NONE = dict(witnesses=(), toad=0)
AN_AID = "E" + "M" * 43


def _session(console_factory, box=None, **kwargs):
    session = Session(console=console_factory(**kwargs))
    session.lockbox = box
    return session


def _run(line, session):
    status = run_line(line, session)
    return status, session.console.out.getvalue(), session.console.err.getvalue()


async def _absorbed_contact(box, where, passcode, *, alias, rotations=0):
    """A contact with a real key history: a stranger's own KEL, absorbed (module docstring)."""
    with produce.Lockbox.create(recovery=RECOVERY, path=str(where), passcode=passcode) as stranger:
        theirs = await stranger.mint(**NONE)
        for _ in range(rotations):
            await theirs.rotate()
        aid, stream = theirs.aid, theirs.kel()
    _absorb_replies(box._hby.db, stream)
    contact = OtherFacet(lockbox=box, aid=aid)
    contact.rename(alias=alias)
    return contact


# --- whois: the single expand affordance ---

def test_whois_without_a_lockbox_is_refused(console_factory):
    status, _, err = _run("whois anyone", _session(console_factory))
    assert status == 2
    assert "e.state.missing.session.lockbox.f" in err


def test_whois_wants_something_to_look_up(console_factory):
    status, _, err = _run("whois", _session(console_factory))
    assert status == 2
    assert "e.input.format.command.f" in err
    assert "whois <alias-or-identifier-prefix>" in err


async def test_whois_of_an_own_facet_shows_the_whole_entry(home, passcode, console_factory,
                                                           assert_plain_parity):
    with produce.Lockbox.create(recovery=RECOVERY, path=home, passcode=passcode) as box:
        facet = await box.mint(alias="9-me-as-buyer", **NONE)

        def render(color):
            session = _session(console_factory, box, color=color)
            assert run_line("whois 9-me-as-buyer", session) == 0
            return session.console.out.getvalue()

        plain = assert_plain_parity(render)
        assert plain == (
            "9-me-as-buyer — your own identifier.\n"
            f"{uncolored_whois(facet.aid)}\n"
            "No OOBIs are on record for it.\n"
            "An alias carries no security claim; compare the full value, never a piece "
            "of it.\n"
        )


async def test_whois_carries_the_value_once_and_on_the_whois_line(home, passcode,
                                                                  console_factory):
    """@52lcyt3r. The screen's whole reason for existing is the untruncated value, and the
    whois line carries it — four block glyphs, a space, then every cell of it. A second,
    bare copy stood below this line until 2026-08-22 on the argument that a whole-line drag
    would take the prefix with it; the gestures people copy with are a double-click and a
    drag across the text, and the space stops both at the value. So the count is what this
    asserts: named once, not twice.
    """
    with produce.Lockbox.create(recovery=RECOVERY, path=home, passcode=passcode) as box:
        facet = await box.mint(alias="9-me-as-buyer", **NONE)
        status, out, _ = _run("whois 9-me-as-buyer", _session(console_factory, box))
        assert status == 0
        assert f"\n{uncolored_whois(facet.aid)}\n" in out, "the value whole, on the whois line"
        assert out.count(facet.aid) == 1, "the whois line, and nowhere else"


def test_whois_of_a_contact_states_the_unconfirmed_doubt(home, passcode, console_factory):
    with produce.Lockbox.create(recovery=RECOVERY, path=home, passcode=passcode) as box:
        OtherFacet(lockbox=box, aid=AN_AID).rename(alias="9-them-as-seller")
        status, out, _ = _run("whois 9-them-as-seller", _session(console_factory, box))
        assert status == 0
        assert "9-them-as-seller — somebody else's identifier, not yet confirmed.\n" in out
        assert f"\n{uncolored_whois(AN_AID)}\n" in out, "the full AID, on its whois line"


def test_whois_of_a_confirmed_contact_says_so(home, passcode, console_factory):
    with produce.Lockbox.create(recovery=RECOVERY, path=home, passcode=passcode) as box:
        contact = OtherFacet(lockbox=box, aid=AN_AID)
        contact.rename(alias="9-them-as-seller")
        contact.confirm()
        _, out, _ = _run("whois 9-them-as-seller", _session(console_factory, box))
        assert "somebody else's identifier, confirmed by you.\n" in out


async def test_whois_finds_by_aid_prefix(home, passcode, console_factory):
    with produce.Lockbox.create(recovery=RECOVERY, path=home, passcode=passcode) as box:
        facet = await box.mint(alias="9-me-as-buyer", **NONE)
        status, out, _ = _run(f"whois {facet.aid[:8]}", _session(console_factory, box))
        assert status == 0
        assert out.startswith("9-me-as-buyer — your own identifier.\n")


async def test_whois_normalizes_the_query_the_way_coia_says(home, passcode, console_factory):
    with produce.Lockbox.create(recovery=RECOVERY, path=home, passcode=passcode) as box:
        await box.mint(alias="9-marta-as-founder-at-acme", **NONE)
        status, out, _ = _run("whois 9 Marta as Founder at Acme",
                              _session(console_factory, box))
        assert status == 0
        assert out.startswith("9-marta-as-founder-at-acme — your own identifier.\n")


async def test_whois_of_an_ambiguous_alias_refuses_to_guess(home, passcode, console_factory):
    with produce.Lockbox.create(recovery=RECOVERY, path=home, passcode=passcode) as box:
        await box.mint(alias="twin", **NONE)
        await box.mint(alias="twin", **NONE)
        status, _, err = _run("whois twin", _session(console_factory, box))
        assert status == 2
        assert "e.state.conflict.alias.f" in err


async def test_whois_of_an_ambiguous_prefix_refuses_to_guess(home, passcode, console_factory):
    with produce.Lockbox.create(recovery=RECOVERY, path=home, passcode=passcode) as box:
        await box.mint(**NONE)
        await box.mint(**NONE)
        status, _, err = _run("whois E", _session(console_factory, box))
        assert status == 2
        assert "e.state.conflict.alias.f" in err


async def test_whois_of_nobody_is_the_librarys_own_refusal(home, passcode, console_factory):
    with produce.Lockbox.create(recovery=RECOVERY, path=home, passcode=passcode) as box:
        await box.mint(alias="here", **NONE)
        status, _, err = _run("whois elsewhere", _session(console_factory, box))
        assert status == 2
        assert "e.state.missing.facet.f" in err


# --- find: search, which lists and never selects ---

def test_find_without_a_lockbox_is_refused(console_factory):
    status, _, err = _run("find anything", _session(console_factory))
    assert status == 2
    assert "e.state.missing.session.lockbox.f" in err


def test_find_wants_text(console_factory):
    status, _, err = _run("find", _session(console_factory))
    assert status == 2
    assert "find <text>" in err


async def test_find_matches_aliases_the_way_coia_compares(home, passcode, console_factory):
    with produce.Lockbox.create(recovery=RECOVERY, path=home, passcode=passcode) as box:
        await box.mint(alias="9-marta-as-founder-at-acme", **NONE)
        await box.mint(alias="the bank", **NONE)
        status, out, _ = _run("find Marta", _session(console_factory, box))
        assert status == 0
        assert "9-marta-as-founder-at-acme" in out
        assert "the bank" not in out


async def test_find_matches_identifier_prefixes_too(home, passcode, console_factory):
    with produce.Lockbox.create(recovery=RECOVERY, path=home, passcode=passcode) as box:
        unaliased = await box.mint(**NONE)
        status, out, _ = _run(f"find {unaliased.aid[:6]}", _session(console_factory, box))
        assert status == 0
        assert unaliased.aid in out
        assert "own" in out


async def test_find_lists_matches_as_an_aligned_table(home, passcode, console_factory,
                                                      assert_plain_parity):
    with produce.Lockbox.create(recovery=RECOVERY, path=home, passcode=passcode) as box:
        mine = await box.mint(alias="9-pat-as-buyer", **NONE)
        OtherFacet(lockbox=box, aid=AN_AID).rename(alias="9-pat-as-seller")

        def render(color):
            session = _session(console_factory, box, color=color)
            assert run_line("find pat", session) == 0
            return session.console.out.getvalue()

        plain = assert_plain_parity(render)
        assert plain == (
            f"9-pat-as-buyer   {uncolored_pill(mine.aid)}  own\n"
            f"9-pat-as-seller  {uncolored_pill(AN_AID)}  other\n"
        )


async def test_find_matching_nothing_is_a_sentence_not_an_error(home, passcode,
                                                                console_factory):
    with produce.Lockbox.create(recovery=RECOVERY, path=home, passcode=passcode) as box:
        await box.mint(alias="here", **NONE)
        status, out, err = _run("find zebra", _session(console_factory, box))
        assert (status, err) == (0, "")
        assert out == "Nothing in this lockbox answers to zebra.\n"


async def test_find_text_that_normalizes_to_nothing_still_answers_plainly(home, passcode,
                                                                          console_factory):
    with produce.Lockbox.create(recovery=RECOVERY, path=home, passcode=passcode) as box:
        await box.mint(alias="here", **NONE)
        status, out, _ = _run('find "!!!"', _session(console_factory, box))
        assert status == 0
        assert out == "Nothing in this lockbox answers to !!!.\n"


# --- status: what the key state establishes, summarized ---

def test_status_without_a_lockbox_is_refused(console_factory):
    status, _, err = _run("status any", _session(console_factory))
    assert status == 2
    assert "e.state.missing.session.lockbox.f" in err


def test_status_wants_an_alias(console_factory):
    status, _, err = _run("status", _session(console_factory))
    assert status == 2
    assert "status <alias>" in err


async def test_status_of_a_witnessless_own_facet(home, passcode, console_factory,
                                                 assert_plain_parity):
    with produce.Lockbox.create(recovery=RECOVERY, path=home, passcode=passcode) as box:
        await box.mint(alias="9-me-as-buyer", **NONE)

        def render(color):
            session = _session(console_factory, box, color=color)
            assert run_line("status 9-me-as-buyer", session) == 0
            return session.console.out.getvalue()

        plain = assert_plain_parity(render)
        assert plain == (
            "9-me-as-buyer — your own identifier.\n"
            "Sequence number: 0\n"
            "Signing keys: 1, threshold 1\n"
            "Witnesses: 0, threshold 0\n"
            "Delegator: none.\n"
            "Abandoned: no.\n"
            "Approved: yes.\n"
        )


async def test_status_of_a_delegated_facet_names_the_delegator_in_full(home, passcode,
                                                                       console_factory):
    with produce.Lockbox.create(recovery=RECOVERY, path=home, passcode=passcode) as box:
        top = await box.mint(alias="boss", **NONE)
        await box.mint(alias="sub", delegator=top.aid, **NONE)
        status, out, _ = _run("status sub", _session(console_factory, box))
        assert status == 0
        assert f"Delegator, in full:\n{top.aid}\n" in out
        assert "Approved: no.\n" in out


async def test_status_of_a_contact_reads_from_the_consumer_side(home, tmp_path, passcode,
                                                                console_factory):
    with produce.Lockbox.create(recovery=RECOVERY, path=home, passcode=passcode) as box:
        await _absorbed_contact(box, tmp_path / "stranger", passcode,
                                alias="9-them-as-seller", rotations=1)
        status, out, _ = _run("status 9-them-as-seller", _session(console_factory, box))
        assert status == 0
        assert out.startswith(
            "9-them-as-seller — somebody else's identifier, not yet confirmed.\n"
            "Sequence number: 1\n"
        )
        assert "Approved" not in out, "approval is a question only an own facet raises"


async def test_status_reports_abandonment(home, passcode, console_factory):
    with produce.Lockbox.create(recovery=RECOVERY, path=home, passcode=passcode) as box:
        facet = await box.mint(alias="done", **NONE)
        await facet.abandon()
        _, out, _ = _run("status done", _session(console_factory, box))
        assert "Abandoned: yes.\n" in out


async def test_status_of_nobody_is_the_librarys_own_refusal(home, passcode, console_factory):
    with produce.Lockbox.create(recovery=RECOVERY, path=home, passcode=passcode) as box:
        await box.mint(alias="here", **NONE)
        status, _, err = _run("status gone", _session(console_factory, box))
        assert status == 2
        assert "e.state.missing.facet.f" in err


# --- kel: the history, one line per event ---

def test_kel_without_a_lockbox_is_refused(console_factory):
    status, _, err = _run("kel any", _session(console_factory))
    assert status == 2
    assert "e.state.missing.session.lockbox.f" in err


def test_kel_wants_an_alias_even_with_the_flag(console_factory):
    for line in ("kel", "kel --full"):
        status, _, err = _run(line, _session(console_factory))
        assert status == 2
        assert "kel <alias> [--full]" in err


async def test_kel_lists_one_line_per_event_with_narrowed_saids(home, passcode,
                                                                console_factory,
                                                                assert_plain_parity):
    with produce.Lockbox.create(recovery=RECOVERY, path=home, passcode=passcode) as box:
        facet = await box.mint(alias="9-me-as-buyer", **NONE)
        await facet.rotate()
        await facet.anchor(seals=[{"d": "E" + "A" * 43}])
        listed = facet.events()

        def render(color):
            session = _session(console_factory, box, color=color)
            assert run_line("kel 9-me-as-buyer", session) == 0
            return session.console.out.getvalue()

        plain = assert_plain_parity(render)
        assert plain == "The key history of 9-me-as-buyer:\n" + "".join(
            f"{event.sn}  {event.ilk}  {event.said[:12]}…\n" for event in listed
        )
        for event in listed:
            assert event.said not in plain, "narrowed by default; --full is the whole digest"


async def test_kel_full_prints_whole_saids(home, passcode, console_factory):
    with produce.Lockbox.create(recovery=RECOVERY, path=home, passcode=passcode) as box:
        facet = await box.mint(alias="9-me-as-buyer", **NONE)
        await facet.rotate()
        _, out, _ = _run("kel 9-me-as-buyer --full", _session(console_factory, box))
        assert "…" not in out
        for event in facet.events():
            assert f"  {event.said}\n" in out


def test_kel_of_an_empty_history_is_a_sentence(home, passcode, console_factory):
    with produce.Lockbox.create(recovery=RECOVERY, path=home, passcode=passcode) as box:
        OtherFacet(lockbox=box, aid=AN_AID).rename(alias="ghost")
        status, out, _ = _run("kel ghost", _session(console_factory, box))
        assert status == 0
        assert out == "No key events are on record for ghost.\n"


# --- rename: free, local, no protocol consequence — so no confirmation dialog ---

def test_rename_without_a_lockbox_is_refused(console_factory):
    status, _, err = _run("rename a b", _session(console_factory))
    assert status == 2
    assert "e.state.missing.session.lockbox.f" in err


def test_rename_wants_exactly_two_names(console_factory):
    for line in ("rename", "rename onlyone", "rename one two three"):
        status, _, err = _run(line, _session(console_factory))
        assert status == 2
        assert "rename <alias-or-identifier> <new-alias>" in err


async def test_rename_changes_the_alias_says_so_and_asks_nothing(home, passcode,
                                                                 console_factory):
    with produce.Lockbox.create(recovery=RECOVERY, path=home, passcode=passcode) as box:
        facet = await box.mint(alias="9-old", **NONE)
        prompts = []
        session = _session(console_factory, box, prompts=prompts)
        status, out, err = _run("rename 9-old 9-new-name", session)
        assert (status, err) == (0, "")
        assert out == "Renamed 9-old to 9-new-name.\n"
        assert prompts == [], "a rename is free and local, so nothing asks for confirmation"
        assert box.facet(alias="9-new-name").aid == facet.aid


async def test_rename_reaches_a_facet_by_its_full_aid(home, passcode, console_factory):
    with produce.Lockbox.create(recovery=RECOVERY, path=home, passcode=passcode) as box:
        facet = await box.mint(**NONE)
        status, out, _ = _run(f"rename {facet.aid} 9-named", _session(console_factory, box))
        assert status == 0
        assert out == f"Renamed {facet.aid} to 9-named.\n"


async def test_rename_hints_at_the_coia_spelling_without_requiring_it(home, passcode,
                                                                      console_factory):
    with produce.Lockbox.create(recovery=RECOVERY, path=home, passcode=passcode) as box:
        facet = await box.mint(alias="9-old", **NONE)
        status, out, _ = _run('rename 9-old "Marta at Acme!"', _session(console_factory, box))
        assert status == 0
        assert out == (
            "Renamed 9-old to Marta at Acme!.\n"
            "Spelled the way COIA would, that alias is marta-at-acme — a convention, "
            "not a requirement.\n"
        )
        assert box.facet(alias="Marta at Acme!").aid == facet.aid, "stored verbatim"


async def test_rename_to_a_coia_shaped_alias_earns_no_hint(home, passcode, console_factory):
    with produce.Lockbox.create(recovery=RECOVERY, path=home, passcode=passcode) as box:
        await box.mint(alias="9-old", **NONE)
        _, out, _ = _run("rename 9-old 9-new", _session(console_factory, box))
        assert out == "Renamed 9-old to 9-new.\n"


async def test_rename_with_nothing_to_suggest_stays_quiet_about_coia(home, passcode,
                                                                     console_factory):
    with produce.Lockbox.create(recovery=RECOVERY, path=home, passcode=passcode) as box:
        await box.mint(alias="9-old", **NONE)
        status, out, _ = _run('rename 9-old "!!!"', _session(console_factory, box))
        assert status == 0
        assert out == "Renamed 9-old to !!!.\n", "an empty suggestion would help nobody"


async def test_rename_of_nobody_is_the_librarys_own_refusal(home, passcode, console_factory):
    with produce.Lockbox.create(recovery=RECOVERY, path=home, passcode=passcode) as box:
        await box.mint(alias="here", **NONE)
        status, _, err = _run("rename gone 9-new", _session(console_factory, box))
        assert status == 2
        assert "e.state.missing.facet.f" in err


# --- confirm: the ceremony, with its deliberate friction ---

def test_confirm_without_a_lockbox_is_refused(console_factory):
    status, _, err = _run("confirm any", _session(console_factory))
    assert status == 2
    assert "e.state.missing.session.lockbox.f" in err


def test_confirm_wants_an_alias(console_factory):
    status, _, err = _run("confirm", _session(console_factory))
    assert status == 2
    assert "confirm <alias>" in err


def test_confirm_walks_the_ceremony_and_records_the_answer(home, passcode, console_factory,
                                                           assert_plain_parity):
    with produce.Lockbox.create(recovery=RECOVERY, path=home, passcode=passcode) as box:
        OtherFacet(lockbox=box, aid=AN_AID).rename(alias="9-them-as-seller")
        prompts = []

        def render(color):
            session = _session(console_factory, box, color=color,
                               answers=["confirmed"], prompts=prompts)
            assert run_line("confirm 9-them-as-seller", session) == 0
            return session.console.out.getvalue()

        plain = assert_plain_parity(render)
        assert plain == (
            "Confirming records that you yourself checked who is behind this identifier, "
            "over a channel you trust — a video call, or in person.\n"
            "Compare the full value below with what the other party shows you: the whole "
            "value, never a piece of it.\n"
            f"{AN_AID}\n"
            "Confirmed: 9-them-as-seller is now marked as checked by you.\n"
        )
        assert prompts == ["Type the word confirmed to record it: "] * 2
        assert OtherFacet(lockbox=box, aid=AN_AID).confirmed is True


def test_confirm_requires_the_exact_word(home, passcode, console_factory):
    with produce.Lockbox.create(recovery=RECOVERY, path=home, passcode=passcode) as box:
        OtherFacet(lockbox=box, aid=AN_AID).rename(alias="9-them-as-seller")
        for typed in ("Confirmed", " confirmed ", "y", ""):
            session = _session(console_factory, box, answers=[typed])
            status, _, err = _run("confirm 9-them-as-seller", session)
            assert status == 2, typed
            assert "e.input.missing.confirmation.f" in err
        assert OtherFacet(lockbox=box, aid=AN_AID).confirmed is False


def test_confirm_treats_the_end_of_input_as_declining(home, passcode):
    with produce.Lockbox.create(recovery=RECOVERY, path=home, passcode=passcode) as box:
        OtherFacet(lockbox=box, aid=AN_AID).rename(alias="9-them-as-seller")

        def gone(prompt):
            raise EOFError

        console = Console(out=io.StringIO(), err=io.StringIO(), ask=gone)
        session = Session(console=console)
        session.lockbox = box
        assert run_line("confirm 9-them-as-seller", session) == 2
        assert "e.input.missing.confirmation.f" in console.err.getvalue()
        assert OtherFacet(lockbox=box, aid=AN_AID).confirmed is False


async def test_confirm_of_an_own_facet_is_refused_with_the_reason(home, passcode,
                                                                  console_factory):
    with produce.Lockbox.create(recovery=RECOVERY, path=home, passcode=passcode) as box:
        await box.mint(alias="mine", **NONE)
        status, out, err = _run("confirm mine", _session(console_factory, box))
        assert (status, out) == (2, "")
        assert "e.state.conflict.facet.own.f" in err
        assert "never arises" in err


async def test_confirm_of_nobody_is_the_librarys_own_refusal(home, passcode, console_factory):
    with produce.Lockbox.create(recovery=RECOVERY, path=home, passcode=passcode) as box:
        await box.mint(alias="here", **NONE)
        status, _, err = _run("confirm gone", _session(console_factory, box))
        assert status == 2
        assert "e.state.missing.facet.f" in err


# --- refresh: only its refusals here; the fetch itself is a network act ---

def test_refresh_without_a_lockbox_is_refused(console_factory):
    status, _, err = _run("refresh any", _session(console_factory))
    assert status == 2
    assert "e.state.missing.session.lockbox.f" in err


def test_refresh_wants_an_alias(console_factory):
    status, _, err = _run("refresh", _session(console_factory))
    assert status == 2
    assert "refresh <alias>" in err


async def test_refresh_of_an_own_facet_is_refused_with_the_reason(home, passcode,
                                                                  console_factory):
    with produce.Lockbox.create(recovery=RECOVERY, path=home, passcode=passcode) as box:
        await box.mint(alias="mine", **NONE)
        status, _, err = _run("refresh mine", _session(console_factory, box))
        assert status == 2
        assert "e.state.conflict.facet.own.f" in err
        assert "nothing to fetch" in err


# --- resolve: its shapes, which cost no network to refuse ---

def test_resolve_without_a_lockbox_is_refused(console_factory):
    status, _, err = _run("resolve http://x/oobi/E/witness", _session(console_factory))
    assert status == 2
    assert "e.state.missing.session.lockbox.f" in err


def test_resolve_wants_a_url_and_at_most_an_alias_flag(console_factory):
    """One URL and no loose words. A flag that is misspelled or given nothing is refused by the
    flag reader, which says which flag rather than restating the whole shape — a better answer
    than the usage line, and the reason those two lines are checked apart from these."""
    for line in ("resolve", "resolve a b", "resolve a b c d"):
        status, _, err = _run(line, _session(console_factory))
        assert status == 2, line
        assert "resolve <url> [--alias <text>]" in err

    for line, named in (("resolve a --alias", "--alias"), ("resolve a --wrong b", "--wrong")):
        status, _, err = _run(line, _session(console_factory))
        assert status == 2, line
        assert named in err


def test_resolve_translates_a_url_the_library_calls_a_contract_breach(home, passcode,
                                                                      console_factory):
    """The library refuses a non-OOBI URL with a ``TypeError`` — its contract is with a
    programmer. This dispatcher's contract is with a person typing, so the same refusal
    leaves through the person-facing door, cause and all."""
    with produce.Lockbox.create(recovery=RECOVERY, path=home, passcode=passcode) as box:
        session = _session(console_factory, box)
        status, _, err = _run("resolve not-a-url", session)
        assert status == 2
        assert "e.input.format.command.f" in err
        assert "/oobi/<aid>[/<role>[/<eid>]]" in err
        assert box.facets() == ()


# --- remember: the entry with nothing to resolve (@93zcwvcs) ---
#
# `resolve` is one door into the address book and this is the other. For an identifier that
# carries its own key there is no key state to learn, so the whole act is an alias over a value
# somebody read out to you — which is what finally makes a witness nameable to `mint --witness`.

OWN_KEY_AID = "B" + "M" * 43
"""An identifier that carries its own key: the `B` code says the prefix IS the public key."""


def test_remember_without_a_lockbox_is_refused(console_factory):
    status, _, err = _run(f"remember {OWN_KEY_AID} wan", _session(console_factory))
    assert status == 2
    assert "e.state.missing.session.lockbox.f" in err


def test_remember_wants_an_identifier_and_at_most_a_name_for_it(console_factory):
    """An identifier alone is now a shape: heti asks who it is rather than insisting the label
    arrive on the same line (`this.i` @8t5uez4y). What is still refused is nothing at all, and
    more words than a label."""
    for line in ("remember", f"remember {OWN_KEY_AID} a b"):
        status, _, err = _run(line, _session(console_factory))
        assert status == 2, line
        assert "remember <identifier> <alias>" in err


def test_remember_writes_the_entry_down_and_shows_it_whole(home, passcode, console_factory,
                                                           assert_plain_parity):
    with produce.Lockbox.create(recovery=RECOVERY, path=home, passcode=passcode) as box:
        def render(color):
            session = _session(console_factory, box, color=color)
            assert run_line(f"remember {OWN_KEY_AID} wan", session) == 0
            return session.console.out.getvalue()

        plain = assert_plain_parity(render)
        assert plain == (
            "wan — somebody else's identifier, not yet confirmed.\n"
            f"{uncolored_whois(OWN_KEY_AID)}\n"
            "No OOBIs are on record for it.\n"
            "An alias carries no security claim; compare the full value, never a piece "
            "of it.\n"
            "Nothing was fetched: an identifier that carries its own key has no history "
            "to learn.\n"
            "You can name it as wan from now on, wherever an identifier is asked for.\n"
            # Where the value came from, asked at the moment the entry is made (@7zqsgz78).
            # Nothing answers it here, and silence is the careful reading.
            "Saying this came over a trusted channel means you are satisfied that this "
            "really is the identifier you mean by wan — not only that it reached you "
            "unaltered.\n"
            "Left unconfirmed, which is what wan says wherever it travels. `confirm` "
            "records it later, once you have compared the whole value over a channel you "
            "trust.\n"
        )
        assert box.facet(alias="wan").aid == OWN_KEY_AID


def test_remember_refuses_an_identifier_whose_keys_can_move(home, passcode, console_factory):
    """The negative case, at the surface a person types on: a transferable identifier's
    authority lives in a key history, which is exactly what a bare value cannot carry."""
    with produce.Lockbox.create(recovery=RECOVERY, path=home, passcode=passcode) as box:
        status, _, err = _run(f"remember {AN_AID} them", _session(console_factory, box))
        assert status == 2
        assert "e.input.format.contact.trans.f" in err
        assert box.facets() == ()


def test_remember_refuses_something_that_is_not_an_identifier(home, passcode, console_factory):
    with produce.Lockbox.create(recovery=RECOVERY, path=home, passcode=passcode) as box:
        status, _, err = _run("remember not-an-identifier wan", _session(console_factory, box))
        assert status == 2
        assert "e.input.format.contact.aid.f" in err
        assert box.facets() == ()


def test_status_of_an_entry_nobody_resolved_says_there_is_no_history_yet(home, passcode,
                                                                        console_factory):
    """An entry can now exist with nothing behind it, so a screen that reads key state has to
    answer for the case where there is none — and the fact is the one `resolve` reports."""
    with produce.Lockbox.create(recovery=RECOVERY, path=home, passcode=passcode) as box:
        box.remember(aid=OWN_KEY_AID, alias="wan")
        status, _, err = _run("status wan", _session(console_factory, box))
        assert status == 2
        assert "e.state.missing.kel.r" in err


def test_refresh_of_an_entry_nobody_resolved_has_nowhere_to_ask(home, passcode, console_factory):
    with produce.Lockbox.create(recovery=RECOVERY, path=home, passcode=passcode) as box:
        box.remember(aid=OWN_KEY_AID, alias="wan")
        status, _, err = _run("refresh wan", _session(console_factory, box))
        assert status == 2
        assert "e.state.missing.oobi.f" in err


def test_a_remembered_entry_is_designated_by_alias_by_prefix_or_in_full(home, passcode):
    """The consequence @93zcwvcs names: `mint --witness` and `rotate --add` read an entry the
    same way every other command reads one, so all three spellings reach one designation.

    Straight at `_designated`, because what is under test is the resolution and not the
    inception — designating for real needs a witness with an address, which is
    `test_network_commands.py`'s to prove.
    """
    from heti.tui.commands import _designated

    with produce.Lockbox.create(recovery=RECOVERY, path=home, passcode=passcode) as box:
        box.remember(aid=OWN_KEY_AID, alias="wan")

        assert _designated(box, "wan") == OWN_KEY_AID
        assert _designated(box, OWN_KEY_AID[:8]) == OWN_KEY_AID
        assert _designated(box, OWN_KEY_AID) == OWN_KEY_AID
