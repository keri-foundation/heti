"""V2: the schema screens — `schemas`, `schema <said>`, `learn <file-or-url-or-said>`.

Real lockboxes in tmp paths, the produce suite's own pattern, and no witnesses anywhere: a
schema has no key state, no controller and no receipts, so nothing in this vertical has a
witness's job to do. The Pool rule in ``test_network_commands.py`` is about witnesses; the one
network case here is a schema OOBI, which is an unauthenticated GET whose answer addresses
itself — so it is served by the produce suite's own ``Relay`` in ``CANNED`` mode, a real socket
speaking real HTTP with nothing behind it.

The screens that reach the network are written as async tests running the command through
``asyncio.to_thread``: the command bridge calls ``asyncio.run`` on the calling thread, so the
test's own loop must stay free to serve the host while the command waits on it. Everything else
is a synchronous function, the same way ``test_contacts.py`` splits them.
"""

import asyncio

import pytest
from entviz.terminal import pill as entviz_pill
from entviz.terminal import whois as entviz_whois
from keri.core import scheming
from produce.witnesses import CANNED, DROP, Relay

from heti.anchored import produce
from heti.tui.commands import run_line
from heti.tui.session import Session

SCHEMA_RAW = scheming.Schemer(sed={
    "$id": "",
    "title": "Membership",
    "description": "What a club says about the people in it.",
    "type": "object",
    "properties": {
        "a": {
            "type": "object",
            "properties": {"i": {"type": "string"}, "grade": {"type": "string"},
                           "joined": {"type": "string"}},
        },
    },
}).raw
SCHEMA_SAID = scheming.Schemer(raw=SCHEMA_RAW).said

BARE_RAW = scheming.Schemer(sed={"$id": "", "type": "object"}).raw
BARE_SAID = scheming.Schemer(raw=BARE_RAW).said

A_SAID = "EBelQskn5B8W5CF6NeuDnyETFUCPcB4pHCL31SChQh9Z"
"""A SAID no lockbox here holds bytes for — what a pointer points at."""


@pytest.fixture
def box(home, passcode):
    with produce.Lockbox.create(path=home, passcode=passcode) as opened:
        yield opened


@pytest.fixture
async def host():
    """One HTTP host answering every path with whatever ``body`` holds."""
    relay = await Relay(target=0, mode=CANNED, body=SCHEMA_RAW).start()
    try:
        yield relay
    finally:
        await relay.stop()


def _session(console_factory, box=None, **kwargs):
    session = Session(console=console_factory(**kwargs))
    session.lockbox = box
    return session


def _run(line, session):
    status = run_line(line, session)
    return status, session.console.out.getvalue(), session.console.err.getvalue()


async def _typed(line, session):
    """One command, off the loop this test is serving the host from."""
    status = await asyncio.to_thread(run_line, line, session)
    return status, session.console.out.getvalue(), session.console.err.getvalue()


def _oobi(relay, said):
    return f"{relay.url}oobi/{said}"


# --- U10.1: `schemas` — the listing, and the two states in a column ---


def test_schemas_without_a_lockbox_is_refused(console_factory):
    status, _, err = _run("schemas", _session(console_factory))
    assert status == 2
    assert "e.state.missing.session.lockbox.f" in err


def test_a_lockbox_with_no_schemas_says_so_plainly(box, console_factory):
    status, out, err = _run("schemas", _session(console_factory, box))
    assert (status, err) == (0, "")
    assert out == "This lockbox holds no schemas.\n"


def test_schemas_lists_what_is_known_and_what_is_only_pointed_at(box, console_factory,
                                                                 assert_plain_parity):
    box.learn_schema(raw=SCHEMA_RAW)
    box.note_schema(said=A_SAID, oobi=f"http://host:7723/oobi/{A_SAID}")

    def render(color):
        session = _session(console_factory, box, color=color)
        assert _run("schemas", session)[0] == 0
        return session.console.out.getvalue()

    assert assert_plain_parity(render) == (
        f"{A_SAID}  {entviz_pill(A_SAID).plain}  pointed at\n"
        f"Membership{' ' * (len(A_SAID) - len('Membership'))}  "
        f"{entviz_pill(SCHEMA_SAID).plain}  known\n"
    )


def test_a_schema_with_no_title_of_its_own_is_named_by_its_said(box, console_factory):
    box.learn_schema(raw=BARE_RAW)

    status, out, _ = _run("schemas", _session(console_factory, box))

    assert status == 0
    assert out.startswith(BARE_SAID), "inventing a name is worse than showing the value"


def test_schemas_known_shows_only_the_ones_whose_bytes_are_here(box, console_factory):
    box.learn_schema(raw=SCHEMA_RAW)
    box.note_schema(said=A_SAID, oobi=f"http://host:7723/oobi/{A_SAID}")

    status, out, err = _run("schemas --known", _session(console_factory, box))

    assert (status, err) == (0, "")
    assert out == f"Membership  {entviz_pill(SCHEMA_SAID).plain}  known\n"


def test_schemas_pointed_shows_only_the_ones_nobody_has_fetched(box, console_factory):
    box.learn_schema(raw=SCHEMA_RAW)
    box.note_schema(said=A_SAID, oobi=f"http://host:7723/oobi/{A_SAID}")

    status, out, err = _run("schemas --pointed", _session(console_factory, box))

    assert (status, err) == (0, "")
    assert out == f"{A_SAID}  {entviz_pill(A_SAID).plain}  pointed at\n"


def test_each_filter_says_what_it_found_none_of(box, console_factory):
    for flag, said in (("--known", "no schemas it has fetched"),
                       ("--pointed", "no schemas it has only been pointed at")):
        status, out, _ = _run(f"schemas {flag}", _session(console_factory, box))
        assert (status, out) == (0, f"This lockbox holds {said}.\n")


def test_schemas_refuses_both_halves_at_once(box, console_factory):
    status, out, err = _run("schemas --known --pointed", _session(console_factory, box))
    assert (status, out) == (2, "")
    assert "e.input.format.command.f" in err
    assert "opposite halves" in err


def test_schemas_takes_flags_and_no_words(box, console_factory):
    status, _, err = _run("schemas everything", _session(console_factory, box))
    assert status == 2
    assert "e.input.format.command.f" in err


# --- U10.2: `schema <said>` — one whole, whichever state it is in ---


def test_schema_shows_a_known_one_whole(box, console_factory, assert_plain_parity):
    box.learn_schema(raw=SCHEMA_RAW)

    def render(color):
        session = _session(console_factory, box, color=color)
        assert _run(f"schema {SCHEMA_SAID}", session)[0] == 0
        return session.console.out.getvalue()

    assert assert_plain_parity(render) == (
        "Membership — a schema this lockbox knows.\n"
        f"{entviz_whois(SCHEMA_SAID).plain}\n"
        "Its full SAID, on a line of its own:\n"
        f"{SCHEMA_SAID}\n"
        "What a club says about the people in it.\n"
        "Issuing under it asks for:\n"
        "  grade\n"
        "  joined\n"
    )


def test_a_schema_is_found_by_the_front_of_its_said(box, console_factory):
    box.learn_schema(raw=SCHEMA_RAW)

    status, out, err = _run(f"schema {SCHEMA_SAID[:8]}", _session(console_factory, box))

    assert (status, err) == (0, "")
    assert f"\n{SCHEMA_SAID}\n" in out, "the whole SAID, on a line of its own"


def test_a_prefix_two_schemas_answer_to_is_never_guessed_between(box, console_factory):
    box.learn_schema(raw=SCHEMA_RAW)
    box.note_schema(said=A_SAID, oobi=f"http://host:7723/oobi/{A_SAID}")

    status, out, err = _run("schema E", _session(console_factory, box))

    assert (status, out) == (2, "")
    assert "e.state.conflict.schema.prefix.f" in err
    assert "2 schemas" in err


def test_schema_shows_a_pointed_at_one_and_says_what_is_missing(box, console_factory,
                                                                assert_plain_parity):
    box.note_schema(said=A_SAID, oobi=f"http://host:7723/oobi/{A_SAID}")

    def render(color):
        session = _session(console_factory, box, color=color)
        assert _run(f"schema {A_SAID}", session)[0] == 0
        return session.console.out.getvalue()

    assert assert_plain_parity(render) == (
        f"{A_SAID} — a schema this lockbox has only been pointed at.\n"
        f"{entviz_whois(A_SAID).plain}\n"
        "Its full SAID, on a line of its own:\n"
        f"{A_SAID}\n"
        "Where to fetch it:\n"
        f"http://host:7723/oobi/{A_SAID}\n"
        f"Nobody has fetched it, so I can't say what issuing under it would ask for; "
        f"`learn {A_SAID}` fetches it.\n"
    )


def test_a_known_schema_that_asks_for_nothing_says_that_too(box, console_factory):
    box.learn_schema(raw=BARE_RAW)

    status, out, err = _run(f"schema {BARE_SAID}", _session(console_factory, box))

    assert (status, err) == (0, "")
    assert out.endswith(
        "It declares no attribute fields of its own, so issuing under it would ask for "
        "nothing.\n"
    )


def test_schema_refuses_a_said_this_lockbox_knows_nothing_about(box, console_factory):
    status, out, err = _run(f"schema {A_SAID}", _session(console_factory, box))
    assert (status, out) == (2, "")
    assert "e.state.missing.schema.f" in err
    assert "I don't know any schema by that name." in err


def test_schema_wants_something_to_look_up(box, console_factory):
    status, _, err = _run("schema", _session(console_factory, box))
    assert status == 2
    assert "schema <said-or-prefix>" in err


# --- U10.3: `learn` — one verb, three ways a schema arrives ---


def test_learn_takes_a_schema_from_a_file_and_shows_what_arrived(box, tmp_path,
                                                                 console_factory):
    where = tmp_path / "membership.json"
    where.write_bytes(SCHEMA_RAW)

    status, out, err = _run(f"learn {where}", _session(console_factory, box))

    assert (status, err) == (0, "")
    assert out.startswith("Membership — a schema this lockbox knows.\n")
    assert box.schema(said=SCHEMA_SAID).known is True


def test_learn_refuses_a_file_that_is_not_a_schema(box, tmp_path, console_factory):
    where = tmp_path / "nonsense.json"
    where.write_bytes(b'{"type": "object"}')

    status, out, err = _run(f"learn {where}", _session(console_factory, box))

    assert (status, out) == (2, "")
    assert "e.input.format.schema.f" in err
    assert "carries its own SAID" in err


def test_learn_reports_a_path_that_is_not_there_in_the_systems_own_words(box, tmp_path,
                                                                        console_factory):
    status, _, err = _run(f"learn {tmp_path / 'absent.json'}", _session(console_factory, box))

    assert status == 2
    assert "e.env.filesystem.f" in err


def test_learn_wants_something_to_learn(box, console_factory):
    status, _, err = _run("learn", _session(console_factory, box))
    assert status == 2
    assert "learn <file-or-url-or-said>" in err


async def test_learn_fetches_a_schema_from_an_address(box, host, console_factory):
    session = _session(console_factory, box)

    status, out, err = await _typed(f"learn {_oobi(host, SCHEMA_SAID)}", session)

    assert (status, err) == (0, "")
    assert out.startswith("Membership — a schema this lockbox knows.\n")
    assert f"\n{_oobi(host, SCHEMA_SAID)}\n" in out, "where it came from, on its own line"
    assert box.schema(said=SCHEMA_SAID).known is True


async def test_learn_resolves_a_pointer_this_lockbox_already_holds(box, host,
                                                                   console_factory):
    box.note_schema(said=SCHEMA_SAID, oobi=_oobi(host, SCHEMA_SAID))
    session = _session(console_factory, box)

    status, out, err = await _typed(f"learn {SCHEMA_SAID[:8]}", session)

    assert (status, err) == (0, "")
    assert out.startswith("Membership — a schema this lockbox knows.\n")


async def test_learn_passes_an_unanswered_address_through_as_retryable(box, host,
                                                                       console_factory):
    host.mode = DROP
    session = _session(console_factory, box)

    status, out, err = await _typed(f"learn {_oobi(host, SCHEMA_SAID)}", session)

    assert (status, out) == (2, "")
    assert "e.env.oobi.timeout.r" in err
    assert "Retrying may help" in err
    assert box.schemas() == (), "nothing written, which is what makes the retry honest"


async def test_learn_refuses_an_address_that_serves_a_different_schema(box, host,
                                                                       console_factory):
    box.note_schema(said=A_SAID, oobi=_oobi(host, A_SAID))
    session = _session(console_factory, box)

    status, out, err = await _typed(f"learn {A_SAID}", session)

    assert (status, out) == (2, "")
    assert "e.proof.schema.said.f" in err
    assert box.schema(said=A_SAID).known is False


def test_learn_refuses_an_address_that_is_not_one_i_can_fetch(box, console_factory):
    status, _, err = _run("learn ftp://host/schema.json", _session(console_factory, box))
    assert status == 2
    assert "e.input.format.command.f" in err


# --- U10.4: the schemas a person already has reach `find` too ---


def test_find_matches_a_schema_by_its_title_and_by_its_said(box, console_factory):
    box.learn_schema(raw=SCHEMA_RAW)
    row = f"Membership  {entviz_pill(SCHEMA_SAID).plain}  schema\n"

    for query in ("membership", SCHEMA_SAID[:6]):
        status, out, err = _run(f"find {query}", _session(console_factory, box))
        assert (status, err) == (0, "")
        assert out == row


def test_find_says_nothing_answers_when_no_schema_does_either(box, console_factory):
    box.learn_schema(raw=SCHEMA_RAW)

    status, out, _ = _run("find zork", _session(console_factory, box))

    assert (status, out) == (0, "Nothing in this lockbox answers to zork.\n")
