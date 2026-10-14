"""V3: the credential screens — `credentials`, `credential <said>`, `forget <said>`.

Real lockboxes in tmp paths and witnessless mint, the produce suite's own pattern; no network
anywhere, because every act these screens read from — issuing, admitting — completes locally
when both parties live in one lockbox. That arrangement is also what makes the isolation rows
sharp: two identifiers share a store and neither screen can be made to show the other's.

Three doctrines are on trial here. A credential is **held or issued by an identifier**, so every
one of these commands acts as the identifier `use` chose and says so; there is no lockbox-wide
listing to type. What a screen shows is **what is kept**, and where a credential *stands* is
re-verified at the moment it is asked for — so the standing line says when it was checked and
never reports a remembered verdict (`this.i` @368skmjs). And **forgetting is not revoking**: the
ceremony says so in as many words before it asks for the word.
"""

from .conftest import RECOVERY

import asyncio
import io

import pytest
from keri.acdc import messaging
from keri.core import scheming, serdering

from heti.anchored import produce
from heti.anchored.produce import credentials
from heti.anchored.produce.credentials import _GENUS as GENUS
from heti.tui.commands import run_line
from heti.tui.console import Console
from heti.tui.session import Session

from .conftest import uncolored_pill, uncolored_whois

NONE = dict(witnesses=(), toad=0)

SCHEMA_RAW = scheming.Schemer(sed={
    "$id": "",
    "title": "Membership",
    "description": "What a club says about the people in it.",
    "type": "object",
    "properties": {
        "a": {
            "type": "object",
            "properties": {"i": {"type": "string"}, "grade": {"type": "string"}},
        },
    },
}).raw
SCHEMA_SAID = scheming.Schemer(raw=SCHEMA_RAW).said

BARE_RAW = scheming.Schemer(sed={"$id": "", "type": "object"}).raw
BARE_SAID = scheming.Schemer(raw=BARE_RAW).said

ATTRS = {"grade": "gold"}


@pytest.fixture
def box(home, passcode):
    with produce.Lockbox.create(recovery=RECOVERY, path=home, passcode=passcode) as opened:
        yield opened


@pytest.fixture
async def club(box):
    facet = await box.mint(alias="the-club", **NONE)
    box.learn_schema(raw=SCHEMA_RAW)
    return facet


@pytest.fixture
async def member(box):
    return await box.mint(alias="marta", **NONE)


@pytest.fixture
async def registry(club):
    return await club.create_registry()


@pytest.fixture
async def issuance(registry, member):
    return await registry.issue(schema=SCHEMA_SAID, attributes=ATTRS, issuee=member.aid)


def _said(issuance) -> str:
    return serdering.SerderACDC(raw=issuance.acdc[len(GENUS):]).said


async def _admitted(club, member, issuance):
    return await member.admit(grant=club.grant(issuance=issuance, recipient=member.aid),
                              recency=60)


def _session(console_factory, box=None, active=None, **kwargs):
    session = Session(console=console_factory(**kwargs))
    session.lockbox = box
    session.active = active
    return session


def _run(line, session):
    status = run_line(line, session)
    return status, session.console.out.getvalue(), session.console.err.getvalue()


async def _typed(line, session):
    """One command, off the loop this test is running on.

    The command bridge runs its coroutine with ``asyncio.run`` on the calling thread, so any
    screen that reaches an async library verb — and `credential` re-checks, which is one —
    has to be driven from a thread of its own. ``test_schemas.py`` splits its rows the same
    way, for the same reason.
    """
    status = await asyncio.to_thread(run_line, line, session)
    return status, session.console.out.getvalue(), session.console.err.getvalue()


def _pill(value):
    return uncolored_pill(value)


# --- U11.1: `credentials` — one identifier's own, in the two roles ---


def test_credentials_without_a_lockbox_is_refused(console_factory):
    status, _, err = _run("credentials", _session(console_factory))
    assert status == 2
    assert "e.state.missing.session.lockbox.f" in err


async def test_credentials_without_an_active_identifier_asks_for_one(box, club,
                                                                     console_factory):
    """A credential is kept by an identifier, so there is no lockbox-wide listing to fall
    back on — an enumeration that crossed identifiers is the correlation handle isolation
    exists to deny (@3v6pr7st)."""
    status, out, err = _run("credentials", _session(console_factory, box))

    assert (status, out) == (2, "")
    assert "e.state.missing.session.facet.f" in err
    assert "`use <alias>`" in err


async def test_an_identifier_that_keeps_nothing_says_so_plainly(box, club, console_factory):
    status, out, err = _run("credentials", _session(console_factory, box, club))
    assert (status, err) == (0, "")
    assert out == "the-club keeps no credentials.\n"


async def test_credentials_lists_what_is_held_and_what_was_issued(box, club, member, issuance,
                                                                   console_factory,
                                                                   assert_plain_parity):
    """The issuer keeps what it issued and the member keeps what it admitted, in one store and
    without either listing reaching the other (@368skmjs)."""
    await _admitted(club, member, issuance)
    said = _said(issuance)

    def render(color, active):
        session = _session(console_factory, box, active, color=color)
        assert _run("credentials", session)[0] == 0
        return session.console.out.getvalue()

    assert assert_plain_parity(lambda color: render(color, club)) == (
        "The credentials the-club keeps:\n"
        f"Membership  {_pill(said)}  issued\n"
    )
    assert assert_plain_parity(lambda color: render(color, member)) == (
        "The credentials marta keeps:\n"
        f"Membership  {_pill(said)}  held\n"
    )


async def test_a_credential_under_a_schema_with_no_title_is_named_by_the_schema_said(
        box, club, console_factory):
    """The schema is shown by the name it gives itself, and where it gives none its SAID
    stands for it — inventing a name is worse than showing the value."""
    bare = box.learn_schema(raw=BARE_RAW)
    registry = await club.create_registry()
    await registry.issue(schema=bare, attributes={})

    status, out, err = _run("credentials", _session(console_factory, box, club))

    assert (status, err) == (0, "")
    assert out.splitlines()[1].startswith(BARE_SAID)


async def test_each_role_can_be_asked_for_on_its_own(box, club, member, issuance,
                                                     console_factory):
    await _admitted(club, member, issuance)
    said = _said(issuance)

    for line, expected in (
        ("credentials --issued", f"The credentials the-club issued:\nMembership  {_pill(said)}  "
                                 f"issued\n"),
        ("credentials --held", "the-club holds no credentials.\n"),
    ):
        status, out, err = _run(line, _session(console_factory, box, club))
        assert (status, err) == (0, "")
        assert out == expected

    status, out, _ = _run("credentials --issued", _session(console_factory, box, member))
    assert (status, out) == (0, "marta has issued no credentials.\n")

    status, out, _ = _run("credentials --held", _session(console_factory, box, member))
    assert (status, out) == (0, f"The credentials marta holds:\nMembership  {_pill(said)}  "
                                f"held\n")


def test_credentials_refuses_both_halves_at_once(box, console_factory):
    status, out, err = _run("credentials --held --issued", _session(console_factory, box))
    assert (status, out) == (2, "")
    assert "e.input.format.command.f" in err
    assert "opposite halves" in err


def test_credentials_takes_flags_and_no_words(box, console_factory):
    status, _, err = _run("credentials mine", _session(console_factory, box))
    assert status == 2
    assert "e.input.format.command.f" in err


# --- U11.2: `credential <said-or-prefix>` — one whole, and where it stands right now ---


async def test_credential_shows_one_whole_with_its_standing_rechecked(box, club, member,
                                                                       issuance,
                                                                       console_factory,
                                                                       assert_plain_parity):
    """U11.2. The full SAID on its whois line, the parties as alias plus pill, what the
    credential says — and a standing that was computed a moment ago rather than remembered."""
    await _admitted(club, member, issuance)
    said = _said(issuance)

    def render(color):
        session = _session(console_factory, box, member, color=color)
        assert _run(f"credential {said}", session)[0] == 0
        return session.console.out.getvalue()

    assert await asyncio.to_thread(assert_plain_parity, render) == (
        "Membership — a credential marta holds.\n"
        f"{uncolored_whois(said)}\n"
        f"Issued by the-club  {_pill(club.aid)}\n"
        f"Issued to marta  {_pill(member.aid)}\n"
        "What it says:\n"
        "  grade: gold\n"
        "Standing, checked just now: issued.\n"
    )


async def test_a_credential_whose_chain_went_unwalked_says_so_on_the_screen(
        box, club, member, registry, console_factory):
    """@8msd40ht. The caveat @7glgxqpp carries in the NAME of `unwalked_edges` reaches a program
    and never reached a person: this screen rendered `verdict.state` alone, so a credential whose
    chain heti deliberately did not follow read exactly like one with no edges.

    Before @7glgxqpp such a credential REFUSED here, and a refusal is information — the operator
    learned something was beyond what heti handles. A clean standing line was strictly less than
    they had. The sentence states what heti did not do; a caller wanting the edges themselves
    reads the verdict, because a terminal surfaces meaning and not JSON."""
    chained = await registry.issue(schema=SCHEMA_SAID, attributes=ATTRS, issuee=member.aid,
                                   edge={"identity": {"n": "E" + "A" * 43, "s": SCHEMA_SAID,
                                                      "o": "E1E"}})
    await _admitted(club, member, chained)

    status, out, err = await _typed(f"credential {_said(chained)}",
                                    _session(console_factory, box, member))

    assert (status, err) == (0, "")
    assert "Standing, checked just now: issued." in out
    assert "did not follow" in out, "the screen must say the chain went unwalked"


async def test_a_credential_with_no_edges_says_nothing_about_chains(box, club, member, issuance,
                                                                    console_factory):
    """The other half: the caveat appears only where it is true. A line that showed up on every
    credential would be noise, and noise is how a real caveat stops being read."""
    await _admitted(club, member, issuance)

    status, out, err = await _typed(f"credential {_said(issuance)}",
                                    _session(console_factory, box, member))

    assert (status, err) == (0, "")
    assert "did not follow" not in out


async def test_the_issuers_own_screen_says_it_issued_it(box, club, issuance, console_factory):
    status, out, err = await _typed(f"credential {_said(issuance)}",
                                    _session(console_factory, box, club))

    assert (status, err) == (0, "")
    assert out.startswith("Membership — a credential the-club issued.\n")


async def test_a_credential_is_found_by_the_front_of_its_said(box, club, issuance,
                                                              console_factory):
    said = _said(issuance)
    status, out, err = await _typed(f"credential {said[:8]}",
                                    _session(console_factory, box, club))

    assert (status, err) == (0, "")
    assert f"\n{uncolored_whois(said)}\n" in out, "the whole SAID, on its whois line"


async def test_a_prefix_two_credentials_answer_to_is_never_guessed_between(box, club, registry,
                                                                           console_factory):
    await registry.issue(schema=SCHEMA_SAID, attributes={"grade": "gold"})
    await registry.issue(schema=SCHEMA_SAID, attributes={"grade": "silver"})

    status, out, err = await _typed("credential E", _session(console_factory, box, club))

    assert (status, out) == (2, "")
    assert "e.state.conflict.credential.prefix.f" in err
    assert "2 credentials" in err


async def test_credential_refuses_a_said_this_identifier_keeps_nothing_under(box, club, member,
                                                                             issuance,
                                                                             console_factory):
    """Including one another identifier in the same lockbox keeps: the question was asked of
    an identifier that retains nothing like it, and that is the honest answer."""
    await _admitted(club, member, issuance)

    status, out, err = await _typed(f"credential {_said(issuance)}",
                                    _session(console_factory, box, await box.mint(**NONE)))

    assert (status, out) == (2, "")
    assert "e.state.missing.credential.f" in err
    assert "keeps no copy of that credential" in err


async def test_an_untargeted_credential_says_it_names_no_holder(box, club, registry,
                                                                console_factory):
    issuance = await registry.issue(schema=SCHEMA_SAID, attributes=ATTRS)

    status, out, err = await _typed(f"credential {_said(issuance)}",
                                    _session(console_factory, box, club))

    assert (status, err) == (0, "")
    assert "Issued to nobody: it names no holder, so it binds to none.\n" in out


async def test_a_credential_that_states_nothing_says_that_too(box, club, console_factory):
    bare = box.learn_schema(raw=BARE_RAW)
    registry = await club.create_registry()
    issuance = await registry.issue(schema=bare, attributes={})

    status, out, err = await _typed(f"credential {_said(issuance)}",
                                    _session(console_factory, box, club))

    assert (status, err) == (0, "")
    assert "It states no attributes of its own.\n" in out


async def test_a_stated_issuance_time_is_shown_as_the_credentials_own_word(box, club, registry,
                                                                           console_factory):
    stamped = "2026-08-16T00:00:00.000000+00:00"
    issuance = await registry.issue(schema=SCHEMA_SAID,
                                    attributes={"grade": "gold", "dt": stamped})

    status, out, _ = await _typed(f"credential {_said(issuance)}",
                                  _session(console_factory, box, club))

    assert status == 0
    assert f"Issued at {stamped}, by its own account.\n" in out


async def test_a_revoked_credential_shows_where_it_stands_rather_than_failing(box, club,
                                                                              registry,
                                                                              issuance,
                                                                              console_factory):
    """A revocation is an answer to the question the screen asked, not a failure of the
    command: the credential is still kept here, and what changed is where it stands."""
    await registry.revoke(said=_said(issuance))

    status, out, err = await _typed(f"credential {_said(issuance)}",
                                    _session(console_factory, box, club))

    assert (status, err) == (0, "")
    assert "Standing, checked just now: revoked. Only a fresh issuance could change that.\n" \
        in out
    assert _said(issuance) in out, "what is kept is still shown"


async def test_a_credential_from_a_party_this_lockbox_does_not_know_shows_it_whole(
        box, club, member, console_factory):
    """Two rules meet on one screen. A party with no entry here renders as its own identifier,
    in full, because inventing a name is a worse lie than showing the bytes (§4). And the
    standing cannot be checked from what is here — so the screen says it could not check, which
    is the one answer that must never be quietly replaced by a remembered one (@368skmjs). The
    retention is driven through the library's own verb, standing in for a lockbox some other
    heti consumer filled."""
    stranger = "E" + "M" * 43
    foreign = messaging.acdcmap(israid=stranger, regid="E" + "N" * 43, schema=SCHEMA_SAID,
                                attribute={"grade": "gold"}, iseaid=member.aid)
    credentials.keep(lockbox=box, aid=member.aid, role=produce.HELD,
                     acdc=GENUS + foreign.raw, tel=GENUS)

    status, out, err = await _typed(f"credential {foreign.said}",
                                    _session(console_factory, box, member))

    assert (status, err) == (0, "")
    assert f"Issued by {stranger}  {_pill(stranger)}\n" in out
    assert "I could not check where it stands just now (e.input.format.registry.f): " in out
    assert "The registry evidence does not verify" in out, (
        "a code this surface has no wording for degrades to the library's own sentence rather "
        "than failing"
    )


# --- U11.3: `forget <said>` — the ceremony, and what it is careful to say it is not ---


async def test_forget_says_it_is_not_revoking_and_asks_for_the_word(box, club, issuance,
                                                                    console_factory):
    """U11.3. The deliberate friction `abandon` and `confirm` use, for the same reason — and
    the prose has one job the others do not: to keep two acts apart that could be confused."""
    said = _said(issuance)
    prompts = []
    session = _session(console_factory, box, club, answers=("forgotten",), prompts=prompts)

    status, out, err = _run(f"forget {said}", session)

    assert (status, err) == (0, "")
    assert prompts == ["Type the word forgotten to go through with it: "]
    assert out == (
        "Acting as the-club.\n"
        f"Forgetting {said} means this lockbox stops keeping it: the credential's own bytes "
        "and the registry evidence that came with them.\n"
        "Forgetting is not revoking. A credential you issued stays valid to everyone else "
        "until you revoke it, and revoking is an act in a registry the world can see; "
        "forgetting happens here and nowhere else.\n"
        f"Forgotten: the-club no longer keeps {said}.\n"
    )
    assert club.credentials() == ()


async def test_anything_but_the_word_declines_and_keeps_the_credential(box, club, issuance,
                                                                       console_factory):
    for typed in ("Forgotten", " forgotten ", "forget", "y", ""):
        session = _session(console_factory, box, club, answers=[typed])
        status, _, err = _run(f"forget {_said(issuance)}", session)

        assert status == 2, typed
        assert "e.input.missing.confirmation.forgotten.f" in err
        assert len(club.credentials()) == 1, "nothing was dropped"


async def test_the_end_of_input_declines_too(box, club, issuance):
    """A pipe running dry is a person who did not answer, and an unanswered ceremony is a
    declined one — the rule `confirm` and `abandon` already follow."""
    def gone(prompt):
        raise EOFError

    session = Session(console=Console(out=io.StringIO(), err=io.StringIO(), ask=gone))
    session.lockbox, session.active = box, club

    assert run_line(f"forget {_said(issuance)}", session) == 2
    assert "e.input.missing.confirmation.forgotten.f" in session.console.err.getvalue()
    assert len(club.credentials()) == 1


async def test_forgetting_what_this_identifier_never_kept_is_refused_before_the_question(
        box, club, member, issuance, console_factory):
    """Asking somebody to type a word whose answer cannot matter is the part worth avoiding."""
    await _admitted(club, member, issuance)
    prompts = []
    session = _session(console_factory, box, await box.mint(**NONE), prompts=prompts)

    status, out, err = _run(f"forget {_said(issuance)}", session)

    assert (status, out) == (2, "")
    assert "e.state.missing.credential.f" in err
    assert prompts == [], "no ceremony for an act that cannot happen"
    assert len(member.credentials()) == 1


async def test_forgetting_one_identifiers_copy_leaves_the_others(box, club, member, issuance,
                                                                  console_factory):
    """The two copies are two identifiers' own affairs, which is what facet-affine retention
    means — and it is the clearest demonstration that forgetting revokes nothing."""
    await _admitted(club, member, issuance)
    session = _session(console_factory, box, club, answers=("forgotten",))

    assert _run(f"forget {_said(issuance)}", session)[0] == 0

    assert club.credentials() == ()
    assert len(member.credentials()) == 1
    assert _run("credentials", _session(console_factory, box, member))[1].endswith("held\n")


def test_forget_wants_something_to_forget(box, console_factory):
    status, _, err = _run("forget", _session(console_factory, box))
    assert status == 2
    assert "forget <said>" in err
