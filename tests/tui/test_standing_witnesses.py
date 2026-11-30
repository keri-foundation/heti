"""A standing witness set: one file a person writes, and the copy each lockbox keeps.

`this.i` @7trt3us8. Every `mint` used to name its witnesses and its toad on the command line,
which is the notary re-selected for every house. An externalized config for the *application*
carries the set a person chose once, ``create`` copies it into the new lockbox, and after that
**the lockbox's own copy is the only thing consulted** — there is no runtime precedence and no
fallback, because an edit to the application file that silently changed what an existing
lockbox mints under is the retroactive change that node rejects everywhere.

Four things about this fail silently, and each has a row here that would notice:

1. **The demo must not read the developer's own config.** ``heti demo`` runs ``create`` three
   times, so a demo that inherited ``~/.config/heti`` would regold differently on a machine
   that has one and fail in CI, which has none. It is pinned by construction rather than by
   care: a :class:`~heti.tui.session.Session` carries the application file it was given, the
   REPL's composition root is the only place that fills one in, and the demo builds its own
   sessions. The row below plants a config full of witnesses and runs the whole demo against
   the shipped transcript.
2. **Deliberately unwitnessed must stay sayable.** @0wrjurj0 supports incepting with no
   witnesses and insists the weak posture must never be silent; with a standing set, bare
   ``mint`` now designates it, so ``--no-witnesses`` is the explicit route and the screen says
   it was taken.
3. **The library must not learn about any of this.** Enforced structurally, next door in
   ``tests/test_config_quarantine.py``.
4. **An absent config changes nothing.** No application file, or a lockbox made before this
   existed, behaves exactly as it did: bare ``mint`` designates nobody.

The live rows use the produce suite's Pool, for the same reason ``test_network_commands.py``
does: the point of the feature is that a set nobody typed really receipts, and only witnesses
that really receipt can show that.
"""


from __future__ import annotations

from .conftest import PASSCODE_SHOWN, RECOVERY

import asyncio
import os
import stat

import pytest
from produce.witnesses import Pool

from heti.anchored import produce
from heti.tui import config
from heti.tui.commands import run_line
from heti.tui.session import Session

# --- what a config file looks like, in this suite ---------------------------------------


def written(directory, body: str) -> str:
    """An application config at ``directory``, and the path to it."""
    folder = os.path.join(str(directory), "heti")
    os.makedirs(folder, exist_ok=True)
    path = os.path.join(folder, config.FILE)
    with open(path, "w", encoding="utf-8") as sink:
        sink.write(body)
    return path


def naming(*oobis: str, toad: int) -> str:
    """The file a person writes when they have chosen their notaries."""
    listed = ",\n".join(f'  "{oobi}"' for oobi in oobis)
    return f"[witnesses]\noobis = [\n{listed}\n]\ntoad = {toad}\n"


def _session(console_factory, *, application=None, **kwargs):
    return Session(console=console_factory(**kwargs), config=application)


def _run(line, session):
    status = run_line(line, session)
    return status, session.console.out.getvalue(), session.console.err.getvalue()


async def _typed(line, session):
    """One command, off the loop a test is serving witnesses from."""
    status = await asyncio.to_thread(run_line, line, session)
    return status, session.console.out.getvalue(), session.console.err.getvalue()


# --- reading the file: where it lives, and what a typo in it reads like -------------------


def test_the_application_file_is_the_xdg_one_and_falls_back_to_dot_config(monkeypatch):
    monkeypatch.setenv("XDG_CONFIG_HOME", "/somewhere/xdg")
    assert config.application_file(os.environ) == f"/somewhere/xdg/heti/{config.FILE}"

    monkeypatch.delenv("XDG_CONFIG_HOME", raising=False)
    monkeypatch.setenv("HOME", "/home/nobody")
    assert config.application_file(os.environ) == f"/home/nobody/.config/heti/{config.FILE}"


def test_the_default_environment_is_the_process_one(monkeypatch, tmp_path):
    """Called with nothing, it answers for the machine it is running on."""
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    assert config.application_file() == str(tmp_path / "heti" / config.FILE)


def test_a_lockboxs_own_copy_sits_at_the_top_of_its_home(tmp_path):
    assert config.lockbox_file(str(tmp_path)) == str(tmp_path / config.FILE)


def test_nothing_at_all_is_an_answer_rather_than_a_refusal(tmp_path):
    """No file, and no application file named, are both "there is no standing set"."""
    assert config.read(str(tmp_path / "absent.toml")) is None
    assert config.read(None) is None


def test_a_file_that_is_not_toml_is_refused_by_the_line_it_broke_on(tmp_path, raises_code):
    from heti.tui import errors

    path = written(tmp_path, "[witnesses\noobis = []\n")
    with raises_code(errors.CONFIG_UNREADABLE) as caught:
        config.read(path)
    assert path[:60] in str(caught.value)
    assert "Expected ']'" in str(caught.value), "the parser's own words about the line"


def test_a_directory_where_the_file_should_be_is_the_operating_systems_refusal(tmp_path,
                                                                               raises_code):
    from heti.anchored.produce import errors as produce_errors

    folder = tmp_path / "heti" / config.FILE
    folder.mkdir(parents=True)
    with raises_code(produce_errors.FILESYSTEM_REFUSED):
        config.read(str(folder))


def test_a_file_this_process_may_not_read_is_the_operating_systems_refusal(tmp_path,
                                                                           raises_code):
    from heti.anchored.produce import errors as produce_errors

    path = written(tmp_path, naming("http://witness.example/oobi/B/controller", toad=1))
    os.chmod(path, 0)
    if os.access(path, os.R_OK):  # pragma: no cover - a test run as root reads anything
        pytest.skip("this process can read a mode-000 file, so there is nothing to refuse")
    try:
        with raises_code(produce_errors.FILESYSTEM_REFUSED):
            config.read(path)
    finally:
        os.chmod(path, stat.S_IRUSR | stat.S_IWUSR)


MALFORMED = (
    ("[witnesses]\noobis = [\"http://w/oobi/B/controller\"]\n",
     "names witnesses and no toad"),
    ("[witnesses]\ntoad = \"two\"\noobis = []\n", "a toad that is not a whole number"),
    ("[witnesses]\ntoad = true\noobis = []\n", "a toad that is a yes or no"),
    ("[witnesses]\ntoad = -1\noobis = []\n", "a negative toad"),
    ("[witnesses]\ntoad = 3\noobis = [\"http://w/oobi/B/controller\"]\n",
     "a toad no set that size could meet"),
    ("[witnesses]\noobis = \"http://w/oobi/B/controller\"\ntoad = 1\n",
     "one address where a list belongs"),
    ("[witnesses]\noobis = [4]\ntoad = 1\n", "an address that is not text"),
    ("[witnesses]\noobis = [\"\"]\ntoad = 1\n", "an empty address"),
    ("[witnesses]\noobi = [\"http://w/oobi/B/controller\"]\ntoad = 1\n",
     "a misspelled key, which would otherwise mean no witnesses at all"),
    ("[witness]\noobis = []\n", "a misspelled table, for the same reason"),
    ("witnesses = 3\n", "a value where a table belongs"),
    ("[witnesses]\ntoad = 1\noobis = []\n", "a threshold no witness could meet"),
)


@pytest.mark.parametrize(("body", "why"), MALFORMED, ids=[why for _, why in MALFORMED])
def test_a_config_a_person_mistyped_is_refused_and_says_which_file(tmp_path, raises_code,
                                                                    body, why):
    """Every one of these is a typo rather than a program error, so each reads like one.

    Refusing a misspelled key matters most of all: ``oobi`` where ``oobis`` belongs would
    otherwise parse to a set with no witnesses in it, which is the weak posture arriving
    silently — exactly what @0wrjurj0 forbids.
    """
    from heti.tui import errors

    path = written(tmp_path, body)
    with raises_code(errors.CONFIG_MALFORMED) as caught:
        config.read(path)
    assert str(caught.value).startswith(path[:60]), why


def test_a_copy_that_cannot_be_written_is_the_operating_systems_refusal(tmp_path,
                                                                         raises_code):
    """Whatever the destination turns out to be, the refusal is the system's own words.

    Reported rather than swallowed, because a ``create`` that made a lockbox and quietly failed
    to give it the settings would hand back a lockbox that mints unwitnessed and says nothing.
    """
    from heti.anchored.produce import errors as produce_errors

    settings = config.read(written(tmp_path, naming("http://a/oobi/B/controller", toad=1)))
    with raises_code(produce_errors.FILESYSTEM_REFUSED):
        config.copy_into(str(tmp_path / "no-such-home"), settings)


def test_a_refusal_names_the_file_a_person_would_actually_open(tmp_path, raises_code,
                                                                monkeypatch):
    """The path is echoed whole at the length a real one has.

    The rows above compare a prefix because a pytest temporary directory runs past
    ``bakobo.errors.ARG_CAP``, the bound every echoed value in this repo is held to. This one
    pins what a person really sees, from a path the length of the one they would have: the
    whole thing, no ellipsis, and the mistake after it.
    """
    from heti.tui import errors

    monkeypatch.chdir(tmp_path)
    os.makedirs("home/nobody/.config/heti")
    path = "home/nobody/.config/heti/config.toml"
    with open(path, "w", encoding="utf-8") as sink:
        sink.write("[witnesses]\noobis = [\"http://w/oobi/B/controller\"]\n")

    with raises_code(errors.CONFIG_MALFORMED) as caught:
        config.read(path)

    assert str(caught.value).startswith(f"{path} lists witnesses and gives no `toad`.")
    assert "…" not in str(caught.value)


def test_a_config_that_names_a_set_reports_it_and_keeps_the_bytes_verbatim(tmp_path):
    """The bytes are kept because they are what ``create`` copies: heti reads this file and
    never writes one, so what a lockbox gets is what the person typed, comments and all."""
    body = "# my notaries\n" + naming("http://a/oobi/B/controller",
                                      "http://b/oobi/C/controller", toad=2)
    path = written(tmp_path, body)

    settings = config.read(path)

    assert settings.source == path
    assert settings.raw == body.encode("utf-8")
    assert settings.oobis == ("http://a/oobi/B/controller", "http://b/oobi/C/controller")
    assert settings.toad == 2


def test_a_config_that_names_no_witnesses_at_all_is_a_config(tmp_path):
    """An empty table says "I have thought about this and chosen none", which is a thing a
    person may write. It is not a refusal, and it is not the same as having no file."""
    settings = config.read(written(tmp_path, "[witnesses]\noobis = []\n"))
    assert (settings.oobis, settings.toad) == ((), None)


def test_a_config_with_no_witnesses_table_is_a_config_too(tmp_path):
    settings = config.read(written(tmp_path, "# nothing decided yet\n"))
    assert (settings.oobis, settings.toad) == ((), None)


# --- create: the copy, and the screen that says it was taken -----------------------------


def test_create_without_an_application_config_is_exactly_what_it_was(home, passcode,
                                                                     console_factory):
    """Requirement 4, at the first door: no file, no change, not a word about one."""
    session = _session(console_factory, secrets=[passcode])
    status, out, err = _run(f"create {home}", session)

    assert (status, err) == (0, "")
    assert out == (
        PASSCODE_SHOWN
        + f"Your recovery code is {RECOVERY}.\n"
        "Write it down and keep it apart from this lockbox and its backups. "
        "You need it to mint, rotate, or abandon an identifier. "
        "heti never stores it. If you lose it, none of this lockbox's identifiers "
        "can ever rotate again.\n"
        f"Created a new lockbox at {session.lockbox.path}.\n"
    )
    assert not os.path.exists(config.lockbox_file(session.lockbox.path))
    session.lockbox.close()


def test_create_copies_the_application_config_and_says_that_it_did(tmp_path, home, passcode,
                                                                    console_factory):
    body = naming("http://a/oobi/B/controller", "http://b/oobi/C/controller", toad=2)
    path = written(tmp_path, body)
    session = _session(console_factory, application=path, secrets=[passcode])

    status, out, err = _run(f"create {home}", session)

    assert (status, err) == (0, "")
    copy = config.lockbox_file(session.lockbox.path)
    assert open(copy, "rb").read() == body.encode("utf-8"), "verbatim, never rewritten"
    assert out == (
        PASSCODE_SHOWN
        + f"Your recovery code is {RECOVERY}.\n"
        "Write it down and keep it apart from this lockbox and its backups. "
        "You need it to mint, rotate, or abandon an identifier. "
        "heti never stores it. If you lose it, none of this lockbox's identifiers "
        "can ever rotate again.\n"
        f"Created a new lockbox at {session.lockbox.path}.\n"
        f"I copied your heti settings into it: 2 witnesses, and 2 of them must receipt "
        f"every key event.\n"
        f"This lockbox reads its own copy at {copy} from now on, so editing {path} later "
        f"changes what a new lockbox starts with and never this one.\n"
    )
    session.lockbox.close()


def test_the_screen_says_so_even_when_the_settings_name_no_witnesses(tmp_path, home, passcode,
                                                                      console_factory):
    """The tradeoff @7trt3us8 names is that a person editing the application file will expect
    existing lockboxes to follow, so the screen that takes a copy always says it took one."""
    path = written(tmp_path, "[witnesses]\noobis = []\n")
    session = _session(console_factory, application=path, secrets=[passcode])

    status, out, err = _run(f"create {home}", session)

    assert (status, err) == (0, "")
    assert "I copied your heti settings into it, and they name no witnesses.\n" in out
    session.lockbox.close()


def test_a_mistyped_application_config_refuses_before_a_passcode_is_typed(tmp_path, home,
                                                                          console_factory):
    """Fail closed, and cost the person nothing: no secret asked for, no lockbox made."""
    path = written(tmp_path, "[witnesses]\noobis = [\"http://w/oobi/B/controller\"]\n")
    prompts: list[str] = []
    session = _session(console_factory, application=path, prompts=prompts)

    status, out, err = _run(f"create {home}", session)

    assert (status, out) == (2, "")
    assert "e.input.format.config.witnesses.f" in err
    assert prompts == [], "the passcode was never asked for"
    assert not os.path.exists(home), "and nothing was created"
    assert session.lockbox is None


def test_a_second_create_takes_a_second_copy(tmp_path, passcode, console_factory):
    """A template rather than a source of truth: each lockbox leaves with its own copy, and
    the two are independent from the moment they are taken."""
    path = written(tmp_path, naming("http://a/oobi/B/controller", toad=1))
    session = _session(console_factory, application=path, secrets=[passcode, passcode])
    first, second = str(tmp_path / "one"), str(tmp_path / "two")

    assert _run(f"create {first}", session)[0] == 0
    assert _run(f"create {second}", session)[0] == 0

    assert open(config.lockbox_file(first), "rb").read() == \
        open(config.lockbox_file(second), "rb").read()
    session.lockbox.close()


# --- mint: what a lockbox's own copy defaults, and the two ways to say otherwise ----------


def test_mint_with_no_copy_in_the_lockbox_designates_nobody(home, passcode, console_factory):
    """Requirement 4 at the second door, which is also every lockbox made before this existed:
    a home with no ``config.toml`` in it mints exactly as it always did."""
    with produce.Lockbox.create(recovery=RECOVERY, path=home, passcode=passcode) as box:
        session = _session(console_factory)
        session.lockbox = box

        status, out, err = _run("mint --alias 9-me-as-buyer", session)

        assert (status, err) == (0, "")
        assert box.facet(alias="9-me-as-buyer").key_state.witnesses == ()
        assert "settings" not in out


def test_mint_with_a_copy_that_names_no_witnesses_designates_nobody(home, passcode,
                                                                     console_factory):
    with produce.Lockbox.create(recovery=RECOVERY, path=home, passcode=passcode) as box:
        with open(config.lockbox_file(box.path), "w", encoding="utf-8") as sink:
            sink.write("[witnesses]\noobis = []\n")
        session = _session(console_factory)
        session.lockbox = box

        status, out, err = _run("mint --alias 9-me-as-buyer", session)

        assert (status, err) == (0, "")
        assert box.facet(alias="9-me-as-buyer").key_state.witnesses == ()


def test_mint_never_consults_the_application_config_of_the_machine(tmp_path, home, passcode,
                                                                    console_factory):
    """No runtime precedence and no fallback (@7trt3us8): the application file is a template
    for new lockboxes, so a lockbox that took no copy is not quietly given one at mint."""
    path = written(tmp_path, naming("http://a/oobi/B/controller", toad=1))
    with produce.Lockbox.create(recovery=RECOVERY, path=home, passcode=passcode) as box:
        session = _session(console_factory, application=path)
        session.lockbox = box

        status, _, err = _run("mint --alias 9-me-as-buyer", session)

        assert (status, err) == (0, "")
        assert box.facet(alias="9-me-as-buyer").key_state.witnesses == ()


def test_a_lockbox_copy_a_person_mistyped_refuses_the_mint(home, passcode, console_factory):
    """The copy is a file a person may edit, so a typo in it reads like one — and nothing is
    minted, because a mint that shrugged at an unreadable set would mint the weak posture."""
    with produce.Lockbox.create(recovery=RECOVERY, path=home, passcode=passcode) as box:
        with open(config.lockbox_file(box.path), "w", encoding="utf-8") as sink:
            sink.write("[witnesses]\noobis = [\"http://w/oobi/B/controller\"]\n")
        session = _session(console_factory)
        session.lockbox = box

        status, out, err = _run("mint --alias 9-me-as-buyer", session)

        assert (status, out) == (2, "")
        assert "e.input.format.config.witnesses.f" in err
        assert box.facets() == (), "nothing was created"


def test_mint_refuses_a_line_that_says_both_things_at_once(home, passcode, console_factory):
    with produce.Lockbox.create(recovery=RECOVERY, path=home, passcode=passcode) as box:
        session = _session(console_factory)
        session.lockbox = box

        status, _, err = _run("mint --no-witnesses --witness B", session)

        assert status == 2
        assert "e.input.format.command.f" in err
        assert "--no-witnesses" in err and "--witness" in err
        assert box.facets() == ()


def test_the_line_beats_the_standing_set_without_resolving_a_thing(home, passcode,
                                                                    console_factory):
    """``--witness`` overrides per command, and the override is total: the addresses in the
    standing set are never even fetched, which is what makes the refusal below offline."""
    with produce.Lockbox.create(recovery=RECOVERY, path=home, passcode=passcode) as box:
        with open(config.lockbox_file(box.path), "w", encoding="utf-8") as sink:
            sink.write(naming("http://unreachable.invalid/oobi/B/controller", toad=1))
        session = _session(console_factory)
        session.lockbox = box

        status, _, err = _run(f"mint --witness {'B' + 'M' * 43} --toad 1", session)

        assert status == 2
        assert "e.state.missing.endpoint.f" in err, "the LINE's witness was judged, not the set's"


# --- the explicit route to no witnesses, which is requirement 2 ---------------------------


def test_a_standing_set_can_be_declined_out_loud(home, passcode, console_factory):
    """@0wrjurj0 supports incepting unwitnessed and forbids the weak posture arriving in
    silence. With a standing set in the lockbox, an omission now designates it — so saying
    "none" has to be something a person states, and the screen records that they stated it."""
    with produce.Lockbox.create(recovery=RECOVERY, path=home, passcode=passcode) as box:
        with open(config.lockbox_file(box.path), "w", encoding="utf-8") as sink:
            sink.write(naming("http://a/oobi/B/controller", "http://b/oobi/C/controller",
                              toad=2))
        session = _session(console_factory)
        session.lockbox = box

        status, out, err = _run("mint --alias 9-me-alone --no-witnesses", session)

        assert (status, err) == (0, "")
        mine = box.facet(alias="9-me-alone")
        assert mine.key_state.witnesses == ()
        assert mine.key_state.witness_threshold == 0
        assert (
            "You said `--no-witnesses`, so this identifier designates none, and this "
            "lockbox's standing set was not used."
        ) in out


def test_saying_it_with_no_standing_set_to_decline_says_the_same_thing(home, passcode,
                                                                       console_factory):
    """One spelling, always available, so it is a statement rather than a mode."""
    with produce.Lockbox.create(recovery=RECOVERY, path=home, passcode=passcode) as box:
        session = _session(console_factory)
        session.lockbox = box

        status, out, err = _run("mint --alias 9-me-alone --no-witnesses", session)

        assert (status, err) == (0, "")
        assert "You said `--no-witnesses`" in out
        assert box.facet(alias="9-me-alone").key_state.witnesses == ()


def test_the_help_offers_the_new_spelling():
    from heti.tui.commands import help_text

    assert "--no-witnesses" in help_text()


# --- the session's own state, which is what pins the demo (requirement 1) -----------------


def test_a_session_carries_no_application_config_unless_it_is_given_one(console_factory):
    """The default is "no application config at all", not "look in the usual place".

    This is the whole of what keeps ``heti demo`` off the developer's machine: the demo builds
    its own sessions, and the composition root that fills this in is the REPL's.
    """
    assert Session(console=console_factory()).config is None


def test_the_repl_is_where_the_machines_config_becomes_a_sessions(monkeypatch, tmp_path,
                                                                   console_factory):
    """And it really is filled in there, so the feature is reachable by a person at a
    terminal rather than only by a test that passes a path."""
    import io
    import sys

    from heti.tui import repl

    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    monkeypatch.setattr(sys, "stdin", io.StringIO("quit\n"))  # isatty() is False on StringIO
    seen: dict = {}
    piped = repl._piped

    def _watched(session):
        seen["config"] = session.config
        return piped(session)

    monkeypatch.setattr(repl, "_piped", _watched)

    assert repl.loop(console_factory()) == 0
    assert seen["config"] == str(tmp_path / "heti" / config.FILE)


async def test_the_demo_does_not_read_the_config_of_whoever_runs_it(monkeypatch, tmp_path):
    """Requirement 1, as the only oracle that could catch it: the whole demo, run on a machine
    whose configuration directory names two witnesses, still producing the transcript that
    ships. Without this, a developer with a config would regold a transcript CI cannot make.

    The fake is planted at ``$XDG_CONFIG_HOME/heti``, which is what ``~/.config/heti`` *is*
    once the variable is set — the same file the REPL would read, reached hermetically rather
    than by moving this process's idea of home out from under keripy.
    """
    from demo.test_demo import GOLDEN, comparable
    from heti.demo import run as demo_run

    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "config"))
    # The suite pins every recovery code to one value for its scripted screens; the demo scrubs
    # each party's code by name, so three identical codes would name each other at random.
    from heti.anchored import produce
    from heti.anchored.produce import sealing
    monkeypatch.setattr(produce, "new_recovery_code", sealing.new_recovery_code)
    from heti.anchored.produce import lockbox as lockboxing
    monkeypatch.setattr(produce, "new_passcode", lockboxing.new_passcode)
    written(tmp_path / "config",
            naming("http://a/oobi/B/controller", "http://b/oobi/C/controller", toad=2))
    assert os.path.exists(config.application_file(os.environ)), "the fake really is in place"

    performance = await demo_run.perform(home=tmp_path / "demo")

    assert performance.surprises == ()
    assert comparable(performance.scrubbed) == comparable(GOLDEN.read_text())


# --- the point of the whole feature, against witnesses that really receipt ----------------


@pytest.fixture
async def pool():
    running = await Pool(count=2).start()
    try:
        yield running
    finally:
        await running.stop()


async def test_a_set_nobody_typed_is_designated_and_reaches_its_toad(tmp_path, passcode,
                                                                      pool, console_factory):
    """Oracle 2, and the reason this exists at all.

    A config naming two real witnesses by address, ``create``, and then a bare ``mint`` — no
    ``--witness``, no ``--toad`` — designating both and collecting both receipts. Resolution is
    lazy and happens here rather than at create (@7trt3us8), and the proof that it designated
    something real is that ``publish`` finds the event fully witnessed: a set of two at a
    threshold of two cannot be met by anybody heti merely believes it named.
    """
    path = written(tmp_path, naming(*[pool.oobi(aid) for aid in pool.aids], toad=2))
    session = _session(console_factory, application=path, secrets=[passcode])
    home = str(tmp_path / "home")

    assert (await _typed(f"create {home}", session))[0] == 0
    status, out, err = await _typed("mint --alias 9-me-as-buyer", session)

    assert (status, err) == (0, ""), out
    mine = session.lockbox.facet(alias="9-me-as-buyer")
    assert mine.key_state.witnesses == tuple(pool.aids)
    assert mine.key_state.witness_threshold == 2
    assert ("I designated what this lockbox's own settings name: 2 witnesses, and 2 of "
            "them must receipt every key event.\n") in out
    assert "`--witness` designates a set of your own instead" in out
    assert config.lockbox_file(session.lockbox.path) in out

    finishing = _session(console_factory)
    finishing.lockbox = session.lockbox
    _, seen, _ = await _typed("publish 9-me-as-buyer", finishing)
    assert "Publishing reached 2 of them, so the event is fully witnessed.\n" in seen
    session.lockbox.close()


async def test_the_toad_on_the_line_overrides_the_one_the_set_carries(tmp_path, passcode,
                                                                       pool, console_factory):
    """``--toad`` overrides per command, so nothing the set carries becomes unstateable."""
    path = written(tmp_path, naming(*[pool.oobi(aid) for aid in pool.aids], toad=2))
    session = _session(console_factory, application=path, secrets=[passcode])
    home = str(tmp_path / "home")

    assert (await _typed(f"create {home}", session))[0] == 0
    status, out, err = await _typed("mint --alias 9-me-as-buyer --toad 1", session)

    assert (status, err) == (0, ""), out
    mine = session.lockbox.facet(alias="9-me-as-buyer")
    assert mine.key_state.witnesses == tuple(pool.aids)
    assert mine.key_state.witness_threshold == 1
    session.lockbox.close()


async def test_a_restored_lockbox_still_mints_under_the_set_it_was_created_with(
        tmp_path, passcode, pool, console_factory):
    """Oracle 3, and Daniel's ruling of 2026-08-22 in @7trt3us8: a lockbox rather than a
    machine is the higher-priority config surface, so the archive carries the copy.

    A restore that adopted whatever the machine's application config said that day would be
    exactly the retroactive change that node rejects. Proved by minting a *second* identifier
    out of the restored lockbox — against live witnesses, so the set it designates is one that
    really receipts — while the session doing the restoring names no application config at all.
    """
    path = written(tmp_path, naming(*[pool.oobi(aid) for aid in pool.aids], toad=2))
    session = _session(console_factory, application=path, secrets=[passcode])
    home, archive = str(tmp_path / "home"), str(tmp_path / "lockbox.zip")

    assert (await _typed(f"create {home}", session))[0] == 0
    assert (await _typed("mint --alias 9-me-as-buyer", session))[0] == 0
    backing = _session(console_factory, secrets=[passcode])
    backing.lockbox = session.lockbox
    assert (await _typed(f"backup {archive}", backing))[0] == 0
    backing.lockbox.close()

    back = str(tmp_path / "back")
    restoring = _session(console_factory, secrets=[passcode])
    assert (await _typed(f"restore {archive} {back}", restoring))[0] == 0
    assert open(config.lockbox_file(back), "rb").read() == open(path, "rb").read()

    opened = _session(console_factory, secrets=[passcode])
    assert (await _typed(f"open {back}", opened))[0] == 0
    status, out, err = await _typed("mint --alias 9-me-as-seller", opened)

    assert (status, err) == (0, ""), out
    again = opened.lockbox.facet(alias="9-me-as-seller")
    assert again.key_state.witnesses == tuple(pool.aids)
    assert again.key_state.witness_threshold == 2
    opened.lockbox.close()
