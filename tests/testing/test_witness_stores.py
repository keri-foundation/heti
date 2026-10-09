"""Temporary witnesses leave nothing of theirs on disk, which is what their stop() promises.

Same defect and same shape as the produce harness's (`tests/produce/test_witnesses.py`), but here
it is shipped code rather than test scaffolding: anyone who runs the demo pays it.
``indirecting.setupWitness`` builds a ``Mailboxer`` at ``temp=hby.temp`` when it is not given one,
keeps it behind a ``ForwardHandler`` and a ``Respondant``, and never returns it — so closing the
``Habery``, which is all ``stop()`` could reach, clears the keystore, database and config and
leaves the mailbox's ``mkdtemp`` root under ``/tmp`` for the life of the box.
"""

import asyncio
import os

import pytest



from heti.testing.witnesses import TemporaryWitnesses as Witnesses


def roots(witnesses):
    """Every mkdtemp root these witnesses own, asked of the Filers rather than of the directory.

    Globbing for ``keri_*_test`` would be simpler and would be wrong: that is a namespace shared
    with every other worker, so under ``-n`` a sibling's live witness reads as this one's leak.
    """
    filers = []
    for environment in witnesses._closers:
        filers.extend((environment.ks, environment.db, environment.cf))
    filers.extend(witnesses._mailboxes)
    return [filer._tempDirPath for filer in filers if filer._tempDirPath]


async def test_the_demos_witnesses_leave_nothing_of_theirs_on_disk():
    running = await Witnesses(count=2).start()
    opened = roots(running)

    await running.stop()

    assert opened, "no temp directories were opened, so this proves nothing"
    assert [root for root in opened if os.path.exists(root)] == []


async def test_what_the_witnesses_say_for_themselves_never_reaches_the_story(capsys):
    """Tick `4wg3`: keripy's own witness setup prints `Witness wit0 : B…` from a Doer of its
    own, so those lines never pass the scrub and never reach the golden.

    Harmless while the transcript was buffered and printed at the end. The moment the demo
    streams to a live console they land in the middle of the story carrying raw values the rest
    of the transcript is careful to place — so the pool takes them, and a person watching sees
    only what the story wrote.
    """
    running = await Witnesses(count=1).start()
    try:
        overheard = running.overheard
    finally:
        await running.stop()

    assert "Witness wit0" in overheard
    assert running.aids[0] in overheard, "the raw value, which is exactly what must not appear"
    assert "Witness" not in capsys.readouterr().out


# --- how big each witness's stores are mapped (@990l7xgs) ---

SIZE = 3 * 104857600
"""Three times keripy's 100 MiB, so a store keripy sized by itself cannot pass for one heti sized."""


def _maps(witnesses):
    """The map each store of every running witness was opened with, by the store's kind."""
    from keri.app import keeping
    from keri.db import basing, dbing

    found = {}
    for environment in witnesses._closers:
        found.setdefault("database", []).append(environment.db.env.info()["map_size"])
        found.setdefault("keystore", []).append(environment.ks.env.info()["map_size"])
    for mailbox in witnesses._mailboxes:
        found.setdefault("mailbox", []).append(mailbox.env.info()["map_size"])
    for doer in witnesses._pending:
        baser = getattr(doer, "baser", None)
        if isinstance(baser, dbing.LMDBer) and not isinstance(baser, (basing.Baser,
                                                                       keeping.Keeper)):
            found.setdefault("registry", []).append(baser.env.info()["map_size"])
    return found


async def test_every_store_a_demo_witness_opens_is_mapped_at_hetis_size(monkeypatch):
    """keri-bench's witnesses filled keripy's 100 MiB at 40,000 credentials and stalled issuance.

    The database is what filled; the keystore, the mailbox and the registry keripy builds inside
    setupWitness are held to the same size so the next one to grow is not the next one to fill.
    """
    from heti.anchored import stores

    monkeypatch.setenv(stores.MAP_SIZE_VARIABLE, str(SIZE))
    running = await Witnesses(count=2).start()
    try:
        maps = _maps(running)
    finally:
        await running.stop()

    assert set(maps) == {"database", "keystore", "mailbox", "registry"}
    assert {kind: set(sizes) for kind, sizes in maps.items()} == {
        kind: {SIZE} for kind in maps}
    assert all(len(sizes) == 2 for sizes in maps.values()), maps


async def test_a_witness_store_failure_arrives_as_a_heti_code(monkeypatch, raises_code):
    """Held like a lockbox's stores, so what LMDB raises in a witness is named by heti's code."""
    import lmdb

    from heti.anchored import errors, stores

    monkeypatch.setenv(stores.MAP_SIZE_VARIABLE, str(SIZE))
    running = await Witnesses(count=1).start()
    try:
        for store in (running._closers[0].db, running._closers[0].ks, running._mailboxes[0]):
            with raises_code(errors.STORE_FAILED), store.env.begin(write=True):
                raise lmdb.BadValsizeError("probe")
    finally:
        await running.stop()


def test_the_stores_open_through_one_function_a_copy_of_start_can_call(monkeypatch, tmp_path):
    """keri-bench's restartable witnesses copy start's loop to choose the port and the home, so
    the sizing lives in a function that copy calls rather than inline where it would be copied
    without it. Opened under a home of its own, as a restartable witness is, not as a temp."""
    from keri.app import configing
    from keri.core import signing

    from heti.anchored import stores
    from heti.testing.witnesses import open_witness_stores

    monkeypatch.setenv(stores.MAP_SIZE_VARIABLE, str(SIZE))
    configuration = configing.Configer(name="wit9", base="", temp=False, reopen=True,
                                       clear=False, headDirPath=str(tmp_path))
    environment, mailbox = open_witness_stores(
        name="wit9", cf=configuration, salt=signing.Salter(raw=b"0123456789abcdef").qb64,
        temp=False, head=str(tmp_path))
    try:
        assert environment.db.env.info()["map_size"] == SIZE
        assert environment.ks.env.info()["map_size"] == SIZE
        assert mailbox.env.info()["map_size"] == SIZE
        assert environment.db.path.startswith(str(tmp_path))
        assert mailbox.path.startswith(str(tmp_path))
    finally:
        environment.close(clear=True)
        mailbox.close(clear=True)
        configuration.close(clear=True)


def test_a_witness_size_that_is_not_one_refuses_before_anything_opens(monkeypatch, raises_code,
                                                                       tmp_path):
    from heti.anchored import errors, stores
    from heti.testing.witnesses import open_witness_stores

    monkeypatch.setenv(stores.MAP_SIZE_VARIABLE, "big")
    with raises_code(errors.MAP_SIZE_INVALID):
        open_witness_stores(name="wit9", cf=None, salt=None, temp=False, head=str(tmp_path))
    assert list(tmp_path.iterdir()) == []


def test_a_mailbox_that_fails_to_open_takes_the_witnesses_keystore_with_it(monkeypatch, tmp_path):
    """Nothing is left open, or on disk under a temporary home, when the second store fails."""
    from keri.app import storing

    from heti.testing import witnesses

    opened = []
    real = witnesses.habbing.Habery

    def recording(**kwargs):
        opened.append(real(**kwargs))
        return opened[-1]

    def refusing(**_kwargs):
        raise OSError("no room for a mailbox")

    monkeypatch.setattr(witnesses.habbing, "Habery", recording)
    monkeypatch.setattr(storing, "Mailboxer", refusing)
    with pytest.raises(OSError, match="no room for a mailbox"):
        witnesses.open_witness_stores(name="wit9", cf=None, salt=None)
    assert opened and not opened[0].db.opened and not opened[0].ks.opened
    assert not os.path.exists(opened[0].db.path)


def test_a_store_relocated_out_of_a_restartable_home_is_refused(monkeypatch, raises_code,
                                                                 tmp_path):
    """hio's Filer falls back to another directory when the one asked for is unusable, so a
    restartable witness could open its stores somewhere it will not look on restart (codex on
    the land of @990l7xgs). Modelled by keripy relocating the database alone."""
    from hio.base import filing

    from heti.anchored.produce import errors
    from heti.testing.witnesses import open_witness_stores

    elsewhere = tmp_path / "elsewhere"
    real = filing.Filer.remake

    def relocating(self, *args, **kwargs):
        if getattr(self, "name", None) == "wit9" and type(self).__name__ == "Baser":
            kwargs["headDirPath"] = str(elsewhere)
        return real(self, *args, **kwargs)

    monkeypatch.setattr(filing.Filer, "remake", relocating)
    home = tmp_path / "home"
    with raises_code(errors.FILESYSTEM_REFUSED):
        open_witness_stores(name="wit9", cf=None, salt=None, temp=False, head=str(home))


def test_a_resize_that_fails_closes_every_store_it_opened(monkeypatch, raises_code, tmp_path):
    from heti.anchored import errors, stores
    from heti.testing import witnesses

    opened = []
    real = witnesses.habbing.Habery

    def recording(**kwargs):
        opened.append(real(**kwargs))
        return opened[-1]

    def refusing(store, size):
        raise errors.STORE_FAILED(path=store.path, kind="InvalidParameterError", cause="probe")

    monkeypatch.setattr(witnesses.habbing, "Habery", recording)
    monkeypatch.setattr(stores, "held", refusing)
    with raises_code(errors.STORE_FAILED):
        witnesses.open_witness_stores(name="wit9", cf=None, salt=None)
    assert opened and not opened[0].db.opened and not opened[0].ks.opened


async def test_a_bad_map_size_refuses_before_start_opens_anything(monkeypatch, raises_code):
    from keri.app import configing

    from heti.anchored import errors, stores

    opened = []

    class Recording(configing.Configer):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            opened.append(self)

    from types import SimpleNamespace

    from heti.testing import witnesses

    monkeypatch.setattr(witnesses, "configing", SimpleNamespace(Configer=Recording))
    monkeypatch.setenv(stores.MAP_SIZE_VARIABLE, "big")
    with raises_code(errors.MAP_SIZE_INVALID):
        await Witnesses(count=1).start()
    assert opened == []


def test_a_store_relocated_elsewhere_inside_its_home_is_refused_too(monkeypatch, raises_code,
                                                                   tmp_path):
    """A fallback can land inside the home and still be somewhere the next start will not look
    (codex's fix pass on the land of @990l7xgs): each store must be exactly where keripy puts it
    for that home."""
    from hio.base import filing

    from heti.anchored.produce import errors
    from heti.testing.witnesses import open_witness_stores

    home = tmp_path / "home"
    real = filing.Filer.remake

    def relocating(self, *args, **kwargs):
        if getattr(self, "name", None) == "wit9" and type(self).__name__ == "Baser":
            kwargs["headDirPath"] = str(home / "elsewhere")
        return real(self, *args, **kwargs)

    monkeypatch.setattr(filing.Filer, "remake", relocating)
    with raises_code(errors.FILESYSTEM_REFUSED):
        open_witness_stores(name="wit9", cf=None, salt=None, temp=False, head=str(home))


def test_a_home_named_from_the_users_directory_opens_where_it_says(monkeypatch, tmp_path):
    """keripy expands ``~`` in a home, so the check does too, rather than refusing a home that
    opened exactly where it was asked to."""
    from heti.testing.witnesses import open_witness_stores

    monkeypatch.setenv("HOME", str(tmp_path))
    environment, mailbox = open_witness_stores(name="wit9", cf=None, salt=None, temp=False,
                                               head="~/home")
    try:
        assert environment.db.path.startswith(str(tmp_path / "home"))
    finally:
        environment.close(clear=True)
        mailbox.close(clear=True)


def test_a_store_whose_name_climbs_out_of_its_home_is_refused(raises_code, tmp_path):
    """Resolved, not compared as strings (codex's second fix pass): a store keripy put exactly
    where its name says is still outside the home when that name climbs out of it."""
    from heti.anchored.produce import errors
    from heti.testing.witnesses import _demand_inside

    home = tmp_path / "home"
    stub = type("Baser", (), {"TailDirPath": "keri/db"})()
    stub.base, stub.name = "", "../../../outside"
    stub.path = str(home / "keri" / "db" / stub.name)
    with raises_code(errors.FILESYSTEM_REFUSED):
        _demand_inside(str(home), stub)



# --- a witness with a home of its own survives a graceful stop ---


async def test_a_witness_stopped_gracefully_restarts_holding_what_it_held(tmp_path):
    """stop() clears only what is temporary, never a home the caller supplied.

    keri-bench's restartable witnesses subclass this pool to open their stores under a ``--store``
    home, and inherited a stop() that closed every store with ``clear=True`` — so a witness stopped
    rather than killed deleted its home and came back empty (bench-stock-2, keri-bench tick
    ``~5thx``). Two proofs, because each alone is weak. The witness's own KEL would not do: the
    same salt makes the same inception, so an empty home rebuilds an identical one. So the second
    start must find the witness's habitat already in its database, before setupWitness could make
    one, and must still hold the KEL of a controller it was handed before the stop."""
    import contextlib
    from dataclasses import dataclass

    from hio.base import doing
    from keri.app import configing, habbing
    from keri.core import signing

    from heti.testing.witnesses import free_port, open_witness_stores

    @dataclass
    class Homed(Witnesses):
        home: str = ""
        held: object = None

        async def start(self):
            configuration = configing.Configer(name="wit0", base="", temp=False, reopen=True,
                                               clear=False, headDirPath=self.home)
            environment, mailbox = open_witness_stores(
                name="wit0", cf=configuration, temp=False, head=self.home,
                salt=signing.Salter(raw=self.seed + bytes(2)).qb64)
            self.held = environment.habByName("wit0")
            self._closers.append(environment)
            self._mailboxes.append(mailbox)
            self._doers(alias="wit0", environment=environment, mailbox=mailbox, port=free_port())
            self.aids.append(environment.habByName("wit0").pre)
            self._doist = doing.Doist(tock=0.03125, doers=self._pending)
            with contextlib.redirect_stdout(self.chatter):
                self._doist.enter()
            self._pump = asyncio.create_task(self._serve())
            return self

    seed = b"restart-seed!!"
    first = await Homed(count=1, seed=seed, home=str(tmp_path)).start()
    assert first.held is None, "a fresh home holds no witness yet, so this would prove nothing"
    with habbing.openHby(name="controller", temp=True) as controllers:
        controller = controllers.makeHab(name="controller")
        inception = bytes(controller.msgOwnInception())
    witness = first._closers[0].habByName("wit0")
    witness.psr.parse(bytearray(inception))
    kel = first._closers[0].db.kels.getLast(keys=controller.pre.encode(), on=0)
    assert kel is not None, "the witness never took the controller's KEL, so this proves nothing"
    await first.stop()
    assert os.path.exists(first._closers[0].db.path), "stop deleted the caller's home"

    second = await Homed(count=1, seed=seed, home=str(tmp_path)).start()
    try:
        assert second.held is not None and second.held.pre == first.aids[0]
        assert second._closers[0].db.kels.getLast(keys=controller.pre.encode(), on=0) == kel
    finally:
        await second.stop()
