"""``python -m heti.observer``: one process, its own lockbox and store, subscribed at start and
resubscribing while a gap is open (@4fgkgc3t, @9xdqkfzx)."""

import asyncio
import base64
import json

import fiki
import httpx
import pytest

from heti.anchored import produce
from heti.anchored.produce import errors
from heti.anchored.produce.observed import RegistrySource
from heti.errors import BakoboError
from heti.observer import __main__ as entry
from heti.observer.registrar import PAGE_SIZE
from heti.observer.service import Observer

from .test_registries import ATTRS, SCHEMA_RAW


def _streamed(status, *, document=None, content=b"", headers=None):
    """A mock answer that arrives as a stream, the way a real one does. httpx reads a bytes body
    into the Response when it is built, after which aiter_raw() refuses it as consumed; heti reads
    every answer raw (tick 4jvf), so a mock must not arrive pre-read."""
    if document is not None:
        content = json.dumps(document).encode()
    if isinstance(content, bytes):
        whole = content

        async def chunks():
            yield whole

        content = chunks()
    return httpx.Response(status, content=content, headers=headers)


NONE = dict(witnesses=(), toad=0)
PASSCODE = "observerPasscode12345"
"""21 base64 characters, the format heti generates (@58jdqk6c)."""


class Registrar:
    """A Registrar reached through httpx's MockTransport: records the signed requests."""

    def __init__(self, status=200):
        self.requests, self.status = [], status
        self.transport = httpx.MockTransport(self.handle)

    def handle(self, request):
        self.requests.append(request)
        if request.method == "DELETE":
            return _streamed(404)
        return _streamed(self.status, document={"subscriber": "x", "registrar": "BReg"})


def _args(tmp_path, *extra):
    return entry.parse(["--store", str(tmp_path / "store" / "observer.sqlite3"),
                        "--lockbox", str(tmp_path / "lockbox"),
                        "--registrar", "http://127.0.0.1:7500",
                        "--registrar-aid", "BRegistrarAid", "--port", "0",
                        "--resync", "0.05", *extra])


async def _serving(args, registrar, announced):
    stop = asyncio.Event()
    task = asyncio.create_task(entry.serve(args, passcode=PASSCODE, stop=stop,
                                           announce=announced.append,
                                           transport=registrar.transport))
    for _ in range(400):
        if announced and len(registrar.requests) >= 2:
            break
        await asyncio.sleep(0.02)
    return stop, task


async def test_it_announces_itself_and_subscribes_its_callback(tmp_path):
    registrar, announced = Registrar(), []
    stop, task = await _serving(_args(tmp_path), registrar, announced)
    (line,) = announced
    shown = json.loads(line)
    assert shown["callback"] == f"{shown['url']}/v1/observer/batch"
    assert [request.method for request in registrar.requests[:2]] == ["DELETE", "POST"]
    posted = registrar.requests[1]
    assert json.loads(posted.content) == {"callback": shown["callback"],
                                          "nonce": json.loads(posted.content)["nonce"],
                                          "pages": PAGE_SIZE}
    verdict = fiki.verify_request(method="POST", url=str(posted.url),
                                  headers=dict(posted.headers), body=posted.content, max_age=60,
                                  authorities=None)
    assert verdict.aid == shown["aid"]
    with pytest.raises(BakoboError) as caught:
        await RegistrySource(url=shown["url"], aid=shown["aid"]).read(regid="Eunknown")
    assert caught.value.code == errors.OBSERVED_REGISTRY_UNKNOWN.code
    stop.set()
    await task


async def test_it_keeps_asking_while_the_gap_stays_open(tmp_path):
    registrar, announced = Registrar(status=503), []
    stop, task = await _serving(_args(tmp_path), registrar, announced)
    for _ in range(400):
        if len(registrar.requests) >= 4:
            break
        await asyncio.sleep(0.02)
    stop.set()
    await task
    assert len(registrar.requests) >= 4, "a failed resubscription is retried every interval"


async def test_retry_ticks_do_not_resubscribe_before_the_resync_interval(tmp_path,
                                                                         monkeypatch):
    ticks = []
    original = Observer.retry

    async def counted(self, *, now):
        ticks.append(now)
        await original(self, now=now)

    monkeypatch.setattr(Observer, "retry", counted)
    registrar, announced = Registrar(), []
    stop, task = await _serving(_args(tmp_path, "--resync", "2"), registrar, announced)
    await asyncio.sleep(1.1)
    stop.set()
    await task
    assert len(ticks) >= 2
    assert [request.method for request in registrar.requests] == ["DELETE", "POST"]


async def test_a_restart_keeps_its_key_and_resubscribes(tmp_path):
    first, announced = Registrar(), []
    stop, task = await _serving(_args(tmp_path), first, announced)
    stop.set()
    await task
    second = Registrar()
    stop, task = await _serving(_args(tmp_path), second, announced)
    stop.set()
    await task
    aids = {json.loads(line)["aid"] for line in announced}
    assert len(aids) == 1, "the subscription's identity survives a restart"
    assert [r.method for r in second.requests[:2]] == ["DELETE", "POST"], \
        "batches missed while down are a gap: resubscribe for a full batch 1"


async def test_it_learns_witnesses_and_issuers_it_is_told_about(tmp_path, monkeypatch):
    learned = []

    async def learn_witness(self, *, oobi, timeout=10.0):
        learned.append(("witness", oobi))

    async def add_other(self, *, oobi, alias=None, timeout=10.0):
        learned.append(("issuer", oobi))

    monkeypatch.setattr(produce.Lockbox, "learn_witness", learn_witness)
    monkeypatch.setattr(produce.Lockbox, "add_other", add_other)
    registrar, announced = Registrar(), []
    args = _args(tmp_path, "--witness-oobi", "http://w/oobi", "--issuer-oobi", "http://i/oobi")
    stop, task = await _serving(args, registrar, announced)
    stop.set()
    await task
    assert learned == [("witness", "http://w/oobi"), ("issuer", "http://i/oobi")]


HELD_OOBI = "http://i/oobi/EHeldIssuer0000000000000000000000000000000000/witness/BWit"


async def test_a_held_issuer_is_refreshed_after_the_announcement_and_retried_at_each_resync(
        tmp_path, monkeypatch):
    """@9kkwzny9, the bench's restart at 40,000 credentials: an issuer whose KEL the lockbox
    holds is not re-resolved before the Observer announces, and a refresh that fails is logged
    and tried again at the next resync rather than ending the process."""
    happened = []

    async def add_other(self, *, oobi, alias=None, timeout=10.0):
        happened.append(("refresh", oobi))
        raise errors.OOBI_UNANSWERED(oobi=oobi, cause="ReadTimeout")

    monkeypatch.setattr(produce.Lockbox, "add_other", add_other)
    monkeypatch.setattr(entry, "_held", lambda box, oobi: oobi == HELD_OOBI)
    registrar, announced = Registrar(), []
    announce = lambda line: (happened.append(("announce", None)), announced.append(line))  # noqa: E731
    stop = asyncio.Event()
    task = asyncio.create_task(entry.serve(_args(tmp_path, "--issuer-oobi", HELD_OOBI),
                                           passcode=PASSCODE, stop=stop, announce=announce,
                                           transport=registrar.transport))
    for _ in range(400):
        if sum(1 for kind, _ in happened if kind == "refresh") >= 2:
            break
        await asyncio.sleep(0.02)
    stop.set()
    await task

    assert happened[0] == ("announce", None), happened
    assert [oobi for kind, oobi in happened if kind == "refresh"][:2] == [HELD_OOBI] * 2


async def test_the_observer_resubscribes_before_it_refreshes_a_held_issuer(tmp_path, monkeypatch):
    """codex on the land of @9kkwzny9: a refresh that takes its whole deadline must not hold back
    the full batch 1 that closes the restart's gap, so the subscription goes first."""
    happened = []

    async def add_other(self, *, oobi, alias=None, timeout=10.0):
        happened.append("refresh")

    monkeypatch.setattr(produce.Lockbox, "add_other", add_other)
    monkeypatch.setattr(entry, "_held", lambda box, oobi: True)
    registrar, announced = Registrar(), []
    original = registrar.handle

    def handle(request):
        happened.append(request.method)
        return original(request)

    registrar.transport = httpx.MockTransport(handle)
    stop, task = await _serving(_args(tmp_path, "--issuer-oobi", HELD_OOBI), registrar,
                                announced)
    for _ in range(100):
        if "refresh" in happened:
            break
        await asyncio.sleep(0.02)
    stop.set()
    await task
    assert happened.index("POST") < happened.index("refresh"), happened


async def test_a_held_issuers_refresh_that_succeeds_is_not_repeated(tmp_path, monkeypatch):
    refreshed = []

    async def add_other(self, *, oobi, alias=None, timeout=10.0):
        refreshed.append(oobi)

    monkeypatch.setattr(produce.Lockbox, "add_other", add_other)
    monkeypatch.setattr(entry, "_held", lambda box, oobi: True)
    registrar, announced = Registrar(), []
    stop, task = await _serving(_args(tmp_path, "--issuer-oobi", HELD_OOBI), registrar,
                                announced)
    await asyncio.sleep(0.3)  # six resync intervals
    stop.set()
    await task
    assert refreshed == [HELD_OOBI]


async def test_an_issuer_never_held_must_resolve_before_the_observer_announces(
        tmp_path, monkeypatch, raises_code):
    """Without its key state the Observer could judge nothing of that issuer's, so a first
    resolution that fails still refuses the start (@9kkwzny9)."""
    async def add_other(self, *, oobi, alias=None, timeout=10.0):
        raise errors.OOBI_UNANSWERED(oobi=oobi, cause="ReadTimeout")

    monkeypatch.setattr(produce.Lockbox, "add_other", add_other)
    announced = []
    with raises_code(errors.OOBI_UNANSWERED):
        await entry.serve(_args(tmp_path, "--issuer-oobi", HELD_OOBI), passcode=PASSCODE,
                          stop=asyncio.Event(), announce=announced.append,
                          transport=Registrar().transport)
    assert announced == []


async def test_held_means_the_lockbox_holds_somebody_elses_key_state(tmp_path, recovery):
    """What makes an issuer held is a KEL the lockbox holds for an identifier it did not mint.
    An OOBI heti cannot read an AID out of is not held, so its resolution reports why."""
    with produce.Lockbox.create(path=str(tmp_path / "box"), passcode=PASSCODE,
                                recovery=recovery) as box:
        mine = await box.mint(**NONE, alias="mine", recovery=recovery)
        from heti.testing import Baseline

        theirs = Baseline.inception(witnesses=0)
        from heti.anchored.produce import lockbox as boxing

        with box._locks.environment:
            boxing._absorb_replies(box._hby.db, theirs.stream())
        assert entry._held(box, f"http://w/oobi/{theirs.aid}/witness/BWit")
        assert not entry._held(box, f"http://w/oobi/{mine.aid}/controller")
        assert not entry._held(box, HELD_OOBI)
        assert not entry._held(box, "http://w/not-an-oobi")


async def test_a_pushed_batch_is_served_to_a_verifier(tmp_path, monkeypatch, recovery):
    """End to end over HTTP: the issuer's lockbox is the Observer's own, so no gathering."""
    resync_waiting, release_resync, resync_checked = (asyncio.Event() for _ in range(3))
    original_resync = Observer.resync
    first_resync = True

    async def controlled_resync(self):
        nonlocal first_resync
        if first_resync:
            first_resync = False
            return await original_resync(self)
        # Let the timer fire, then hold the replacement nonce until batch 1 has landed.
        resync_waiting.set()
        await release_resync.wait()
        outcome = await original_resync(self)
        resync_checked.set()
        return outcome

    monkeypatch.setattr(Observer, "resync", controlled_resync)
    key, registrar, announced = fiki.Key.generate(), Registrar(), []
    args = _args(tmp_path, "--registrar-aid", key.aid)
    with produce.Lockbox.create(path=args.lockbox, passcode=PASSCODE, timeout=8.0, recovery=recovery) as box:
        issuer = await box.mint(**NONE)
        issuance = await issuer.issue(schema=box.learn_schema(raw=SCHEMA_RAW),
                                      attributes=ATTRS, issuee=issuer.aid)
    stop, task = await _serving(args, registrar, announced)
    try:
        await asyncio.wait_for(resync_waiting.wait(), 2.0)
        shown = json.loads(announced[0])
        nonce = json.loads(registrar.requests[1].content)["nonce"]
        body = json.dumps({"registrar": key.aid, "subscription": nonce, "number": 1, "full": True,
                           "window_end": "2026-11-17T10:00:00+00:00",
                           "heads": [{"registry": issuance.regid, "issuer": issuer.aid,
                                      "digest": "d", "chain": base64.b64encode(issuance.chain)
                                      .decode(), "kel": ""}]}).encode()
        async with httpx.AsyncClient() as client:
            stranger = fiki.sign_request(key=fiki.Key.generate(), method="POST",
                                         url=shown["callback"], body=body)
            assert (await client.post(shown["callback"], content=body,
                                      headers=stranger)).status_code == 401
            signed = fiki.sign_request(key=key, method="POST", url=shown["callback"], body=body)
            assert (await client.post(shown["callback"], content=body,
                                      headers=signed)).status_code == 204
        source = RegistrySource(url=shown["url"], aid=shown["aid"])
        for _ in range(100):
            try:
                observed = await source.read(regid=issuance.regid)
                break
            except BakoboError as failure:
                assert failure.code == errors.OBSERVED_REGISTRY_UNKNOWN.code
                await asyncio.sleep(0.02)
        else:
            raise AssertionError("the queued head was not judged")
        assert (observed.chain, observed.gap) == (issuance.chain, False)
        calls = len(registrar.requests)
        release_resync.set()
        await asyncio.wait_for(resync_checked.wait(), 2.0)
        assert len(registrar.requests) == calls, "a closed gap asks the Registrar nothing"
    finally:
        release_resync.set()
        stop.set()
        await task


def test_main_refuses_without_a_passcode(tmp_path, monkeypatch, capsys):
    monkeypatch.delenv(entry.PASSCODE_ENV, raising=False)
    assert entry.main(["--store", str(tmp_path / "s"), "--lockbox", str(tmp_path / "l"),
                       "--registrar", "http://127.0.0.1:1", "--registrar-aid", "B"]) == 2
    assert entry.PASSCODE_ENV in capsys.readouterr().err


def test_main_reports_a_refusal_at_start_by_code(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv(entry.PASSCODE_ENV, "short")
    assert entry.main(["--store", str(tmp_path / "s"), "--lockbox", str(tmp_path / "l"),
                       "--registrar", "http://127.0.0.1:1", "--registrar-aid", "B"]) == 1
    assert errors.MALFORMED_PASSCODE.code in capsys.readouterr().err


def test_main_runs_until_told_to_stop(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv(entry.PASSCODE_ENV, PASSCODE)

    async def serve(args, *, passcode, stop, announce, transport=None):
        announce("up")
        stop.set()

    monkeypatch.setattr(entry, "serve", serve)
    assert entry.main(["--store", str(tmp_path / "s"), "--lockbox", str(tmp_path / "l"),
                       "--registrar", "http://127.0.0.1:1", "--registrar-aid", "B"]) == 0
    assert capsys.readouterr().out == "up\n"


async def test_a_lockbox_that_will_not_open_is_not_replaced(tmp_path, recovery):
    args = _args(tmp_path)
    with produce.Lockbox.create(path=args.lockbox, passcode=PASSCODE, recovery=recovery) as box:
        await box.mint(**NONE)  # an empty box cannot tell one passcode from another
    with pytest.raises(BakoboError) as caught:
        await entry.serve(args, passcode=PASSCODE[::-1], stop=asyncio.Event(),
                          announce=print, transport=Registrar().transport)
    assert caught.value.code == errors.BAD_PASSCODE.code


def test_a_host_other_than_loopback_is_refused_at_startup(tmp_path, capsys):
    with pytest.raises(SystemExit) as stopped:
        entry.parse(["--store", "s", "--lockbox", "l", "--registrar", "http://127.0.0.1:1",
                     "--registrar-aid", "B", "--host", "0.0.0.0"])
    assert stopped.value.code == 2
    assert "--host" in capsys.readouterr().err


async def test_the_observer_waits_its_resync_interval_for_a_held_batchs_next_page(
        tmp_path, monkeypatch):
    """The resync interval must exceed the Registrar's window, so it exceeds any delivery deadline
    the Registrar may be given; that is the page grace the service runs with (@8n6c2cl4)."""
    built = []

    class Recording(Observer):
        def __init__(self, **kwargs):
            super().__init__(**kwargs)
            built.append(self)

    monkeypatch.setattr(entry, "Observer", Recording)
    registrar, announced = Registrar(), []
    stop, task = await _serving(_args(tmp_path, "--resync", "2"), registrar, announced)
    stop.set()
    await task
    assert built and built[0].page_grace == 2.0
