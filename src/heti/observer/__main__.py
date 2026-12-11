"""``python -m heti.observer``: a verifier's Observer as its own process (@4fgkgc3t, @9xdqkfzx).

It opens (or creates) its own lockbox, learns the witnesses and issuers it is told about, serves
its loopback listener, prints one JSON line naming where it listens and who it is, and subscribes.
A start is always treated as a gap: batches sent while it was down are gone, so it unsubscribes and
subscribes again for a full batch 1, and keeps asking every ``--resync`` seconds while the gap
stays open.
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import json
import logging
import os
import signal
import sys
import time

from heti.anchored import produce
from heti.anchored.produce import errors, readthrough
from heti.anchored.produce.lockbox import _aid_in
from heti.errors import BakoboError

from .registrar import RegistrarClient
from .server import LOOPBACK, ObserverServer
from .service import Observer
from .store import ObserverStore

logger = logging.getLogger("heti.observer")

PASSCODE_ENV = "HETI_OBSERVER_PASSCODE"
"""The lockbox passcode comes from the environment, never the command line, where ``ps`` shows
it."""


def parse(argv) -> argparse.Namespace:
    parser = argparse.ArgumentParser(prog="python -m heti.observer", description=__doc__)
    parser.add_argument("--store", required=True, help="the Observer's SQLite file")
    parser.add_argument("--lockbox", required=True, help="the Observer's own lockbox")
    parser.add_argument("--registrar", required=True, help="the Registrar's base URL")
    parser.add_argument("--registrar-aid", required=True,
                        help="the AID the Registrar signs batches with; nobody else is heard")
    parser.add_argument("--witness-oobi", action="append", default=[])
    parser.add_argument("--issuer-oobi", action="append", default=[])
    parser.add_argument("--host", default="127.0.0.1", choices=LOOPBACK,
                        help="loopback only: the read answers a verifier on this machine")
    parser.add_argument("--port", type=int, default=0)
    parser.add_argument("--recency", type=float, default=60.0,
                        help="seconds an issuer's gathered KEL stays fresh enough to judge with")
    parser.add_argument("--max-age", type=int, default=60,
                        help="seconds a signed batch stays acceptable")
    parser.add_argument("--resync", type=float, default=30.0,
                        help="seconds between resubscriptions while a gap stays open; longer "
                             "than the Registrar's window, or batch 1 never has time to arrive")
    return parser.parse_args(argv)


def _lockbox(path: str, passcode: str):
    try:
        return produce.Lockbox.open(path=path, passcode=passcode)
    except BakoboError as refused:
        if refused.code != errors.NO_LOCKBOX.code:
            raise
    # This service only observes other identifiers; it never mints one of its own. Its required
    # recovery code is deliberately not retained because there is no next key to unseal.
    return produce.Lockbox.create(path=path, passcode=passcode,
                                  recovery=produce.new_recovery_code())


def _held(box, oobi: str) -> bool:
    """Whether ``box`` holds key state for the identifier ``oobi`` names, and did not mint it.

    Such an issuer is refreshed after the Observer announces rather than before (@9kkwzny9). An
    OOBI heti cannot read an AID out of is not held, so its resolution reports why.
    """
    try:
        aid = _aid_in(oobi)
    except (BakoboError, TypeError):
        return False
    return aid not in box._hby.habs and readthrough.kever(box._hby.kevers, aid) is not None


async def _refresh(box, oobis) -> list:
    """Refresh each held issuer once, and return the ones whose refresh failed (@9kkwzny9)."""
    failed = []
    for oobi in oobis:
        try:
            await box.add_other(oobi=oobi)
        except BakoboError as refused:
            logger.warning("Could not refresh the issuer at %s yet (%s); retrying at the next "
                           "resync.", oobi, refused.code)
            failed.append(oobi)
    return failed


async def serve(args, *, passcode: str, stop: asyncio.Event, announce=print,
                transport=None) -> None:
    store = ObserverStore(args.store)
    try:
        with _lockbox(args.lockbox, passcode) as box:
            for oobi in args.witness_oobi:
                await box.learn_witness(oobi=oobi)
            # A held issuer is refreshed after the announcement: its KEL is already here, and a
            # refresh that cannot finish now must not keep the Observer from serving (@9kkwzny9).
            stale = [oobi for oobi in args.issuer_oobi if _held(box, oobi)]
            for oobi in args.issuer_oobi:
                if oobi not in stale:
                    await box.add_other(oobi=oobi)
            # The resync interval outlasts the Registrar's window, and so any page's delivery
            # deadline: the page grace (@8n6c2cl4).
            observer = Observer(store=store, lockbox=box, registrar=None, recency=args.recency,
                                page_grace=args.resync)
            server = ObserverServer(observer=observer, registrar_aid=args.registrar_aid,
                                    host=args.host, port=args.port, max_age=args.max_age)
            server.start()
            try:
                key = store.key()
                observer.registrar = RegistrarClient(args.registrar, key=key,
                                                     callback=server.callback,
                                                     transport=transport)
                announce(json.dumps({"url": server.url, "callback": server.callback,
                                     "aid": key.aid}))
                store.open_gap()
                next_resync = 0.0
                while not stop.is_set():
                    now = time.monotonic()
                    if now >= next_resync:
                        outcome = await observer.resync()
                        if outcome is not None:
                            logger.info("Gap open; resubscribing: %s.", outcome)
                        # After the resubscription, so a refresh that spends its deadline never
                        # holds back the batch that closes the gap (@9kkwzny9).
                        stale = await _refresh(box, stale)
                        next_resync = now + args.resync
                    await observer.retry(now=time.time())
                    with contextlib.suppress(TimeoutError):
                        await asyncio.wait_for(stop.wait(), min(1.0, args.resync))
            finally:
                server.stop()
    finally:
        store.close()


def main(argv=None) -> int:
    args = parse(argv)
    passcode = os.environ.get(PASSCODE_ENV)
    if not passcode:
        print(f"Set {PASSCODE_ENV} to the Observer lockbox's passcode. For a new lockbox, make "
              f"one with kli passcode generate, or with heti.anchored.produce.new_passcode().",
              file=sys.stderr)
        return 2
    logging.basicConfig(level=logging.INFO, stream=sys.stderr)

    async def run() -> None:
        stop = asyncio.Event()
        loop = asyncio.get_running_loop()
        for number in (signal.SIGINT, signal.SIGTERM):
            loop.add_signal_handler(number, stop.set)
        await serve(args, passcode=passcode, stop=stop,
                    announce=lambda line: print(line, flush=True))

    try:
        asyncio.run(run())
    except BakoboError as refused:
        print(f"{refused.code}: {refused}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":  # pragma: no cover - @2l8n5g9x: the module's own entry
    sys.exit(main())
