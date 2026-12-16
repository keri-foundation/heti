"""Run a script with keripy alone, standing up its witnesses without importing heti.

``docs/why-heti.md`` sets heti's version of the tutorial beside one written in raw keripy, and the
second has to be measured as keripy behaves on its own. Importing any part of heti replaces five
keripy functions (``heti.anchored.produce.keripatch``), so the keripy version cannot run in a
process that has imported heti, which every test process has. This module is run as a separate
process instead. It installs a stand-in ``heti.testing`` whose ``TemporaryWitnesses`` builds the
same keripy witnesses from ``indirecting.setupWitness`` directly, runs the script it is given, and
exits non-zero if any real heti module was loaded along the way.

Usage: ``python tests/docs/keripy_witnesses.py <script.py>``, from the repository root.
"""

import asyncio
import contextlib
import io
import runpy
import secrets
import socket
import sys
import types

from hio.base import doing
from keri.app import configing, habbing, indirecting
from keri.core import signing
from keri.help import helping


def _port() -> int:
    probe = socket.socket()
    probe.bind(("127.0.0.1", 0))
    port = probe.getsockname()[1]
    probe.close()
    return port


class TemporaryWitnesses:
    """keripy's own witnesses, in process, with the interface the scripts use."""

    def __init__(self, count=2):
        self.count = count
        self.aids, self.urls, self.environments, self.doers = [], {}, [], []
        self.chatter = io.StringIO()

    @property
    def oobis(self):
        return tuple(f"{self.urls[aid]}oobi/{aid}/controller" for aid in self.aids)

    async def start(self):
        seed = secrets.token_bytes(14)
        for which in range(self.count):
            name, port = f"wit{which}", _port()
            url = f"http://127.0.0.1:{port}/"
            configuration = configing.Configer(name=name, base="", temp=True, reopen=True,
                                               clear=False)
            configuration.put({name: {"dt": helping.nowIso8601(), "curls": [url]}})
            environment = habbing.Habery(
                name=name, base="", temp=True, cf=configuration,
                salt=signing.Salter(raw=seed + which.to_bytes(2, "big")).qb64)
            self.environments.append(environment)
            self.doers.extend(indirecting.setupWitness(alias=name, hby=environment,
                                                       tcpPort=_port(), httpPort=port))
            hab = environment.habByName(name)
            self.aids.append(hab.pre)
            self.urls[hab.pre] = url
        self.doist = doing.Doist(tock=0.03125, doers=self.doers)
        with contextlib.redirect_stdout(self.chatter):
            self.doist.enter()
        self.pump = asyncio.create_task(self._serve())
        await asyncio.sleep(0.2)
        return self

    async def _serve(self):
        while True:
            with contextlib.redirect_stdout(self.chatter):
                self.doist.recur()
            await asyncio.sleep(self.doist.tock)

    async def stop(self):
        self.pump.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await self.pump
        self.doist.exit()
        for environment in self.environments:
            environment.close()


if __name__ == "__main__":
    stand_in = types.ModuleType("heti")
    stand_in.__path__ = []
    testing = types.ModuleType("heti.testing")
    testing.TemporaryWitnesses = TemporaryWitnesses
    stand_in.testing = testing
    sys.modules["heti"], sys.modules["heti.testing"] = stand_in, testing
    script = sys.argv[1]
    sys.argv = sys.argv[1:]
    runpy.run_path(script, run_name="__main__")
    leaked = sorted(name for name, module in sys.modules.items()
                    if name.startswith("heti") and module not in (stand_in, testing))
    if leaked:
        sys.exit(f"heti was imported by a script that had to be keripy alone: {leaked}")
