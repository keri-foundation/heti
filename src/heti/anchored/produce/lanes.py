"""One long-lived lane per witness per lockbox, shared by every AID (`this.i` @887nwptd, @2895dm2h).

A witnessed verb returns the moment toad is met. What it leaves behind — the receipts of the
witnesses that had not answered yet, and every witness's copy of the others' receipts — is pursued
here, in the background, by one task per witness. That replaced a fresh HTTP client per witness per
event, enlisted in a hio scheduler and never removed: three doers per event, and CPU per anchor
growing from 30 ms to 230 ms over 400 events (tick 5h3j). It also replaced waiting for every
witness's queue to drain, which held the verb at the slowest witness rather than at toad (tick
2ia4).

**What a lane owes is the latest state, never a backlog.** Per AID it owes three things about the
latest event: the witness's own receipt for it, every other witness's receipt for it, and — when
the witness is behind — the events it is missing, found by walking back to the last one it
receipted. A witness down for a hundred events gets one catch-up when it returns, not a hundred
replays of everything it missed.

**An idle lane costs nothing.** It awaits an event that is set only when it is owed something, so
with nothing in flight nothing runs at all (@5y3q6g25). While busy it wakes on socket readiness,
which is httpx's business; there is no tock.

**Owed work survives a close.** An AID is written to a small store in the lockbox's own database
when its event is handed to the lanes, and removed once every lane has delivered, so a reopen
resumes exactly what was left.

Nothing from this module crosses heti's public boundary.
"""

from __future__ import annotations

import asyncio
import contextlib
import threading
import time
import weakref
from urllib.parse import urljoin

import httpx
from keri.app.httping import checkUrl
from keri.kering import MissingEntryError

from . import errors, witnessing

BACKOFF_FLOOR = 0.25
"""Seconds a lane waits before trying an unreachable witness again, the first time."""

BACKOFF_CEILING = 30.0
"""The longest a lane waits between tries, so a witness that comes back is found within this."""

ANSWER_CAP = 1 << 20
"""The most heti reads of one witness answer (@43yrwwmz). A receipt is a few hundred bytes."""

WALK = 256
"""The most sequence numbers a lane examines at once while finding where a witness stopped.

Between slices it lets go of the lockbox and yields to its loop, so finding where a witness that
was down for a long time stopped never holds anyone up for longer than one slice (@3lpr76cd).
"""

QUIESCE = 5.0
"""The longest heti's TUI waits after a command for its lanes to settle."""

_ALL: weakref.WeakSet = weakref.WeakSet()


class _Unreachable(Exception):
    """A delivery that did not land: refused, dropped, timed out, or answered without a receipt."""


class _Closed(Exception):
    """The lockbox closed while a lane was between two readings of it."""


class Lanes:
    """Every lane one lockbox has, and the waiters on what they deliver."""

    def __init__(self, *, box, now=time.monotonic) -> None:
        self._box = box
        self._now = now
        self._lanes: dict[str, _Lane] = {}
        self._loop = None
        self._changed: dict[str, asyncio.Event] = {}
        self._owing: dict[str, tuple[str, set]] = {}
        self._closed = False
        self._guard = threading.RLock()
        self._store = None
        self._users = 0
        """Calls under :meth:`using` right now, on whichever loop holds the lanes."""
        _ALL.add(self)

    # --- what the lockbox asks of them ---

    async def receipted(self, hab, *, toad: int, timeout: float) -> int:
        """Hand this facet's latest event to its lanes and wait for toad, or the deadline.

        Returns the receipt count reached rather than raising short of toad, because the caller is
        the one who knows whether falling short matters. A count already at toad, with toad
        witnesses already told the tally, costs no round trip at all (plan row W9), which is what
        keeps a retry cheap.
        """
        designated = hab.kever.wits
        if not designated:
            return 0  # nothing to ask, and toad 0 is already satisfied (plan row W7)
        # Claimed before the short cut below: a lockbox reopened with no loop running resumes what
        # it owes here, and a short cut taken first would leave it owed.
        with self.using():
            said = hab.kever.serder.saidb
            count = witnessing.receipts(hab, said)
            if count >= toad and self._established(hab, said, toad) >= toad:
                return count
            # Each address comes from a loc-scheme reply the witness signed for itself, so the
            # deployment's egress policy is asked before a lane is pointed at it (@7kp370s5), off
            # the loop because a policy may block. A refusal raises here, before any request goes
            # out; every request a lane then makes is asked again (:meth:`_Lane._post`). Each address
            # is read once, so the lane is pointed where the policy was asked, whatever moved
            # while the loop ran other tasks during the asking.
            addresses = {witness: _address(hab, witness) for witness in designated}
            for url in addresses.values():
                await self._box._permitted(url)
            lanes = [self._lane(hab, witness, url=addresses[witness]) for witness in designated]
            self._owe(hab.pre, said.decode(), lanes, prompt=_short(lanes, toad))
            return await self._await(hab, said, toad=toad, timeout=timeout)

    def resume(self) -> None:
        """Start on whatever was left owed when this lockbox last closed, if a loop is running."""
        try:
            asyncio.get_running_loop()
        except RuntimeError:
            return  # no loop: the next call that receipts claims the lanes and resumes
        self.claim()

    def _in_use(self) -> bool:
        """Whether the loop holding the lanes has anything of this lockbox's in flight."""
        held = self._loop
        return bool(self._users) or not self.idle() or any(
            queue._loop is held and queue.busy() for queue in self._box._anchorings.values())

    def idle(self) -> bool:
        """Nothing owed and nothing in flight, on any lane."""
        return all(lane.idle() for lane in self._lanes.values())

    def quiet(self) -> bool:
        """Every lane is idle or backing off from a witness it cannot reach."""
        return all(lane.idle() or lane.failing for lane in self._lanes.values())

    def live(self) -> int:
        """How many lane tasks are running: bounded by witnesses, never by events (row P1)."""
        return sum(1 for lane in self._lanes.values() if lane.running())

    def close(self) -> None:
        """Stop every lane promptly; nothing is written once this returns (row W15)."""
        with self._guard:
            self._closed = True
        for lane in self._lanes.values():
            lane.stop()
        loop = self._loop
        for changed in self._changed.values():
            _call(loop, changed.set)

    # --- the parts ---

    @contextlib.contextmanager
    def using(self):
        """Hold the lanes on the calling loop for one witnessed call, from before it writes.

        Claimed and counted in one step under the guard, so a loop in another thread cannot take
        the lanes between this call's check and its first event.
        """
        with self._guard:
            self.claim()
            self._users += 1
        try:
            yield
        finally:
            with self._guard:
                self._users -= 1

    def claim(self) -> None:
        """Run the lanes on the calling loop, or refuse while another thread's loop is using them.

        A lane lives on one loop. Moving it is safe once nothing of that loop's is in flight: no
        call under :meth:`using`, no lane owed or delivering, no anchor queue busy. That covers a
        caller running each operation under its own ``asyncio.run``, and one that runs those in a
        thread beside a loop of its own that is merely alive. Moving lanes a loop is still using
        would strand its waiters, and a second anchor queue would let a successor reach the KEL
        before its predecessor reached toad, so that is refused.
        """
        loop = asyncio.get_running_loop()
        with self._guard:
            if self._loop is loop:
                return
            if self._loop is not None and self._loop.is_running() and self._in_use():
                raise errors.LOCKBOX_LOOP()
            self._loop = loop
            self._changed = {}
            for lane in self._lanes.values():
                lane.stop()  # its task on the loop it leaves, which may live on, ends with its client
                lane.start(loop)
            for keys, _ in list(self._owed().getTopItemIter()):
                self._resume(keys[0])

    def _resume(self, aid: str) -> None:
        """Owe every lane of one AID its latest state again, as it stands now."""
        habs = self._box._hby.habs
        if aid not in habs:
            self._owed().rem(keys=(aid,))
            return
        hab = habs[aid]
        said = hab.kever.serder.said
        lanes, lost = [], set()
        for witness in hab.kever.wits:
            try:
                lanes.append(self._lane(hab, witness))
            except errors.BakoboError:
                # An address heti has lost: nothing to resume toward now, but still owed, so the
                # store keeps the debt for a reopen that has the address back.
                lost.add(witness)
        self._owe(aid, said, lanes, lost=lost)

    def _lane(self, hab, witness: str, *, url: str | None = None) -> _Lane:
        """The lane for one witness, made on first use, or a refusal naming the unaddressable one.

        An AID is not an address. Minting checks this before an event exists (@6rhk39t8), so
        reaching it here means a witness that was reachable when it was designated and is not now —
        which is a different fact, and still not something to guess around.
        """
        if url is None:
            url = _address(hab, witness)  # read every time: an address can be lost or moved
        lane = self._lanes.get(witness)
        if lane is None:
            lane = _Lane(lanes=self, witness=witness, url=url)
            self._lanes[witness] = lane
            lane.start(self._loop)  # only ever called once bound
        lane._url = url
        return lane

    def _owed(self):
        if self._store is None:
            from keri.db import subing
            self._store = subing.Suber(db=self._box._hby.db, subkey="hown.")
        return self._store

    def _owe(self, aid: str, said: str, lanes, *, lost=frozenset(), prompt=False) -> None:
        with self._guard:
            if self._closed:
                return
            self._owed().pin(keys=(aid,), val=said)
            self._owing[aid] = (said, {lane.witness for lane in lanes} | set(lost))
        for lane in lanes:
            lane.owe(aid, prompt=prompt)

    def _delivered(self, aid: str, witness: str, said: str) -> None:
        """One lane has delivered everything it owes for ``said``; the last one clears the store."""
        with self._guard:
            if self._closed:
                return
            owing = self._owing.get(aid)
            if owing is None or owing[0] != said:
                return
            owing[1].discard(witness)
            if not owing[1]:
                del self._owing[aid]
                self._owed().rem(keys=(aid,))

    def _receipted(self, aid: str, said: str, designated, *, by: str, toad: int) -> None:
        """A receipt landed: wake its waiters, and owe every other lane the larger tally.

        Every other lane, including one that had already finished: a witness told the tally before
        this receipt existed does not hold it, and it is what keripy's OOBI endpoint asks for. A
        lane backing off is prompted only when toad needs it, as :meth:`receipted` decides.
        """
        changed = self._changed.get(aid)
        if changed is not None:
            changed.set()
        others = [self._lanes[witness] for witness in designated
                  if witness != by and witness in self._lanes]
        with self._guard:
            if self._closed:
                return
            owing = self._owing.get(aid)
            if owing is None or owing[0] != said:  # ~3n5w: an older said resets a newer one's debt
                owing = self._owing[aid] = (said, set())
                self._owed().pin(keys=(aid,), val=said)
            owing[1].update(lane.witness for lane in others)
        prompt = _short([self._lanes[witness] for witness in designated if witness in self._lanes],
                        toad)
        for lane in others:
            lane.owe(aid, prompt=prompt)

    def _failed(self, lane: _Lane) -> None:
        """A lane has just begun failing: prompt any lane backing off that toad now needs.

        Whether to prompt is decided when work is owed, and a lane healthy then may fail later in
        the same call, leaving toad short of a witness that is back but asleep (land p1.2). Only the
        change into failing prompts, never a retry that fails again, so two lanes that cannot reach
        their witnesses never wake each other in turn.
        """
        for aid in list(lane._owed):
            with self._guard:
                kever = self._box._hby.habs[aid].kever
                designated, toad = kever.wits, kever.toader.num
            others = [self._lanes[witness] for witness in designated if witness in self._lanes]
            if _short(others, toad):
                for other in [other for other in others if other.failing and other is not lane]:
                    other.owe(aid, prompt=True)

    def _established(self, hab, said: bytes, toad: int) -> int:
        """How many witnesses hold toad receipts for ``said``, by what their lanes told them.

        A witness that holds only its own receipt does not consider the event witnessed, and
        keripy's OOBI endpoint will not serve the AID from it. So the verb waits for toad witnesses
        to have been told toad receipts as well: what it returns is then an identifier that can be
        introduced through those witnesses at once. They are the witnesses that just answered, so
        this costs one more round trip to each of them and nothing from a slow one (row W11).
        """
        held = witnessing.held(hab, said)
        designated = hab.kever.wits
        established = 0
        for index in held:
            if index >= len(designated):
                continue
            lane = self._lanes.get(designated[index])
            told = lane._told.get(hab.pre) if lane is not None else None
            if toad <= 1 or (told is not None and told[0] == said.decode()
                             and len(told[1]) + 1 >= toad):
                established += 1
        return established

    async def _await(self, hab, said: bytes, *, toad: int, timeout: float) -> int:
        """Wait until ``said`` holds ``toad`` receipts or the deadline passes, then report.

        Every waiter sleeps on one event per AID that a lane sets when it parses a receipt, so N
        waiters cost N wakeups per receipt and nothing at all in between (row P4). The deadline is
        read from the injected clock, so a timeout is reachable in a test without a real wait.
        """
        changed = self._changed.setdefault(hab.pre, asyncio.Event())
        deadline = self._now() + timeout
        while True:
            if self._closed:
                raise errors.LOCKBOX_CLOSED()
            changed.clear()
            count = witnessing.receipts(hab, said)
            established = self._established(hab, said, toad) if count >= toad else 0
            if count >= toad and established >= toad:
                return count
            remaining = deadline - self._now()
            if remaining <= 0:
                # Short of toad established is short of toad (@2ulflkg3), however many receipts
                # are in: report the witnesses that can serve the event, never more than toad - 1.
                return count if count < toad else established
            try:
                await asyncio.wait_for(changed.wait(), remaining)
            except TimeoutError:
                pass


class _Lane:
    """One witness's long-lived lane: a task, an httpx client, and the AIDs it owes."""

    def __init__(self, *, lanes: Lanes, witness: str, url: str) -> None:
        self._lanes = lanes
        self.witness = witness
        self._url = url
        self._owed: dict[str, None] = {}
        self._wake: asyncio.Event | None = None
        self._loop = None
        self._task = None
        self._busy = False
        self.failing = False
        self._holds: dict[str, tuple[int, bytes | None]] = {}
        """Per AID, a sequence number below which this witness holds every event, and the SAID of
        the event just below it, so a KEL that changed under it is noticed (@3lpr76cd).

        Set when the witness receipts and when a walk finds where it stopped. Never persisted: after
        a reopen one walk recovers it.
        """
        self._told: dict[str, tuple[str, frozenset]] = {}
        """Per AID, the event whose tally this witness was last told, and whose receipts it held."""

    def start(self, loop) -> None:
        self._loop = loop
        self._wake = asyncio.Event()
        self._task = loop.create_task(self._run())
        if self._owed:
            self._wake.set()

    def stop(self) -> None:
        if self._task is not None:
            _call(self._loop, self._task.cancel)

    def running(self) -> bool:
        return self._task is not None and not self._task.done()

    def idle(self) -> bool:
        return not self._owed and not self._busy

    def owe(self, aid: str, *, prompt: bool = False) -> None:
        """Owe this lane one AID's latest state, and wake it unless it is backing off.

        A lane backing off from a witness it cannot reach retries on its own clock: woken by every
        new anchor, it retried at the anchor rate against a dead host (@3lpr76cd). ``prompt`` wakes
        it anyway, for a caller that cannot reach toad without this witness.
        """
        self._owed[aid] = None
        if self._wake is not None:
            _call(self._loop, self._wake.set if prompt else self._nudge)

    def _nudge(self) -> None:
        if not self.failing:
            self._wake.set()

    async def _run(self) -> None:
        backoff = BACKOFF_FLOOR
        me = asyncio.current_task()
        # heti's own policy pins each connection to the address it checked (@2pzupjyw), and a lane
        # is one more path to an address somebody else chose.
        async with httpx.AsyncClient(timeout=self._lanes._box._timeout, follow_redirects=False,
                                     **self._lanes._box._pinned()) as client:
            while self._task is me:
                if not self._owed:
                    self.failing = False
                    self._wake.clear()
                    await self._wake.wait()
                    continue
                failed = False
                # Cleared before the pass rather than after it, so a prompt that arrives while an
                # attempt is failing still cuts the backoff that follows short.
                self._wake.clear()
                for aid in list(self._owed):
                    self._busy = True
                    try:
                        said = await self._deliver(client, aid)
                    except _Unreachable:
                        failed = True
                        continue
                    finally:
                        self._busy = False
                    if said is None:
                        self._owed.pop(aid, None)
                    elif self._latest(aid) == said:
                        self._owed.pop(aid, None)
                        self._lanes._delivered(aid, self.witness, said)
                if not failed:
                    backoff = BACKOFF_FLOOR
                    self.failing = False
                    continue
                if not self.failing:
                    self.failing = True
                    self._lanes._failed(self)
                try:
                    # Woken early only by a prompt (see :meth:`owe`); new work alone waits.
                    await asyncio.wait_for(self._wake.wait(), backoff)
                except TimeoutError:
                    # Only a retry the lane chose for itself backs off further. One prompted is
                    # the caller's, and doubling on those would push a lane to the ceiling while
                    # a caller is waiting on it.
                    backoff = min(backoff * 2, BACKOFF_CEILING)

    @contextlib.contextmanager
    def _open(self):
        """Hold the lanes' guard for one reading of the lockbox, or raise :class:`_Closed`."""
        with self._lanes._guard:
            if self._lanes._closed:
                raise _Closed()
            yield

    def _latest(self, aid: str) -> str | None:
        try:
            with self._open():
                return self._lanes._box._hby.habs[aid].kever.serder.said
        except _Closed:
            return None

    async def _deliver(self, client, aid: str) -> str | None:
        """Bring this witness up to the latest state of one AID, and say which event that was.

        ``None`` when there is nothing to deliver: the lockbox closed, or this witness is no longer
        designated. Raises :class:`_Unreachable` when the witness did not take what it was sent.
        """
        try:
            return await self._delivering(client, aid)
        except _Closed:
            return None

    async def _delivering(self, client, aid: str) -> str | None:
        lanes = self._lanes
        with self._open():
            hab = lanes._box._hby.habs[aid]
            # One reading of the KEL, so the event, its sn and its witnesses agree even when an
            # anchor on another thread writes the next event meanwhile. Everything under the AID
            # lock is O(1): what costs the length of an outage happens outside it (@3lpr76cd).
            with lanes._box._locks.for_aid(aid):
                designated = hab.kever.wits
                if self.witness not in designated:
                    return None
                index = designated.index(self.witness)
                serder = hab.kever.serder
                said = serder.said
                toad = hab.kever.toader.num
                mine = index in witnessing.held(hab, said.encode())
                if not mine:
                    start = self._holding(hab, aid)
                    submission = witnessing.submission(hab, serder.sn)

        if not mine:
            if start is None:
                start = await self._walk(hab, aid, top=serder.sn)
            for sn in range(start, serder.sn):  # ~56v5: a failure part-way starts over from start
                with self._open():
                    message = witnessing.event(hab, sn)
                await self._post(client, message, "/")
            answer = await self._post(client, submission, "/receipts")
            with self._open():
                with lanes._box._locks.for_aid(aid):
                    witnessing.absorb(hab, answer)
                if index not in witnessing.held(hab, said.encode()):
                    raise _Unreachable()
                self._holds[aid] = (serder.sn + 1, said.encode())
            lanes._receipted(aid, said, designated, by=self.witness, toad=toad)

        with self._open():
            message, told = witnessing.tally(hab, designated, said.encode(), to=self.witness)
        last = self._told.get(aid)
        if message and not (last is not None and last[0] == said and told <= last[1]):
            await self._post(client, message, "/")
            self._told[aid] = (said, told)
            changed = lanes._changed.get(aid)
            if changed is not None:
                changed.set()
        return said

    def _holding(self, hab, aid: str) -> int | None:
        """Where this witness must be caught up from, if this lane knows, or ``None`` to walk.

        Trusted only while the event just below it is the one recorded, so a recovery that rewrote
        that stretch of the KEL sends the lane back to walking rather than past what changed.
        """
        holds = self._holds.get(aid)
        if holds is None or witnessing.said_at(hab, holds[0] - 1) != holds[1]:
            return None
        return holds[0]

    async def _walk(self, hab, aid: str, *, top: int) -> int:
        """Find where this witness stopped, below ``top``, in slices of :data:`WALK`, and remember it.

        Off the AID lock, which only the events at the head need, and yielding between slices, so
        the walk after a reopen costs the loop no more at a time than one slice (@3lpr76cd).
        """
        walk = witnessing.Walk(self.witness, top=top)
        while not walk.done:
            with self._open():
                walk.step(hab, WALK)
            await asyncio.sleep(0)
        start, said = walk.result
        self._holds[aid] = (start, said)
        return start

    async def _post(self, client, stream: bytes, path: str) -> bytes:
        """POST each message in ``stream``, and return the last answer's body, read bounded."""
        body = b""
        url = urljoin(self._url, path)
        for payload, headers in witnessing.requests(stream, dest=self.witness):
            # Asked before every request, about the URL it goes to: a lane outlives the call that
            # made it and retries on its own clock, so the policy as it stands now is the one that
            # decides (@7kp370s5). No caller waits on that retry, so a policy that fails here,
            # however it fails, is nothing sent and a retry later rather than a dead lane.
            try:
                await self._lanes._box._permitted(url)
            except Exception as refusal:
                raise _Unreachable() from refusal
            try:
                async with client.stream("POST", url, content=payload,
                                         headers={**headers,
                                                  "Accept-Encoding": "identity"}) as answer:
                    # keripy's witness answers 204 (or 200, for a receipt it has no ilk branch
                    # for) to what it ingests at "/", and 200 to a receipt request. Anything else,
                    # a 202 escrow included, is not an answer the lane can count on.
                    if answer.status_code not in ((200,) if path == "/receipts" else (200, 204)):
                        raise _Unreachable()
                    held = bytearray()
                    async for chunk in answer.aiter_raw():
                        if len(held) + len(chunk) > ANSWER_CAP:
                            raise _Unreachable()
                        held += chunk
                    body = bytes(held)
            except httpx.HTTPError as failure:
                raise _Unreachable() from failure
            except errors.BakoboError as refusal:
                # The pinned transport's refusal at connect time (@2pzupjyw): nothing was sent,
                # and the lane retries on its own clock as it would for a silent witness.
                raise _Unreachable() from refusal
        return body


def _short(lanes, toad: int) -> bool:
    """Whether the lanes not backing off are too few to reach toad, so a backing-off one is needed.

    Read when the work is owed, and again when a lane starts failing (:meth:`Lanes._failed`).
    """
    return sum(1 for lane in lanes if not lane.failing) < toad


def _address(hab, witness: str) -> str:
    """Where a witness lives, checked against keripy's address policy before anything connects."""
    urls = hab.fetchUrls(eid=witness, scheme="https") or hab.fetchUrls(eid=witness, scheme="http")
    if not urls:
        raise errors.NO_ENDPOINT(aid=witness) from MissingEntryError(witness)
    url = urls["https"] if "https" in urls else urls["http"]
    checkUrl(url)
    return url


def _call(loop, callback) -> None:
    """Run ``callback`` on ``loop``: now, from that loop's own thread, or scheduled, from another."""
    if loop is None or loop.is_closed():
        return
    try:
        running = asyncio.get_running_loop()
    except RuntimeError:
        running = None
    if running is loop:
        callback()
        return
    try:
        loop.call_soon_threadsafe(callback)
    except RuntimeError:
        # Closed between the check above and this call. A closed loop runs nothing more, and
        # asyncio.run cancelled its tasks as it closed, so there is nothing left to schedule.
        pass


async def quiesce(timeout: float = QUIESCE) -> None:
    """Wait, bounded, for every lockbox's lanes on this loop to settle.

    For a caller that runs each operation under its own ``asyncio.run``, which cancels whatever is
    still running when the operation returns — heti's TUI is one. Settled means idle, or backing off
    from a witness that cannot be reached; whatever is left resumes on the next call that receipts.
    """
    loop = asyncio.get_running_loop()
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if all(lanes._closed or lanes._loop is not loop or lanes.quiet() for lanes in list(_ALL)):
            return
        await asyncio.sleep(0.05)
