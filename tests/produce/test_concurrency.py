"""The regression with teeth (plan group `L`).

@6gd83l6k measured what unguarded concurrency costs here, and it is not a wrong answer. Four
threads calling ``rotate()`` five times on one AID, thirty trials against this pin: the keystore
ends out of sync with the KEL in **seventeen of thirty**, and in every one of those the party can
never rotate again — while still signing perfectly well, so nothing looks wrong from outside. That
is rotation authority lost, which is the one loss KERI calls unrecoverable, and it is silent.

So `test_four_threads_rotating_one_facet` below is the regression this whole module exists for. It
was confirmed red with the lock removed, not assumed to be: without ``Locks.for_aid`` it lands on
sn 6 with the keystore desynced, and the facet cannot rotate again.

Row L6 — concurrent anchor and rotate — arrives with the anchoring slice, which is what gives it a
second mutator to race.
"""

import ast
import asyncio
import pathlib
import threading

import pytest

from heti.anchored import produce
from heti.anchored.produce import errors

NONE = dict(witnesses=(), toad=0)

THREADS = 4
EACH = 5
TRIALS = 3
"""Enough repeats that a lock-free implementation cannot pass by luck.

One trial failed 57% of the time when measured, so three consecutive clean trials happen by chance
about 8% of the time and five about 1.5%. Three is the compromise: the suite pays ten seconds for
it, and the structural tests below fail for a second, independent reason if the lock disappears.
"""


@pytest.fixture
def box(home, passcode, recovery):
    with produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery) as opened:
        yield opened


def in_threads(work, count=THREADS):
    """Run ``work`` on ``count`` threads and wait. Each gets its own event loop, as a caller would."""
    threads = [threading.Thread(target=work, args=(which,)) for which in range(count)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()


def desynced(box, facet) -> bool:
    """Whether the keystore's idea of the current keys still matches the KEL's.

    This is the tell that no signature check can see: the private key for the KEL's current key
    survives, so the facet signs, while the key state the manager holds has moved elsewhere.
    """
    return box._hby.ks.sits.get(facet.aid).new.pubs != list(facet.key_state.keys)


# --- L1: the regression ---

async def test_four_threads_rotating_one_facet(box):
    """L1. sn exactly 20, keystore and KEL agree, and the facet can still rotate afterwards."""
    for trial in range(TRIALS):
        facet = await box.mint(**NONE)
        start = facet.key_state.sn

        def spin(_):
            for _ in range(EACH):
                asyncio.run(facet.rotate())

        in_threads(spin)

        assert facet.key_state.sn == start + THREADS * EACH, f"trial {trial}: rotations were lost"
        assert not desynced(box, facet), f"trial {trial}: the keystore drifted from the KEL"
        await facet.rotate()  # the loss that matters is silent, so prove the capability survives
        assert facet.key_state.sn == start + THREADS * EACH + 1


# --- L2: inception's own race ---

async def test_concurrent_mints_produce_distinct_aids(box):
    """L2. ``Manager.incept`` reads and increments an environment-wide prefix index, so two
    inceptions race on a read-modify-write unless something serializes them."""
    minted = []
    guard = threading.Lock()

    def mint(_):
        facet = asyncio.run(box.mint(**NONE))
        with guard:
            minted.append(facet.aid)

    in_threads(mint, count=6)

    assert len(minted) == 6
    assert len(set(minted)) == 6, "two facets share an AID, which is a prefix-index collision"
    assert {facet.aid for facet in box.facets()} == set(minted)


# --- L3, L4: granularity, asserted structurally ---

async def test_rotating_different_facets_does_not_serialize_them(box):
    """L3. Key states do not interact, so the parallelism should be nearly perfect.

    Asserted on the lock objects rather than by timing, which on a fast box passes either way.
    """
    first, second = await box.mint(**NONE), await box.mint(**NONE)
    assert box._locks.for_aid(first.aid) is not box._locks.for_aid(second.aid)

    def rotate_both(which):
        asyncio.run((first if which % 2 else second).rotate())

    in_threads(rotate_both, count=6)
    assert first.key_state.sn + second.key_state.sn == 6
    assert not desynced(box, first) and not desynced(box, second)


def test_no_lock_is_held_across_an_await():
    """L4. A lock spanning an ``await`` holds the event loop, which is the failure @vpttan names.

    Structural, over the source: an ``async def`` in the produce half may take a lock and it may
    await, and it may not do the second inside the first.
    """
    source = pathlib.Path(produce.__file__).parent
    offenders = []

    for module in sorted(source.rglob("*.py")):
        tree = ast.parse(module.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if not isinstance(node, (ast.With, ast.AsyncWith)):
                continue
            if not any("lock" in ast.dump(item.context_expr).lower() for item in node.items):
                continue
            for inner in ast.walk(node):
                if isinstance(inner, (ast.Await, ast.AsyncFor, ast.AsyncWith)) and inner is not node:
                    offenders.append(f"{module.name}:{node.lineno} holds a lock across an await")

    assert offenders == [], offenders


# --- L5, L7, L8, L9: the rest of the surface under load ---

async def test_concurrent_signing_needs_no_lock_at_all(box):
    """L5. Signing is a read of key material, so it must not queue behind anything."""
    facet = await box.mint(**NONE)
    signatures, guard = [], threading.Lock()

    def sign(_):
        made = [facet.sign(data=b"concurrently") for _ in range(20)]
        with guard:
            signatures.extend(made)

    in_threads(sign, count=8)

    assert len(signatures) == 160
    assert len(set(signatures)) == 1, "Ed25519 is deterministic; every one should be identical"
    assert facet.key_state.sn == 0, "signing changed the key state, which it must never do"


async def test_a_mutator_that_raises_inside_the_lock_still_releases_it(box, monkeypatch):
    """L7. A lock leaked on the error path turns one failure into a permanently stuck facet."""
    facet = await box.mint(**NONE)

    def explode(aid):
        raise RuntimeError("keripy declined, part way through")

    monkeypatch.setattr(box, "_hab", explode)
    with pytest.raises(RuntimeError):
        await facet.rotate()

    monkeypatch.undo()
    await facet.rotate()
    assert facet.key_state.sn == 1


async def test_closing_while_a_mutator_runs_never_writes_half_an_event(box, home, passcode):
    """L8. Either the rotation completes or it refuses; there is no third outcome on disk."""
    facet = await box.mint(**NONE)
    outcomes, guard = [], threading.Lock()
    running = threading.Event()

    def rotate(_):
        running.set()
        try:
            asyncio.run(facet.rotate())
            with guard:
                outcomes.append("done")
        except Exception as refusal:  # a closed lockbox is a clean refusal, not a crash
            with guard:
                outcomes.append(type(refusal).__name__)

    thread = threading.Thread(target=rotate, args=(0,))
    thread.start()
    running.wait()
    box.close()
    thread.join()

    assert len(outcomes) == 1
    with produce.Lockbox.open(path=home, passcode=passcode) as reopened:
        again = reopened.facet(aid=facet.aid)
        assert again.key_state.sn in (0, 1), "the KEL is at one end of the rotation or the other"
        assert not desynced(reopened, again)


async def test_reading_while_a_mutator_holds_the_lock_is_stale_but_never_torn(box):
    """L9. A reader may see the state before a rotation or after it, and never a mixture."""
    facet = await box.mint(**NONE)
    seen, guard = [], threading.Lock()

    def read(_):
        for _ in range(40):
            state = facet.key_state
            with guard:
                seen.append((state.sn, state.keys, state.said))

    def rotate(_):
        for _ in range(10):
            asyncio.run(facet.rotate())

    threads = [threading.Thread(target=read, args=(0,)) for _ in range(3)]
    threads.append(threading.Thread(target=rotate, args=(0,)))
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    consistent = {}
    for sn, keys, said in seen:
        assert consistent.setdefault(sn, (keys, said)) == (keys, said), (
            f"two different key states were both reported as sequence number {sn}"
        )
    assert facet.key_state.sn == 10
    assert not desynced(box, facet)


async def test_a_closed_lockbox_refuses_every_mutator_it_has(box, home, passcode):
    """The clean-refusal half of L8, stated directly rather than as a race."""
    facet = await box.mint(**NONE)
    box.close()
    with pytest.raises(errors.BakoboError) as caught:
        await facet.rotate()
    assert caught.value.code == errors.LOCKBOX_CLOSED.code
