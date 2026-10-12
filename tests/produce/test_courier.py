"""The opt-in courier, and the invariants that keep it from becoming a scheduler (plan group `C`).

`@2lgh9zx2` is the requirement and it is mostly a list of things the courier must *not* be. So most
of this file is negative clauses restated as positive observations, because absence is not
observable and a negative invariant guarded one way rots: **the relay's connection counter** sees
what heti did from outside heti, the **import graph** sees what it could reach, and the **source
text** sees what it could start. A loop would have to defeat all three.

Everything runs against real keripy witnesses in this process, over real HTTP through the relay —
the pattern `test_witnessing.py` established. What is faked is only the network in front of them.

Two rows carry the whole design between them. `C1` completes a group ceremony where **no artifact
is passed between the two lockboxes in the test at all**; every byte goes out through `send` and
comes back through `fetch`. `C2` is its pair: the identical ceremony with the courier never
constructed, which is what "anything reachable only through it would be a design error" looks like
as a test rather than as a promise.
"""

import ast
import asyncio
import datetime
import time
from email.utils import format_datetime

import pytest

from heti.anchored import produce
from heti.anchored.produce import courier as courier_module
from heti.anchored.produce import errors
from heti.anchored.produce.courier import CREDENTIAL, DELEGATE, MULTISIG, Courier, Delivery

from .test_boundaries import _SRC, _anchor_for, _file_for, _imported
from .witnesses import CANNED, DROP, Pool, settle

_COURIER = _SRC / "anchored" / "produce" / "courier.py"
_PACKAGE = _SRC / "anchored" / "produce" / "__init__.py"
_PENDING = _SRC / "anchored" / "produce" / "pending.py"


def _reaches(seed):
    """Every module name reachable from one file by following imports, stopping at the package.

    ``produce/__init__.py`` re-exports the whole half, so **every** module in it trivially reaches
    every other one through it: ``pending.py``'s ``from . import witnessing`` names the package as
    well as the submodule, and the package imports the courier. A sweep that followed that hop
    would report the queue as depending on the courier, which is a fact about a re-export and not
    about the queue. It costs nothing to stop there, because a real dependency always names its
    submodule alongside the package — ``from . import lockbox`` yields ``…produce.lockbox`` too,
    and that is still followed.
    """
    routes, frontier = {}, [(seed, (seed.name,))]
    while frontier:
        py, route = frontier.pop()
        for name in _imported(py, _anchor_for(py)):
            if name in routes:
                continue
            routes[name] = route + (name,)
            reached = _file_for(name)
            if reached is not None and reached != _PACKAGE:
                frontier.append((reached, routes[name]))
    return routes


@pytest.fixture
async def pool():
    """Two real witnesses, each behind a relay a test can reach in and change."""
    running = await Pool(count=2).start()
    try:
        yield running
    finally:
        await running.stop()


@pytest.fixture
def first(home, passcode, recovery):
    """One party's lockbox."""
    with produce.Lockbox.create(path=home, passcode=passcode, timeout=8.0, recovery=recovery) as opened:
        yield opened


@pytest.fixture
def second(tmp_path, passcode, recovery):
    """A second party — not a mock of one."""
    with produce.Lockbox.create(path=str(tmp_path / "second"), passcode=passcode,
                                timeout=8.0, recovery=recovery) as opened:
        yield opened


async def known(party, pool):
    return tuple([await party.learn_witness(oobi=pool.oobi(aid)) for aid in pool.aids])


async def members(pool, first, second):
    """One facet per lockbox, introduced the way a ceremony actually needs them to be."""
    witnesses = await known(first, pool)
    await known(second, pool)
    alice = await first.mint(witnesses=witnesses, toad=2, alias="alice")
    bob = await second.mint(witnesses=witnesses, toad=2, alias="bob")
    await first.add_other(oobi=bob.oobis[0], alias="bob")
    await second.add_other(oobi=alice.oobis[0], alias="alice")
    return alice, bob, witnesses


def quiet(pool):
    """Zero every relay's connection counter, so what follows is the only thing counted."""
    for relay in pool.relays.values():
        relay.served = 0


def busiest(pool) -> int:
    return max(relay.served for relay in pool.relays.values())


# --- C1, C2: the headline, and the pair that keeps the manual path primary ---


async def test_a_whole_ceremony_completes_with_every_byte_carried_by_the_courier(
        first, second, pool):
    """C1. **[D]** The headline. Two lockboxes incept a group and **nothing is handed between them
    in this test** — the proposal and the join each travel out through a witness mailbox and back.

    That is the claim `@3k0l2kdk` left open and `@2lgh9zx2` shaped: a courier that moves the same
    canonical artifacts the manual path produces, so a deployment that has a mailbox need not copy
    files by hand.
    """
    alice, bob, witnesses = await members(pool, first, second)
    hers, his = Courier(lockbox=first), Courier(lockbox=second)

    proposal = alice.propose_group(members=[alice.aid, bob.aid], isith="2",
                                   witnesses=witnesses, toad=2)
    assert await hers.send(facet=alice, recipient=bob.aid, artifact=proposal)
    await settle(1.0)

    arrived = await his.fetch(facet=bob, topic=MULTISIG, bound=3.0)
    assert len(arrived) == 1
    signature = bob.join_group(proposal=arrived[0].artifact)
    assert await his.send(facet=bob, recipient=alice.aid, artifact=signature)
    await settle(1.0)

    returned = await hers.fetch(facet=alice, topic=MULTISIG, bound=3.0)
    assert len(returned) == 1

    group = await alice.assemble_group(proposal=proposal, signatures=[returned[0].artifact],
                                       alias="ours")
    # Bob folds the copy that ARRIVED, which is the only one he has — his own signature is what
    # deriving already put on file. So neither member touched a byte the other did not post.
    theirs = await bob.assemble_group(proposal=arrived[0].artifact,
                                      signatures=[arrived[0].artifact])

    assert group.group.complete is True
    assert theirs.group.complete is True
    assert group.group.aid == theirs.group.aid, "one ceremony, and the courier carried all of it"


async def test_the_same_ceremony_completes_with_the_courier_never_constructed(
        first, second, pool):
    """C2. **[D]** C1's pair, and the one that makes the courier optional rather than privileged.

    `@2lgh9zx2`: "anything reachable only through it would be a design error". So the identical
    ceremony must complete with no ``Courier`` anywhere in the process — the manual path is the
    primary one and the courier removes the copying, not the deciding.
    """
    alice, bob, witnesses = await members(pool, first, second)

    proposal = alice.propose_group(members=[alice.aid, bob.aid], isith="2",
                                   witnesses=witnesses, toad=2)
    signature = bob.join_group(proposal=proposal)
    group = await alice.assemble_group(proposal=proposal, signatures=[signature], alias="ours")

    assert group.group.complete is True
    assert group.group.members == tuple(sorted([alice.aid, bob.aid]))


# --- C3, C4: the bytes are the same bytes, over both kinds of artifact ---


async def test_what_comes_off_the_wire_is_exactly_what_the_manual_path_produced(
        first, second, pool):
    """C3. **[D]** Byte identity, asserted rather than asserted-about.

    `@2lgh9zx2`: "what the courier puts on the wire is exactly what the manual path writes to a
    file, and what it takes off the wire is exactly what the manual path reads." This is the
    property that makes a delivery **exactly as trusted as a file** — no more, and no less.
    """
    alice, bob, witnesses = await members(pool, first, second)
    proposal = alice.propose_group(members=[alice.aid, bob.aid], isith="2",
                                   witnesses=witnesses, toad=2)

    await Courier(lockbox=first).send(facet=alice, recipient=bob.aid, artifact=proposal)
    await settle(1.0)
    arrived = await Courier(lockbox=second).fetch(facet=bob, topic=MULTISIG, bound=3.0)

    assert arrived[0].artifact == proposal, "not equivalent, not re-derivable — identical"
    assert isinstance(arrived[0], Delivery)
    assert arrived[0].topic == MULTISIG


async def test_a_delegation_request_travels_under_its_own_topic_and_arrives_identical(
        first, second, pool):
    """C4. Identity is a property of the transport, not of one route.

    A delegation request is not an exchange message at all — it is the delegated establishment
    event with its controller signatures, ordinary KEL bytes (`@8vhr5458`). So it classifies by
    ilk rather than by route, which is the other half of the courier's one classification, and it
    rides a different mailbox topic.
    """
    boss, staff, witnesses = await members(pool, first, second)
    sub = await second.mint(witnesses=witnesses, toad=2, alias="sub", delegator=boss.aid)
    request = sub.approval_request()

    await Courier(lockbox=second).send(facet=sub, recipient=boss.aid, artifact=request)
    await settle(1.0)
    arrived = await Courier(lockbox=first).fetch(facet=boss, topic=DELEGATE, bound=3.0)

    assert len(arrived) == 1
    assert arrived[0].artifact == request
    assert arrived[0].topic == DELEGATE


# --- C5 to C9: the refusals, one positive test each ---


async def test_sending_to_a_party_heti_holds_no_mailbox_for_is_refused(first, pool):
    """C5. An AID is not an address, one artifact along from `@6rhk39t8`.

    A recipient designating no witnesses has no mailbox anywhere, and a recipient designating
    witnesses this lockbox has no address for is the same fact from the other side: there is
    nowhere to put the bytes. Refused by name rather than reported as a delivery to nobody.
    """
    witnesses = await known(first, pool)
    alice = await first.mint(witnesses=witnesses, toad=2, alias="alice")
    alone = await first.mint(witnesses=(), toad=0, alias="alone")
    artifact = alice.propose_group(members=[alice.aid, alone.aid], isith="2",
                                   witnesses=witnesses, toad=2)

    with pytest.raises(errors.BakoboError) as refusal:
        await Courier(lockbox=first).send(facet=alice, recipient=alone.aid, artifact=artifact)

    assert refusal.value.code == errors.NO_MAILBOX.code


async def test_sending_to_an_identifier_heti_has_never_heard_of_is_refused(first, pool):
    """C6. Before there is a mailbox question there is a key state question, and it answers first.

    heti reads the recipient's witnesses out of key state it holds. An AID it has never resolved
    has none, and that is a different fact from a resolved party with no reachable witness — so it
    reuses the code the rest of heti already raises for it rather than minting a second.
    """
    witnesses = await known(first, pool)
    alice = await first.mint(witnesses=witnesses, toad=2, alias="alice")
    proposal = alice.propose_group(members=[alice.aid], isith="1", witnesses=witnesses, toad=2)

    with pytest.raises(errors.BakoboError) as refusal:
        await Courier(lockbox=first).send(
            facet=alice, recipient="E" + "A" * 43, artifact=proposal,
        )

    assert refusal.value.code == errors.MISSING_KEL.code


async def test_a_witness_that_does_not_answer_is_a_retryable_refusal(first, second, pool):
    """C7. A failed delivery is a fact the caller must see, and it is retryable.

    `@2lgh9zx2` rejects a courier that retries or schedules on the caller's behalf, which leaves
    exactly one honest thing to do with a transport failure: report it, say it may work later, and
    stop. Nothing has been written, which is what makes the retryable disposition honest rather
    than hopeful — the same reading `OOBI_UNANSWERED` already carries.
    """
    alice, bob, witnesses = await members(pool, first, second)
    proposal = alice.propose_group(members=[alice.aid, bob.aid], isith="2",
                                   witnesses=witnesses, toad=2)
    for aid in pool.aids:
        pool.set(aid, DROP)

    with pytest.raises(errors.BakoboError) as refusal:
        await Courier(lockbox=first).send(facet=alice, recipient=bob.aid, artifact=proposal,
                                          timeout=2.0)

    assert refusal.value.code == errors.MAILBOX_UNANSWERED.code


async def test_a_mailbox_answer_that_is_not_a_keri_message_is_refused(first, second, pool):
    """C8. Fail closed on anything unrecognised, and say so rather than dropping it quietly.

    A courier that silently discarded what it could not read would lose artifacts without telling
    anybody, which is the failure `@2lgh9zx2` refuses in the delivery direction too. The caller can
    step ``since`` past a poisoned frame; it cannot recover one heti threw away.
    """
    alice, bob, witnesses = await members(pool, first, second)
    proposal = alice.propose_group(members=[alice.aid, bob.aid], isith="2",
                                   witnesses=witnesses, toad=2)
    await Courier(lockbox=first).send(facet=alice, recipient=bob.aid, artifact=proposal)
    await settle(1.0)
    for aid in pool.aids:
        pool.set(aid, CANNED,
                 body=b"id: 0\nevent: /multisig\nretry: 5000\ndata: not CESR and never was\n\n")

    with pytest.raises(errors.BakoboError) as refusal:
        await Courier(lockbox=second).fetch(facet=bob, topic=MULTISIG, bound=3.0)

    assert refusal.value.code == errors.MALFORMED_DELIVERY.code


async def test_an_artifact_the_courier_cannot_read_is_refused_before_anything_is_sent(
        first, second, pool):
    """C9. The same leaf, from the sending end, and it is one refusal rather than two.

    Classification is a **lookup** rather than a test, exactly as `grouping._open` reads a route:
    bytes that are not a KERI message and a message of a kind the courier does not carry both land
    in one handler, so failing closed needs no branch of its own and there is no branch here that
    no test can reach.
    """
    alice, bob, witnesses = await members(pool, first, second)
    quiet(pool)

    with pytest.raises(errors.BakoboError) as refusal:
        await Courier(lockbox=first).send(facet=alice, recipient=bob.aid,
                                          artifact=b"-_AAACAAnot a keri message at all")

    assert refusal.value.code == errors.MALFORMED_DELIVERY.code
    assert busiest(pool) == 0, "a refusal decidable from the bytes must reach nobody"


async def test_an_artifact_that_is_not_bytes_is_the_calling_programmer_s_mistake(
        first, second, pool):
    """C9b. A ``TypeError``, not a coded refusal, for the same reason `grouping._open` raises one.

    An artifact is bytes. Handing a ``str`` or a facet is a mistake in the calling program rather
    than a condition in the world, and heti's codes are for the second kind.
    """
    alice, bob, _ = await members(pool, first, second)
    quiet(pool)

    # Matched on the message on purpose: a bare ``raises(TypeError)`` is satisfied by any typo in
    # the call itself, which is the shape of row that passes without testing anything.
    with pytest.raises(TypeError, match="bytes"):
        await Courier(lockbox=first).send(facet=alice, recipient=bob.aid, artifact="not bytes")

    assert busiest(pool) == 0


async def test_sending_somebody_elses_artifact_is_refused(first, second, pool):
    """C10. A facet carries what it endorsed, and nothing else.

    Decidable from the bytes alone — the artifact names its own sender — so it is answered before
    any store is consulted and before anything reaches the network. It is also the honest reading
    of "an artifact for a ceremony this facet is not part of": a member's signature is what makes
    an artifact theirs to carry.
    """
    alice, bob, witnesses = await members(pool, first, second)
    proposal = alice.propose_group(members=[alice.aid, bob.aid], isith="2",
                                   witnesses=witnesses, toad=2)
    quiet(pool)

    with pytest.raises(errors.BakoboError) as refusal:
        await Courier(lockbox=second).send(facet=bob, recipient=alice.aid, artifact=proposal)

    assert refusal.value.code == errors.NOT_MINE_TO_SEND.code
    assert busiest(pool) == 0


# --- C11, C12: the empty answer, which is ordinary, and the cursor, which is the caller's ---


async def test_an_empty_mailbox_is_an_ordinary_answer_and_not_a_refusal(first, second, pool):
    """C11. **[D]** A read that reaches its bound with nothing arriving is a return value.

    Waiting on somebody else is the *normal* state of a multi-step ceremony, so raising here would
    make the normal path an exception path — the same reading of `@8vhr5458` that made minting a
    delegated facet return an unapproved one rather than raise. The caller learns the same fact
    from an empty tuple, without having to catch anything to learn it.
    """
    alice, bob, _ = await members(pool, first, second)
    del alice

    arrived = await Courier(lockbox=second).fetch(facet=bob, topic=MULTISIG, bound=1.0)

    assert arrived == ()


async def test_a_caller_carries_its_own_cursor_on_the_index_each_delivery_names(
        first, second, pool):
    """C12. `since` is the caller's, and heti holds no cursor of its own.

    A persisted cursor would be state between calls, which is the precise thing `@2lgh9zx2` says
    the courier does not have — and a courier that silently consumed would lose an artifact
    whenever a caller dropped a result, unrecoverably, because the mailbox has moved on. So a
    default read starts at nought and re-reads, which is safe rather than lazy: folding an artifact
    already on file adds nothing to the tally.
    """
    alice, bob, witnesses = await members(pool, first, second)
    hers, his = Courier(lockbox=first), Courier(lockbox=second)
    proposal = alice.propose_group(members=[alice.aid, bob.aid], isith="2",
                                   witnesses=witnesses, toad=2)
    await hers.send(facet=alice, recipient=bob.aid, artifact=proposal)
    await settle(1.0)

    once = await his.fetch(facet=bob, topic=MULTISIG, bound=3.0)
    again = await his.fetch(facet=bob, topic=MULTISIG, bound=1.0)
    beyond = await his.fetch(facet=bob, topic=MULTISIG, since=once[0].index + 1, bound=1.0)

    assert once[0].index == 0
    assert again == once, "re-reading from nought is the default, and it repeats"
    assert beyond == ()


# --- C13: the introduction, without which a first send is swallowed by a 204 ---


async def test_a_send_carries_the_senders_key_history_to_a_witness_that_never_saw_it(
        first, second, pool):
    """C13. **[D]** Measured 2026-08-18: without this the send answers 204 and delivers nothing.

    A witness verifies a forwarding exchange against the sender's key state and escrows what it
    cannot verify, so a party whose witnesses differ from the recipient's is a stranger to the
    mailbox it is writing to. keripy's own ``Poster`` prepends ``introduce`` for this reason. The
    key history is the same artifact ``kel()`` already publishes, so the introduction is not a
    second wire format either.
    """
    for party in (first, second):
        await known(party, pool)
    alice = await first.mint(witnesses=(pool.aids[0],), toad=1, alias="alice")
    bob = await second.mint(witnesses=(pool.aids[1],), toad=1, alias="bob")
    await first.add_other(oobi=bob.oobis[0], alias="bob")
    await second.add_other(oobi=alice.oobis[0], alias="alice")

    proposal = alice.propose_group(members=[alice.aid, bob.aid], isith="2",
                                   witnesses=(pool.aids[0],), toad=1)
    await Courier(lockbox=first).send(facet=alice, recipient=bob.aid, artifact=proposal)
    await settle(1.5)
    arrived = await Courier(lockbox=second).fetch(facet=bob, topic=MULTISIG, bound=3.0)

    assert [one.artifact for one in arrived] == [proposal]


# --- C14 to C17: never a loop, guarded three ways ---


async def test_a_constructed_courier_contacts_nobody(first, second, pool):
    """C14. **[D]** The guard that would actually catch a regression, observed from outside heti.

    `@2lgh9zx2`: "a lockbox that is merely opened has contacted nobody", and nothing polls, and
    nothing runs between calls. Counting connections at the relay is how a test sees that without
    heti having to report on itself — the same trick corroboration already uses. A second of real
    wall-clock is not a proof for all time; it is the observation a background loop cannot survive.
    """
    alice, bob, _ = await members(pool, first, second)
    del alice, bob
    quiet(pool)

    Courier(lockbox=first)
    Courier(lockbox=second)
    await asyncio.sleep(1.0)

    assert busiest(pool) == 0


async def test_nothing_runs_after_a_call_either(first, second, pool):
    """C15. **[D]** The same observation on the other side of an act, which is the harder half.

    A courier that started something *on first use* would pass C14 and still be the loop
    `@8vhr5458` refused. So: make a real call, then stop looking, and count again.
    """
    alice, bob, witnesses = await members(pool, first, second)
    hers = Courier(lockbox=first)
    proposal = alice.propose_group(members=[alice.aid, bob.aid], isith="2",
                                   witnesses=witnesses, toad=2)
    await hers.send(facet=alice, recipient=bob.aid, artifact=proposal)
    await settle(0.5)
    quiet(pool)

    await asyncio.sleep(1.0)

    assert busiest(pool) == 0


async def test_closing_a_lockbox_with_a_courier_alive_stops_nothing(home, passcode, pool, recovery):
    """C16. "Closing a lockbox stops nothing because nothing was started" (`@2lgh9zx2`).

    The courier therefore has no lifecycle at all — no ``start``, no ``stop``, no ``close`` — and
    the absence is the statement. A courier with a ``close`` would be a courier a reader assumes
    holds something open.
    """
    box = produce.Lockbox.create(path=home, passcode=passcode, timeout=8.0, recovery=recovery)
    await known(box, pool)
    carrier = Courier(lockbox=box)
    quiet(pool)

    box.close()
    await asyncio.sleep(0.5)

    assert carrier is not None
    assert busiest(pool) == 0
    assert not hasattr(Courier, "close")
    assert not hasattr(Courier, "start")
    assert not hasattr(Courier, "stop")


def test_the_courier_source_starts_nothing():
    """C17. The cheap guard that keeps the expensive one honest.

    A loop has to be written before it can be scheduled, so this reads the source for the ways one
    is written. It is not a substitute for `C14` — a test that only read source would be satisfied
    by a loop spelled another way — it is what makes a regression cheap to catch and obvious to
    diagnose when the timing guard goes red.
    """
    source = _COURIER.read_text(encoding="utf-8")
    for started in ("while True", "create_task", "Thread", "Doist", "doify",
                    "run_in_executor", "ensure_future"):
        assert started not in source, f"the courier must not {started!r}"

    # Narrowed to a loop with a constant test, which is what the substring sweep above misses in
    # spellings like ``while 1:``. A bounded loop is not a scheduler, and a rule that forbade one
    # would be a rule somebody weakens rather than argues with.
    tree = ast.parse(source)
    assert not [node for node in ast.walk(tree)
                if isinstance(node, ast.While) and isinstance(node.test, ast.Constant)], \
        "a loop with a constant test in a transport adapter is a scheduler wearing a smaller name"


def test_the_courier_can_reach_no_scheduler():
    """C18. The third guard: what the module could reach, however many hops it takes.

    `@8vhr5458` refused keripy's whole delivery stack — the ``Poster``, the ``WitnessInquisitor``,
    the ``Anchorer`` and the standing ``Doer`` — and `@2lgh9zx2` measured that a courier can exist
    without importing any of it. This is that measurement as a standing assertion, including the
    hop through heti's own ``bridge``, which is a ``Doist`` by another name.
    """
    routes = _reaches(_COURIER)
    reached = set(routes)

    # A guard on the guard: an exclusion sweep over a graph the walker failed to traverse
    # excludes nothing, and passes silently forever.
    assert "httpx" in reached, "the sweep did not see this module's own imports"

    for forbidden in ("hio", "hio.base", "hio.base.doing",
                      "heti.anchored.produce.bridge",
                      "keri.app.forwarding", "keri.app.agenting",
                      "keri.app.indirecting", "keri.app.delegating", "keri.app.storing"):
        assert forbidden not in reached, f"the courier reached {forbidden} by {routes.get(forbidden)}"

    # Stronger than the blocklist, and the reason the blocklist stays short: the courier is a
    # LEAF of this half. It reaches the error registries and nothing else of heti's, so it cannot
    # acquire a scheduler through a sibling — and a future import of `lockbox` or `grouping`, which
    # is how a transport adapter starts becoming part of the ceremony, fails here by name.
    assert {name for name in reached if name.startswith("heti.")
            and "errors" not in name} == set()


# --- C19, C20: the pending view, and the rest of the half, owe it nothing ---


def test_the_pending_view_has_no_path_to_the_courier():
    """C19. **[D]** `@3k0l2kdk`: "the pending view must never depend on it."

    Stated as the narrow claim that is true rather than the wide one that is not. ``pending``
    reaches ``witnessing``, which reaches keripy's HTTP client, so "no path to any transport" is
    false today and a test asserting it would either fail or be weakened until it passed. What is
    true, and what the requirement actually needs, is that the queue cannot reach the **courier**.

    Asked of the **imports** rather than of the text, because `pending.py`'s own docstring says the
    word — it is the module that promises the independence. A substring sweep would have gone red
    on the sentence making the promise, which is the shape of test that gets weakened until it
    passes and is then quoted as proof of a property nobody has.
    """
    routes = _reaches(_PENDING)

    # A guard on the guard, and it has to be an ARRIVAL rather than a size: a walker that
    # mis-resolves relative imports mints unresolvable names and so reaches *more* of them, not
    # fewer (measured in X1, 107 against 89). ``witnessing`` is reachable from here only by
    # resolving ``from . import witnessing`` correctly, which is what makes it discriminate.
    assert "heti.anchored.produce.witnessing" in routes, \
        "the sweep did not traverse, so its silence about the courier means nothing"
    assert not [name for name in routes if "courier" in name], \
        "the queue reached the courier by " + repr(
            next((routes[name] for name in routes if "courier" in name), None))


async def test_the_queue_answers_with_the_courier_never_constructed(first, second, pool):
    """C19's behavioural half, because an import graph is a claim about text.

    A ceremony left mid-flight is exactly when a person most needs the queue, and it must answer
    from the store alone.
    """
    alice, bob, witnesses = await members(pool, first, second)
    proposal = alice.propose_group(members=[alice.aid, bob.aid], isith="2",
                                   witnesses=witnesses, toad=2)
    bob.join_group(proposal=proposal)

    waiting = second.pending()

    assert any(row.act == "multisig-inception" for row in waiting)


def test_nothing_in_the_produce_half_imports_the_courier():
    """C20. The other side of "optional": no ceremony verb can reach it, so none can depend on it.

    A single import from ``grouping`` or ``lockbox`` would make the courier privileged by
    increments — arriving through it would come to mean something arriving by hand did not — and
    the bytes would still match while the promise had gone.

    Over imports rather than text, for `C19`'s reason: several of these modules describe artifacts
    as "the bytes a courier would carry", which is the docstring doing its job.
    """
    offenders = []
    for py in sorted((_SRC / "anchored" / "produce").glob("*.py")):
        if py.name in ("courier.py", "__init__.py"):
            continue
        if [name for name in _imported(py, _anchor_for(py)) if "courier" in name]:
            offenders.append(py.name)

    assert offenders == []


async def test_fetching_for_a_facet_with_no_mailbox_is_refused(first, pool):
    """C21b. The same refusal from the reading end, because a facet designating no witness has
    nowhere for anybody to leave anything either.

    Named rather than answered with an empty tuple: nothing waiting and nowhere to wait are
    different facts, and a caller that could not tell them apart would wait for ever on a mailbox
    that does not exist.
    """
    await known(first, pool)
    alone = await first.mint(witnesses=(), toad=0, alias="alone")

    with pytest.raises(errors.BakoboError) as refusal:
        await Courier(lockbox=first).fetch(facet=alone, topic=MULTISIG, bound=1.0)

    assert refusal.value.code == errors.NO_MAILBOX.code


async def test_a_lockbox_hands_out_no_courier_of_its_own(first):
    """C21. "Off by default, started explicitly" means the caller constructs it (`@3k0l2kdk`).

    A lockbox with a ``courier`` property would be a lockbox that had one whether or not anybody
    asked, and "off by default" would be a claim about behaviour rather than about the object.
    """
    assert not hasattr(first, "courier")
    assert not any(isinstance(getattr(first, name, None), Courier)
                   for name in dir(first) if not name.startswith("__"))


# --- C22 to C24: the read is bounded three ways, and each bound is exercised ---


async def test_a_read_returns_within_its_bound_against_a_stream_that_never_ends(
        first, second, pool):
    """C22. **[D]** The mailbox answer is a long-lived stream that does not end.

    Measured against the pinned fork: ``MailboxIterable.TimeoutMBX`` is thirty million seconds, so
    the response is infinite by construction and the first frame is a ``retry:`` line the courier
    discards. A read that blocked until something arrived would be a loop by another route
    (`@2lgh9zx2`), so the bound is the caller's and it is honoured.
    """
    alice, bob, _ = await members(pool, first, second)
    del alice

    began = time.monotonic()
    arrived = await Courier(lockbox=second).fetch(facet=bob, topic=MULTISIG, bound=1.0)
    spent = time.monotonic() - began

    assert arrived == ()
    assert spent < 6.0, "the bound is the caller's, and an unbounded read is a loop"


async def test_the_read_is_cut_off_at_a_byte_cap(first, second, pool):
    """C23. A deadline alone does not bound an answer, and this is a security control.

    A hostile or broken host can stream megabytes inside a generous deadline, so the cap is what
    stops one answer exhausting the reader. It cuts the read and returns what whole frames arrived,
    which is the same shape the deadline and the frame limit have — three bounds, one behaviour, no
    refusal to invent.
    """
    alice, bob, witnesses = await members(pool, first, second)
    proposal = alice.propose_group(members=[alice.aid, bob.aid], isith="2",
                                   witnesses=witnesses, toad=2)
    await Courier(lockbox=first).send(facet=alice, recipient=bob.aid, artifact=proposal)
    await settle(1.0)

    arrived = await Courier(lockbox=second).fetch(facet=bob, topic=MULTISIG, bound=3.0, cap=64)

    assert arrived == ()


async def test_an_encoded_mailbox_answer_delivers_nothing():
    """C23's cap counts bytes as they arrive; decoding would count bytes heti manufactured, so one
    small gzip could expand far past it inside a single chunk. heti asks for identity encoding and
    takes nothing from an answer that ignores the request (codex, 2026-09-26 health review)."""
    import gzip

    import httpx

    from heti.anchored.produce import courier

    answer = httpx.Response(200, headers={"Content-Encoding": "gzip"},
                            content=gzip.compress(b"x" * 65536))
    assert await courier._read(answer, bound=1.0, cap=64, limit=4) == b""


async def test_the_read_is_cut_off_at_a_frame_limit(first, second, pool):
    """C24. The third bound, over how many artifacts one call will hand back.

    A mailbox somebody has filled is bounded by this rather than by the caller's patience, and the
    count is visible in what comes back, so a caller that got its limit knows to ask again.
    """
    alice, bob, witnesses = await members(pool, first, second)
    hers = Courier(lockbox=first)
    for _ in range(2):
        proposal = alice.propose_group(members=[alice.aid, bob.aid], isith="2",
                                       witnesses=witnesses, toad=2)
        await hers.send(facet=alice, recipient=bob.aid, artifact=proposal)
    await settle(1.5)

    arrived = await Courier(lockbox=second).fetch(facet=bob, topic=MULTISIG, bound=3.0, limit=1)

    assert len(arrived) == 1


async def test_a_mailbox_that_does_not_answer_is_a_retryable_refusal(first, second, pool):
    """C25. A transport failure on the way in is the same fact as one on the way out.

    Distinct from `C11`, and the distinction is the point: a witness that answers with an empty
    mailbox has told the caller something true, and a witness that does not answer has told it
    nothing. Reporting the second as "nothing is waiting" is the fail-open shape heti refuses:
    a caller would read silence as "my peer has not acted yet" and wait on a ceremony nobody is
    blocking.
    """
    alice, bob, _ = await members(pool, first, second)
    del alice
    for aid in pool.aids:
        pool.set(aid, DROP)

    with pytest.raises(errors.BakoboError) as refusal:
        await Courier(lockbox=second).fetch(facet=bob, topic=MULTISIG, bound=2.0)

    assert refusal.value.code == errors.MAILBOX_UNANSWERED.code


# --- C27 to C30: the clock, which is the one fault an empty answer hides (@5s6ch03u) ---


_EPOCH = 1800000000.0
"""A whole second to reason from, so a unit test says what it means instead of sampling whatever
fraction of a second the clock happened to be at."""


def _naming(instant: float) -> str:
    """The HTTP date a host would send at ``instant`` — whole seconds, as RFC 9110 has it."""
    return format_datetime(datetime.datetime.fromtimestamp(instant, datetime.UTC), usegmt=True)


def _claiming(offset: float) -> str:
    """An HTTP date a host would send if its clock were ``offset`` seconds from this one."""
    return _naming(time.time() + offset)


def test_a_clock_that_is_right_is_never_accused_wherever_the_second_is_sampled():
    """C27. The check reports a floor, never an estimate, and that is what makes it safe to act on.

    An HTTP date names a whole second, so a correct clock stamping at any moment inside one reports
    the second's start — up to a full second earlier than the truth. Comparing instants would read
    that lost fraction as a fault, and would do it more often the later in the second the request
    fell. Comparing the interval the header *could* mean against the interval it *should* have named
    cannot: they always overlap when the clock is right. Swept across the second rather than sampled
    at one point in it, because sampling is what would let this pass by luck.
    """
    for tenth in range(10):
        began = _EPOCH + tenth / 10
        assert courier_module._skew(_naming(began), began, began + 0.05) == 0.0, \
            f"a correct clock sampled {tenth / 10}s into its second is still a correct clock"


def test_a_slow_answer_widens_the_bracket_and_a_wider_bracket_accuses_less():
    """C27b. Latency is the other thing that is not skew, and it moves the answer the safe way.

    The stamp is written somewhere inside the round trip, so a slower trip means less is known about
    when — and less knowledge must mean a smaller claim, never a larger one. A check that grew more
    confident as the network got worse would be measuring the network.
    """
    assert courier_module._skew(_naming(_EPOCH + 2), _EPOCH, _EPOCH + 0.05) > 0
    assert courier_module._skew(_naming(_EPOCH + 2), _EPOCH, _EPOCH + 5.0) == 0.0


def test_a_clock_that_cannot_be_read_is_never_called_skewed():
    """C28. Unreadable is not the same fact as wrong, and only one of them is a refusal.

    heti asserts what it can prove and nothing else, so a missing header, an unparseable one, and
    one that names no zone all mean *I did not learn the time* — which is no grounds to refuse
    anybody. Reading a zoneless stamp as local time would be the subtle version of the same error:
    it would manufacture a skew out of the reader's own offset from UTC.
    """
    assert courier_module._skew(None, _EPOCH, _EPOCH + 0.05) == 0.0
    assert courier_module._skew("not a date at all", _EPOCH, _EPOCH + 0.05) == 0.0
    assert courier_module._skew("Thu, 30 Apr 2015 19:37:17", _EPOCH, _EPOCH + 0.05) == 0.0


def test_skew_is_signed_and_is_the_gap_that_must_exist_rather_than_the_one_that_does():
    """C29. Which way a clock is wrong is the first thing a person diagnosing it wants — and the
    number beside it is deliberately the smaller of the two defensible ones.

    A host ten minutes fast is caught having to be at least ten minutes fast, less the bracket. A
    host ten minutes slow is caught at ten minutes less the second its stamp did not name. Both
    understate, which is the direction an accusation should err in.
    """
    ahead = courier_module._skew(_naming(_EPOCH + 600), _EPOCH, _EPOCH + 0.05)
    behind = courier_module._skew(_naming(_EPOCH - 600), _EPOCH, _EPOCH + 0.05)

    assert ahead == pytest.approx(599.95)
    assert behind == pytest.approx(-599.0)


async def test_an_empty_mailbox_from_a_clock_this_far_out_is_a_refusal(first, second, pool):
    """C30. **[D]** The whole point: exactly the outcome `C11` calls ordinary, when it is not.

    Under an enabled KRAM a receiver drops any message whose datetime falls outside its window, so a
    host whose clock is adrift has every query refused at the far end and reads an empty answer for
    ever — indistinguishable, without this, from a mailbox nobody has written to (tick 6tlv). heti
    cannot see the drop, and does not have to: it can see that the two clocks cannot both be right,
    which is the same fault one step earlier.
    """
    alice, bob, _ = await members(pool, first, second)
    del alice
    for aid in pool.aids:
        pool.set(aid, CANNED, body=b"", stamp=_claiming(600))

    with pytest.raises(errors.BakoboError) as refusal:
        await Courier(lockbox=second).fetch(facet=bob, topic=MULTISIG, bound=2.0)

    assert refusal.value.code == errors.CLOCK_SKEWED.code


async def test_a_read_that_returned_something_is_never_refused_for_the_clock(first, second, pool):
    """C31. The gate that keeps `C30` from breaking anything that works.

    A fetch that came back with artifacts demonstrably passed whatever the far end enforces, so
    there is nothing left to warn about and heti says nothing — however wrong the clock looks. The
    alternative, refusing on skew alone, would have heti break a working path on a hypothesis, since
    KRAM is off in every deployment heti has met. So the check is gated on the empty answer, and
    this is the test that says the gate is load-bearing rather than incidental.
    """
    alice, bob, witnesses = await members(pool, first, second)
    proposal = alice.propose_group(members=[alice.aid, bob.aid], isith="2",
                                   witnesses=witnesses, toad=2)
    body = bytes(proposal)[len(courier_module._genus()):]
    frame = b"id: 0\nevent: /" + MULTISIG.encode() + b"\ndata: " + body + b"\n\n"
    for aid in pool.aids:
        pool.set(aid, CANNED, body=frame, stamp=_claiming(600))

    arrived = await Courier(lockbox=second).fetch(facet=bob, topic=MULTISIG, bound=2.0)

    assert len(arrived) == 1
    assert arrived[0].artifact == proposal


# --- C26: the surface, which must name nothing of keripy's ---


def test_the_courier_names_nothing_of_keripy_or_hio_on_its_surface():
    """C26. `X2`'s rule, applied to the module this tranche adds.

    heti owns the lockbox and everything keripy inside it (`@3qsuwul8`), and a transport adapter is
    exactly where a ``Hab`` or a ``Doer`` would leak out if anything were going to.
    """
    assert produce.Courier is Courier
    assert "Courier" in produce.__all__
    assert "Delivery" in produce.__all__
    assert set(courier_module.__all__) >= {"CREDENTIAL", "Courier", "DELEGATE", "Delivery",
                                           "MULTISIG"}

    for topic in (MULTISIG, CREDENTIAL, DELEGATE):
        assert isinstance(topic, str) and not topic.startswith("/"), \
            "a sender writes a bare topic; only a reader's query carries the slash"
