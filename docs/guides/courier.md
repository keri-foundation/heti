# Carry messages through witness mailboxes

<!-- runs: tests/docs/test_runnable_pages.py -->

Every ceremony between two parties in heti, such as forming a [group](multisig.md), approving a [delegation](delegation.md) or granting a [credential](credentials.md), produces bytes that one party must get to another. heti never moves them itself. You can carry them however your application already moves data: an HTTP API, a message queue, a file. If you have nothing better, the `Courier` carries them through your witnesses' mailboxes, which every keripy witness provides. This guide shows it carrying a group proposal there and back.

The code blocks are one script, in order, and the test suite runs it.

## Two parties who know each other

The courier sends to a recipient through the recipient's own witnesses, so each party must know the other's key history, which says who those witnesses are, and its lockbox must know their addresses.

```python
import asyncio
import tempfile

from heti.anchored.produce import MULTISIG, Courier, Lockbox, new_passcode, new_recovery_code
from heti.testing import TemporaryWitnesses


async def member(home, name, witnesses):
    box = Lockbox.create(path=f"{home}/{name}", passcode=new_passcode(),
                         recovery=new_recovery_code())
    known = [await box.learn_witness(oobi=oobi) for oobi in witnesses.oobis]
    return box, await box.mint(witnesses=known, toad=2, alias=name), known


async def collect(courier, facet, topic):
    """Fetch from the mailbox until something arrives. The courier itself never waits or retries."""
    for _ in range(20):
        if arrived := await courier.fetch(facet=facet, topic=topic, bound=1.0):
            return arrived
        await asyncio.sleep(0.25)
    raise TimeoutError("nothing arrived")


async def main():
    home = tempfile.mkdtemp()
    witnesses = await TemporaryWitnesses(count=2).start()
    alice_box, alice, known = await member(home, "alice", witnesses)
    bob_box, bob, _ = await member(home, "bob", witnesses)
    await alice_box.add_other(oobi=bob.oobis[0], alias="bob")
    await bob_box.add_other(oobi=alice.oobis[0], alias="alice")

    hers, his = Courier(lockbox=alice_box), Courier(lockbox=bob_box)
```

A `Courier` holds nothing but its lockbox. Making one contacts nobody, and it has no background activity to start or stop.

## Send, fetch, and send back

```python
    proposal = alice.propose_group(members=[alice.aid, bob.aid], isith=2,
                                   witnesses=known, toad=2)
    accepted_by = await hers.send(facet=alice, recipient=bob.aid, artifact=proposal)
    print("witnesses that took the proposal:", len(accepted_by))

    (delivery,) = await collect(his, bob, MULTISIG)
    print("what arrived is what was sent:", delivery.artifact == proposal)

    joined = bob.join_group(proposal=delivery.artifact)
    await his.send(facet=bob, recipient=alice.aid, artifact=joined)
    (reply,) = await collect(hers, alice, MULTISIG)

    ours = await alice.assemble_group(proposal=proposal, signatures=[reply.artifact], alias="pair")
    theirs = await bob.assemble_group(proposal=joined, signatures=[delivery.artifact], alias="pair")
    print("both have the group:", ours.group.aid == theirs.group.aid)

    alice_box.close()
    bob_box.close()
    await witnesses.stop()


asyncio.run(main())
```

```text
witnesses that took the proposal: 2
what arrived is what was sent: True
both have the group: True
```

`send` puts the artifact in the mailbox of every witness the recipient names, and returns the identifiers of the witnesses that accepted it. Acceptance means the witness has stored it, not that the recipient has read it. `facet` is the party sending, and must be the one that made the artifact.

`fetch` reads one witness's mailbox for one party and one topic: `MULTISIG` for group ceremonies, `DELEGATE` for delegation requests and approvals, and `CREDENTIAL` for grants, admits and refusals. It returns a tuple of `Delivery` values, each with the `artifact` bytes, the `topic` and an `index`. An empty tuple means nothing is waiting, which is normal. It reads for at most `bound` seconds, and also stops at `limit` messages or `cap` bytes.

## What the courier does not do

It does not judge what it carries. A delivery is trusted exactly as much as a file someone handed you: the courier checks that it is a message and nothing more. Hand the artifact to the verb that judges it (`review_group`, `join_group`, `assemble_group`, `approve`, `accept`, `admit`), which is what you would do with bytes that arrived any other way.

It keeps no position. `fetch(since=...)` starts reading at an index, and it is up to you to remember the `index` of the last delivery you handled if you do not want to see it again. Reading the same messages twice is safe, because every verb that consumes them can be repeated.

It does not retry or wait. Each call is one round trip, so a loop like `collect` above, or a scheduled job, is yours to write. When no mailbox answers, `send` and `fetch` raise `e.env.mailbox.timeout.r`.

It obeys the lockbox's egress policy, so a lockbox told not to connect to an address will not send there through the courier either. See [Deploy heti](deploying.md#limit-where-heti-connects).

## Where to go next

- [Share an identifier as a group](multisig.md) explains the ceremony the script carried.
- [Delegate an identifier](delegation.md) is the other ceremony the courier is often used for.
