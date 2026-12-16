# Share an identifier as a group

<!-- runs: tests/docs/test_runnable_pages.py -->

A group identifier, often called a multisig identifier, is controlled by several parties together. Each member signs with its own identifier, and the group acts only when enough members sign: two of three, say, or all of two. Organizations use groups so that no single person, device or office can sign for the organization alone. This guide forms a group of two, signs with it, issues a credential from it, and explains how a group's keys change.

The code blocks are one script, in order, and the test suite runs it.

## Two members

Alice and Bob each have a lockbox and an identifier of their own. A group is built from its members' current keys, so the member proposing the group must know every other member's key history, and here they introduce themselves to each other.

```python
import asyncio
import json
import tempfile

from heti.anchored.consume import WitnessWatcher, gather, saidify, verify
from heti.anchored.produce import ISSUED, Lockbox, new_passcode, new_recovery_code
from heti.testing import TemporaryWitnesses


async def member(home, name, witnesses):
    box = Lockbox.create(path=f"{home}/{name}", passcode=new_passcode(),
                         recovery=new_recovery_code())
    known = [await box.learn_witness(oobi=oobi) for oobi in witnesses.oobis]
    return box, await box.mint(witnesses=known, toad=2, alias=name), known


async def main():
    home = tempfile.mkdtemp()
    witnesses = await TemporaryWitnesses(count=2).start()
    alice_box, alice, known = await member(home, "alice", witnesses)
    bob_box, bob, _ = await member(home, "bob", witnesses)
    await alice_box.add_other(oobi=bob.oobis[0], alias="bob")
    await bob_box.add_other(oobi=alice.oobis[0], alias="alice")
```

## Propose, review, join and assemble

Forming a group is a ceremony of three steps, each producing bytes your application carries between the members.

```python
    proposal = alice.propose_group(members=[alice.aid, bob.aid], isith=2,
                                   witnesses=known, toad=2)
    review = bob.review_group(proposal=proposal)
    joined = bob.join_group(proposal=proposal)

    ours = await alice.assemble_group(proposal=proposal, signatures=[joined], alias="pair")
    theirs = await bob.assemble_group(proposal=joined, signatures=[proposal], alias="pair")
    group = ours.group
    print("the group is complete:", group.complete)
    print("both members see the same group:", theirs.group.aid == group.aid)
    print("its members:", len(group.members))
```

```text
the group is complete: True
both members see the same group: True
its members: 2
```

`propose_group` describes the group: who its members are, the signing threshold `isith` (here both of two), and its witnesses and witness threshold. `members` must include the proposer. The proposal is signed by the proposer.

`review_group` reads a proposal without changing anything, so a member can show a person what they are being asked to join before they join it. `join_group` returns the proposal again, now carrying the joiner's signature.

Every member then assembles the group from its own signed copy and the copies of the others. Assembly with too few signatures does not fail: it returns a group whose `complete` is `False`, and assembling again with more signatures finishes it. Each member should assemble, because each member's lockbox keeps its own record of the group's history, and a member that skips a step finds its later acts refused for building on a step it never saw.

`assemble_group` returns a `Membership`: this member's handle on the group, through which it signs, proposes and joins as a member. `membership.group` is the group's identifier as a facet, with its key state and its list of members.

The threshold can be a count, as here, or a list of fractional weights, one per member, for groups where some members count for more than others.

## Sign as a group

Each member signs with its own key, and the signatures together satisfy the group's threshold. Neither member's signature alone is the group's:

```python
    message = b"pay 10 to carol"
    signatures = [ours.sign(data=message), theirs.sign(data=message)]
    watchers = [WitnessWatcher(aid=aid, url=witnesses.urls[aid]) for aid in witnesses.aids]
    evidence = await gather(aid=group.aid, watchers=watchers)
    verdict = verify(aid=group.aid, data=message, signature=signatures, evidence=evidence)
    print("verified as the group:", verdict.aid == group.aid)
```

```text
verified as the group: True
```

A verifier checks group signatures exactly as it checks a single identifier's ([Verify a signature from an identifier that rotates](verify-rotating-identifiers.md)), passing the list of signatures, and the check passes only when the group's own threshold is met.

## Issue a credential as a group

Issuing, revoking and granting follow the same propose, join and assemble pattern, through the `Membership`. Every member learns the schema first, because every member checks the credential before signing for it:

```python
    with open("docs/examples/schemas/membership.json", encoding="utf-8") as file:
        raw = json.dumps(saidify(json.load(file), label="$id")).encode()
    schema = alice_box.learn_schema(raw=raw)
    bob_box.learn_schema(raw=raw)

    proposal = ours.propose_issuance(
        schema=schema, issuee=bob.aid,
        attributes={"dt": "2026-10-09T12:00:00+00:00", "memberName": "Bob", "role": "treasurer"},
    )
    joined = theirs.join(proposal=proposal)
    issued = await ours.assemble(proposal=proposal, signatures=[joined])
    await theirs.assemble(proposal=joined, signatures=[proposal])
    print("the group issued it:", len(ours.credentials(role=ISSUED)) == 1)

    alice_box.close()
    bob_box.close()
    await witnesses.stop()


asyncio.run(main())
```

```text
the group issued it: True
```

`propose_revocation(said=...)` and `propose_grant(recipient=..., said=...)` work the same way. A grant assembled this way returns a `JointGrant`, whose `grant` bytes go to the recipient. A recipient that receives a grant signed by too few members holds it until the other members' copies arrive, rather than refusing it.

A group cannot issue a credential without a registry (`issue_direct`) or a signed but unanchored one (`issue_signed`), and group issuance takes `attributes` only.

## Change a group's keys

A group's keys are its members' keys, so a group rotates only after its members have rotated their own identifiers, and every member has refreshed its view of the others with `refresh()`. Then one member proposes the rotation, and the others join and assemble it as before:

```py
await alice.rotate(); await bob.rotate()
await alice_box.facet(aid=bob.aid).refresh(); await bob_box.facet(aid=alice.aid).refresh()
proposal = ours.propose_rotation()                 # silence on any argument means "as before"
joined = theirs.join(proposal=proposal)
await ours.assemble(proposal=proposal, signatures=[joined])
await theirs.assemble(proposal=joined, signatures=[proposal])
```

This snippet is not part of the script. heti refuses a rotation proposed before every member has rotated, with `e.state.pending.member-keys.r`, because keripy would otherwise leave the rotation waiting forever.

`propose_rotation` can also change the group. `members=` names a new roster, `isith=` and `nsith=` new thresholds, and `cuts=` and `adds=` change the witnesses. A member leaving cooperatively is named in `departing=` rather than simply dropped from `members`, and the thresholds must then be weighted. Dropping a member the threshold cannot spare is refused with `e.state.conflict.ejection.f`.

## Notes

- A member whose keys are held by an [external signer](external-signers.md) cannot take part in group ceremonies yet; they raise `e.feature.unsupported.external-signer.f`.
- A group can be delegated: pass `delegator=` to `propose_group`, and approve it as in [Delegate an identifier](delegation.md).
- `pending()` lists group events still waiting for signatures, as rows whose `act` starts with `multisig-`.
- If a member rotates after a proposal is made and before it joins, joining raises `e.state.conflict.member.moved.f`, and the proposal must be made again.
- [Moving messages with the courier](courier.md) can carry proposals and signatures through the witnesses' mailboxes, under the topic `MULTISIG`.

## Where to go next

- The [API reference](../reference/api.md#membership) lists every argument of the group verbs.
- [Handle errors](errors.md) explains the codes above.
