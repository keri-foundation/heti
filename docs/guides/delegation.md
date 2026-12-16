# Delegate an identifier

<!-- runs: tests/docs/test_runnable_pages.py -->

A delegated identifier is one whose key events count only when another identifier, its delegator, approves them. An organization uses delegation to give a department or a device an identifier of its own while keeping the power to approve, and so to control, every change to that identifier's keys. This guide sets up a delegation between two lockboxes, shows what each side sends the other, and covers what changes once the delegated identifier exists.

The code blocks are one script, in order, and the test suite runs it.

## Two parties

The organization's lockbox holds the delegator, and the department's lockbox will hold the delegated identifier. They share witnesses here only to keep the script short.

```python
import asyncio
import tempfile

from heti.anchored.produce import Lockbox, new_passcode, new_recovery_code
from heti.errors import BakoboError
from heti.testing import TemporaryWitnesses


async def lockbox(home, name, witnesses):
    box = Lockbox.create(path=f"{home}/{name}", passcode=new_passcode(),
                         recovery=new_recovery_code())
    return box, [await box.learn_witness(oobi=oobi) for oobi in witnesses.oobis]


async def main():
    home = tempfile.mkdtemp()
    witnesses = await TemporaryWitnesses(count=2).start()
    org_box, org_witnesses = await lockbox(home, "org", witnesses)
    dept_box, dept_witnesses = await lockbox(home, "dept", witnesses)

    org = await org_box.mint(witnesses=org_witnesses, toad=2, alias="org")
```

## Ask for the delegation

The department mints its identifier with `delegator=`, naming the organization's identifier. That is the only thing it needs to know about the organization in advance.

```python
    dept = await dept_box.mint(witnesses=dept_witnesses, toad=2, alias="dept",
                               delegator=org.aid)
    print("approved yet:", dept.approved)
    try:
        dept.sign(data=b"an order")
    except BakoboError as refusal:
        print("signing before approval:", refusal.code)
```

```text
approved yet: False
signing before approval: e.state.pending.approval.r
```

`mint` returns a facet that exists in the department's lockbox and is not yet valid anywhere else. No verifier will accept its first event until the organization approves it, so heti refuses to let it sign, rotate or anchor anything until then. The refusal ends in `r` because it clears once the approval arrives.

## Approve it, and accept the approval

Approval is two messages, both plain bytes, which your application carries between the two parties however it likes:

```python
    request = dept.approval_request()
    approval = await org.approve(request=request)
    await dept.accept(approval=approval)
    print("approved now:", dept.approved)
    print("its delegator:", dept.key_state.delegator == org.aid)
    signature = dept.sign(data=b"an order")
```

```text
approved now: True
its delegator: True
```

`approval_request()` is the department's key history, which is what the organization must see to approve it. `approve` checks the request, anchors a seal of the department's event in the organization's own key history, and returns the organization's history, which carries that seal. `accept` finds the seal and records it, then finishes publishing the department's identifier to its witnesses.

`approve` treats its input as the request it is approving, so it should arrive by a channel the organization trusts. An attacker who can feed the organization requests can get anything approved that the organization's code passes to `approve`.

If the delegator and the delegated identifier live in the same lockbox, which heti supports, the same three calls apply and nothing needs carrying.

## Every rotation needs approval again

Every later change to the delegated identifier's keys needs the same round trip. Interaction events, which anchor things such as credentials but do not change keys, do not:

```python
    await dept.rotate()
    print("after rotating, approved:", dept.approved)
    await dept.accept(approval=await org.approve(request=dept.approval_request()))
    print("after the second approval:", dept.approved)

    org_box.close()
    dept_box.close()
    await witnesses.stop()


asyncio.run(main())
```

```text
after rotating, approved: False
after the second approval: True
```

This is the delegator's power. A delegated identifier whose keys are stolen cannot be rotated away from its owner without the delegator's approval, and the delegator can refuse. The other side of that power is that the delegated identifier depends on its delegator: if the delegator is lost, no further rotation can ever be approved.

`pending()` shows a delegation that is waiting, as a row whose `act` is `"delegation-approval"`. Its `waiting_on_me` is true only in the lockbox that holds the delegator's keys, because only that lockbox can do anything about it.

## Refusing delegation

An identifier minted with `do_not_delegate=True` says in its first event that it will never delegate. A department can still build a request naming it, but `accept` refuses with `e.state.conflict.delegation-forbidden.f`, and so will any verifier. Both delegation and this refusal are fixed when an identifier is created: an identifier minted without `delegator=` can never acquire one.

## Errors you may meet

| Code | What it means |
|---|---|
| `e.state.pending.approval.r` | The facet's latest event has not been approved yet. |
| `e.state.conflict.delegator.f` | `approve` was handed a request that names a different delegator. |
| `e.input.format.request.f` | `approve` was handed something that is not a request, or a history with nothing awaiting approval. |
| `e.state.pending.witness.r` | `approve` refuses a request whose event has not reached its own witness threshold yet; publish it first. |
| `e.state.conflict.witness-change.f` | `approve` refuses a rotation that would replace too many of the delegated identifier's witnesses at once to be safe. |
| `e.state.conflict.not-delegated.f` | `approval_request` or `accept` on a facet that has no delegator. |

## Verifying a delegated identifier's signatures

A verifier needs the delegator's key history as well as the delegated identifier's, because the approvals live in the delegator's. heti fetches both. See [Verify a signature from an identifier that rotates](verify-rotating-identifiers.md#signatures-from-delegated-identifiers).

## Where to go next

- [Groups](multisig.md) are identifiers controlled by several parties together, and a group can be delegated too.
- [Moving messages with the courier](courier.md) can carry the request and the approval through the witnesses' mailboxes.
