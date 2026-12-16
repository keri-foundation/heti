# Keep keys outside the lockbox

<!-- runs: tests/docs/test_runnable_pages.py -->

By default a lockbox holds its identifiers' private keys, encrypted under its passcode. Some deployments cannot allow that: the keys must stay in a hardware security module, in a remote signing service, or with a person who approves each signature. For those, heti lets an identifier's keys live in an external signer. heti builds each event, asks the signer to sign it, checks the signature against the key it expects, and only then writes it. This guide shows the interface a signer implements and how to use one.

The code blocks are one script, in order, and the test suite runs it.

## The interface

A signer is any object with four `async` methods:

| Method | Returns |
|---|---|
| `incept()` | the first key, and a commitment to the next, as `SignerKeys` |
| `rotate(current=..., last=False)` | the new current key and next commitment, after moving on from the key named `current` |
| `keys()` | the current `SignerKeys`, or `None` before `incept` |
| `sign(data=...)` | a raw signature over `data` |

`SignerKeys` has two fields. `verkey` is the current public key in KERI's text encoding, and `next_digest` is the Blake3-256 digest of the next public key, or `None` once there will be no next key. Each identifier has exactly one key, Ed25519 or P-256.

`rotate` must check that its current key really is `current` before moving on, and raise if not. heti relies on that to avoid rotating twice when a call is retried.

heti's `SoftwareSigner` is a reference implementation that keeps its keys in memory, derived from a random salt. It is useful for tests and as a model for your own signer, and it protects nothing: anyone with the salt has the keys.

## Make an identifier with an external signer

```python
import asyncio
import tempfile

from heti.anchored.produce import Lockbox, SoftwareSigner, new_passcode, new_recovery_code
from heti.errors import BakoboError

home = tempfile.mkdtemp()
passcode = new_passcode()


async def main():
    box = Lockbox.create(path=f"{home}/hsm", passcode=passcode, recovery=new_recovery_code())
    signer = SoftwareSigner()
    facet = await box.mint(witnesses=[], toad=0, alias="hsm", signer=signer, signer_timeout=5)
    signature = await facet.sign_async(data=b"an order")
    print("signed with the signer's key:", facet.key_state.keys[0] == (await signer.keys()).verkey)
```

```text
signed with the signer's key: True
```

`mint(signer=...)` asks the signer for its keys and builds the identifier around them. There is no recovery code involved, because the next key is the signer's to keep, not the lockbox's. `signer_timeout` is how many seconds heti waits for each signature before giving up with `e.env.signer.timeout.r`. It has no default, because a signer that is a person may take minutes.

These identifiers have no witnesses only to keep the script short.

## Use the async verbs

heti waits for the signer without holding any lock, so other work in the lockbox continues while a signature is pending. That means every act that signs has to be awaitable. The verbs that were already `async` work unchanged: `rotate`, `abandon`, `anchor`, `issue`, `revoke`, `publish` and the registry verbs. The ones that are normally synchronous have async forms, `sign_async`, `grant_async`, `sign_response_async` and `exchange_async`, and the synchronous forms refuse:

```python
    try:
        facet.sign(data=b"an order")
    except BakoboError as refusal:
        print("the synchronous form:", refusal.code)
```

```text
the synchronous form: e.feature.unsupported.external-signer.f
```

A few acts have no async form yet, including `spurn`, offline admission and every [group](multisig.md) ceremony, so an identifier with an external signer cannot take part in those.

## After reopening the lockbox

The lockbox records which identifiers have external keys, but not how to reach their signers, because a signer is a live object. After reopening, attach each signer again before using its identifier:

```python
    aid = facet.aid
    salt = signer.salt
    box.close()

    box = Lockbox.open(path=f"{home}/hsm", passcode=passcode)
    try:
        await box.facet(aid=aid).sign_async(data=b"an order")
    except BakoboError as refusal:
        print("before attaching:", refusal.code)
    await box.attach_signer(aid=aid, signer=SoftwareSigner(salt=salt, index=0), timeout=5)
    await box.facet(aid=aid).sign_async(data=b"an order")
    print("after attaching: signed")
    box.close()


asyncio.run(main())
```

```text
before attaching: e.state.missing.signer.f
after attaching: signed
```

`attach_signer` checks that the signer's keys match the identifier's key history, or are one rotation ahead of it, which happens when the signer rotated and the lockbox did not get to record it. Anything else is refused with `e.state.conflict.signer.keys.f`. A `SoftwareSigner` is resumed from its salt and its position in the sequence of keys; your own signer will have its own way of being reconnected.

## When the signer fails

| Code | What happened |
|---|---|
| `e.env.signer.timeout.r` | The signer took longer than `signer_timeout`. Nothing was written; retry. |
| `e.env.signer.unavailable.r` | The signer raised an exception of its own. Nothing was written; retry. |
| `e.proof.signer.signature.f` | The signer returned a signature that does not verify under the key heti expected. |
| `e.state.conflict.kel.moved.r` | The identifier's history moved on while the signer was signing. Retry against the new state. |
| `e.state.missing.signer.f` | The lockbox was reopened and no signer is attached. |

A signer that raises a `BakoboError` of its own has its code passed through unchanged.

`HsmProfile` and `ThrottledSigner` wrap any signer with a latency and a rate limit, so that you can test how your application behaves against a slow device before you have one.
