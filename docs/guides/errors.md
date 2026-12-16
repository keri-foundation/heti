# Handle errors

<!-- runs: tests/docs/test_runnable_pages.py -->

Every failure heti reports on purpose is a `BakoboError` carrying a code, such as `e.proof.request.sig.f`. The code is what your program should branch on. The message is for people, and its wording can change between releases; the code cannot. This guide explains how codes are built, how to test one, and which ones mean you should try again.

The code blocks are one script, and the test suite runs it.

## Reading a code

A code is a list of dotted segments that grow more specific from left to right, and it always ends in `r` or `f`:

```
e . proof . request . sig . f
│   │       │         │     └ retryable (r) or final (f)
│   │       └─────────┴ what, more and more specifically
│   └ what kind of obstacle
└ e for an error
```

The second segment is the kind of obstacle, and it is the first thing to look at:

| Segment | The obstacle is |
|---|---|
| `input` | what you passed or were sent: missing, malformed or out of range |
| `proof` | material that failed verification: a signature, a digest, a receipt |
| `state` | the condition of the thing you acted on: in `conflict` with what you asked, `missing` something it needs, or `pending` something that has not happened yet |
| `feature` | a capability heti does not have, or deliberately does not offer |
| `env` | a system heti depends on, usually the network or a witness, that did not deliver |
| `id` | the identity of whoever is asking |
| `rule` | a norm heti enforces that is neither identity nor verification, such as a minimum set of signed HTTP components |
| `self` | heti itself: a full store, a corrupt file, or a bug |

The last segment is the disposition. `r` means trying again may succeed, typically after waiting or after supplying something more. `f` means repeating the same call will fail the same way.

## Catching one

```python
from heti.ephemeral import EphemeralKey, sign_request, verify_request
from heti.errors import BakoboError

key = EphemeralKey.generate()
headers = sign_request(key=key, method="GET", path="/orders")

try:
    verify_request(method="DELETE", path="/orders", headers=headers)
except BakoboError as caught:
    error = caught
    print("code:", error.code)
    print("retry it?", error.retryable)
    print("a proof failure?", error.is_a("e.proof"))
    print("any request-signature failure?", error.is_like("e.proof.request.**"))
    print("this exact one?", error.is_exactly("e.proof.request.sig.f"))
    print("message:", error.title)
```

```text
code: e.proof.request.sig.f
retry it? False
a proof failure? True
any request-signature failure? True
this exact one? True
message: The signature doesn't match the request under the signer's key, so I can't treat the request as authentic.
```

There are three ways to test a code, and the choice decides how your handler copes with codes added in later releases:

- `is_a("e.proof")` asks whether the code belongs to a class. It matches the class itself and everything beneath it, so a handler for `e.state.pending` keeps working when heti adds a new kind of pending. This is usually the test you want. It refuses a class ending in `r` or `f`, which can have nothing beneath it.
- `is_like(pattern)` matches a shape. `*` stands for exactly one segment and `**` for any number, including none. `e.**.r` is every retryable error and `e.proof.**.sig.f` is every signature failure.
- `is_exactly(code)` matches one code and nothing else. Use it when you mean one specific failure.

`error.retryable` is the same as testing whether the code ends in `r`.

## What else an error carries

```python
print("why:", error.detail)
print("what to do:", error.hint)
```

```text
why: The signature doesn't match the request under the signer's key, so I can't treat the request as authentic.
what to do: None
```

`detail` is the title with the particulars filled in, such as which identifier or which witness. `hint` is a suggested fix, and is `None` when, as here, heti has none to offer: nothing the sender of a forged request could do would help. `code_args` holds the particulars themselves, in a fixed order per code, and every string in it is capped at 1,024 characters, because a value that came off the network should not be able to make a log line unbounded.

The messages are written in the first person, as heti speaking, and are meant to be shown to the person whose action failed or written to a log. They are not meant to be parsed.

## The ones you will meet most

| Code | What to do |
|---|---|
| `e.state.pending.witness.r` | An event did not gather enough witness receipts in time. It still exists locally. Call `publish()` on the facet, or the same method again, once the witnesses answer; retrying finishes the pending event and never repeats the act; see [When a witness is down](lockbox-and-identifiers.md#when-a-witness-is-down). |
| `e.state.pending.agreement.r` | Too few sources agreed on an identifier's key state. Gather again, or ask more sources; see [What the threshold means](verify-rotating-identifiers.md#what-the-threshold-means). |
| `e.env.watcher.timeout.r` | No source answered at all. |
| `e.state.missing.kel.r` | heti has no key history for an identifier it needs, often a credential's issuer. Introduce it with `Lockbox.add_other`. |
| `e.state.missing.schema.f` | A credential names a schema this lockbox has not learned. Call `learn_schema` first. |
| `e.state.missing.recovery-code.f` | Creating, rotating or retiring an identifier needs the recovery code; see [Create a lockbox](lockbox-and-identifiers.md#create-a-lockbox). |
| `e.state.pending.approval.r` | A delegated identifier is waiting for its delegator's approval; see [Delegate an identifier](delegation.md). |
| `e.proof.request.sig.f` | A signed HTTP request does not verify against its signer's key. |
| `e.feature.unsupported.aid.trans.f` | An `heti.ephemeral` check was handed an identifier that can rotate. Use [heti.anchored](verify-rotating-identifiers.md) instead. |
| `e.state.conflict.acdc.revoked.f` | The credential has been revoked. |
| `e.self.resource.store.full.f` | A lockbox store is full. See [How large a lockbox may grow](lockbox-and-identifiers.md#how-large-a-lockbox-may-grow). |

The [error reference](../reference/errors.md) lists every code heti can raise, with its message and hint.

## What is not a `BakoboError`

A few mistakes are bugs in the calling code rather than conditions to handle, and raise Python's own exceptions instead: `TypeError` for a call that cannot be meant, such as `Lockbox.facet()` with neither `aid=` nor `alias=`, and `ValueError` for an argument that is wrong on its face, such as `is_a` given a class ending in `r`. Let those propagate and fix the call.
