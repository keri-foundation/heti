# Sign and verify HTTP requests

<!-- runs: tests/docs/test_runnable_pages.py -->

This guide shows how one service signs an HTTP request and another checks it, with a bare key and no identifier history. When you have finished it you will know what such a signature proves, how to make it cover a request body, what you still have to check yourself, and how to verify requests from parties that use plain [RFC 9421](https://www.rfc-editor.org/rfc/rfc9421) rather than KERI.

A bare key is the lightest proof heti offers. The verifier learns which key signed, and that the signature is good now. It does not learn who holds the key, and it cannot tell whether the key was stolen last week, because a bare key has no history in which a theft or a replacement could be recorded. When that matters, sign with an identifier whose keys can change instead: [How heti works](../how-heti-works.md#two-strengths-of-proof) explains the difference, and [Verify a signature from an identifier that rotates](verify-rotating-identifiers.md) shows the other path.

The code blocks on this page are one script, in order. The test suite runs them and checks that they print what is shown here.

## Make a key

```python
import base64
import hashlib
import secrets
from datetime import datetime, timedelta, timezone

from heti.ephemeral import (DEFAULT_FIELDS, EphemeralKey, VanillaRfc9421Dialect, sign_request,
                            verify_request)
from heti.errors import BakoboError

seed = secrets.token_bytes(32)
key = EphemeralKey.from_seed(seed)
print("the key's identifier starts with", key.aid[0])
```

```text
the key's identifier starts with B
```

An `EphemeralKey` is an Ed25519 key pair. Its `aid` is a string that encodes the public key; the `B` at the front says it is a key that can never change. heti calls this a non-transferable [identifier](../concepts.md#identifier-aid).

The 32-byte seed is the private key. Keep it in your service's secret store and call `EphemeralKey.from_seed(seed)` at startup, and the service signs with the same identifier every time. `EphemeralKey.generate()` makes a fresh key without showing you its seed, which suits a test or a key you will never need again.

## Sign a request

```python
headers = sign_request(key=key, method="GET", path="/orders/17")
print(sorted(headers))
```

```text
['Signature', 'Signature-Input', 'Signify-Resource', 'Signify-Timestamp']
```

Send those four headers with the request. `Signify-Resource` names the signer, `Signify-Timestamp` is when the signer says it signed, and the other two carry the signature in the form RFC 9421 defines. This is the same convention [KERIA](https://github.com/WebOfTrust/keria) and [signify-ts](https://github.com/WebOfTrust/signify-ts) use, so either of them can verify a request heti signed, and heti can verify theirs.

The signature covers the method, the path, the signer and the timestamp. It does not cover the query string, the host or the body. A verifier that receives this request knows that this key asked to `GET /orders/17`, and nothing about any other part of the request.

## Verify it

```python
verdict = verify_request(method="GET", path="/orders/17", headers=headers)
print("signed by the same key:", verdict.aid == key.aid)
print("covering:", verdict.covered)
```

```text
signed by the same key: True
covering: ('signify-resource', '@method', '@path', 'signify-timestamp')
```

Getting a verdict back means the signature is good. When it is not, `verify_request` raises; it never returns a verdict that says no. That is true of every check heti makes, and [Handle errors](errors.md) explains how to tell the failures apart.

`verdict.aid` identifies the key that signed, and `verdict.covered` lists what the signature covers, in the order the signer chose. An `aid` names a key, not a party, so the usual pattern is an allowlist: when a client is set up, your service records its `aid` against the account it belongs to, and on each request it looks `verdict.aid` up there. Nothing in the verdict says the signer may place orders. Deciding that is your application's job, and so is deciding what to do about a valid signature over the wrong request:

```python
try:
    verify_request(method="DELETE", path="/orders/17", headers=headers)
except BakoboError as refusal:
    print("a DELETE with the GET's signature:", refusal.code)
```

```text
a DELETE with the GET's signature: e.proof.request.sig.f
```

## Cover the body

A signature that does not cover the body lets anyone who sees the request replace the body. To cover it, compute a digest of the body as [RFC 9530](https://www.rfc-editor.org/rfc/rfc9530) describes, send it in a `Content-Digest` header, and ask `sign_request` to cover that header as well as the defaults:

```python
body = b'{"item": "teapot", "quantity": 2}'


def content_digest(body: bytes) -> str:
    return "sha-256=:" + base64.b64encode(hashlib.sha256(body).digest()).decode() + ":"


sent = {"Content-Digest": content_digest(body)}
headers = sign_request(key=key, method="POST", path="/orders", headers=sent,
                       fields=[*DEFAULT_FIELDS, "Content-Digest"])
headers |= sent
```

The receiver then has two things to check, and heti does only the first. `verify_request` proves the signature covers the `Content-Digest` header. It does not read the body, so your code compares the digest with the body it actually received:

```python
def receive(method, path, headers, body):
    verdict = verify_request(method=method, path=path, headers=headers)
    if "content-digest" not in verdict.covered:
        raise ValueError("this endpoint takes only signed bodies")
    if headers["Content-Digest"] != content_digest(body):
        raise ValueError("the body is not the one that was signed")
    return verdict.aid


print("the signed body:", receive("POST", "/orders", headers, body) == key.aid)
try:
    receive("POST", "/orders", headers, b'{"item": "teapot", "quantity": 200}')
except ValueError as refusal:
    print("a different body:", refusal)
```

```text
the signed body: True
a different body: the body is not the one that was signed
```

Comparing the header string works when the receiver uses the same digest algorithm as the sender. A receiver that accepts several algorithms parses the header and computes whichever one it names.

## Check freshness yourself

The signature covers `Signify-Timestamp`, but the signer chose that value, and heti does not compare it with any clock. The verdict leaves it out for the same reason: returning it would suggest heti had checked it. A request recorded today verifies just as well next month.

If your service must refuse old or repeated requests, read the timestamp from the headers and apply your own window:

```python
def fresh(headers, *, window=timedelta(minutes=5)):
    signed_at = datetime.fromisoformat(headers["Signify-Timestamp"])
    return abs(datetime.now(timezone.utc) - signed_at) <= window


print("signed just now:", fresh(headers))
old = sign_request(key=key, method="GET", path="/orders/17",
                   timestamp="2026-01-01T00:00:00.000000+00:00")
print("signed in January, and the signature still verifies:",
      verify_request(method="GET", path="/orders/17", headers=old).aid == key.aid)
print("but it is not fresh:", fresh(old))
```

```text
signed just now: True
signed in January, and the signature still verifies: True
but it is not fresh: False
```

A window narrows replay without removing it. To refuse a repeat inside the window, remember the signatures you have accepted until they age out.

## Verify requests signed with plain RFC 9421

Parties that do not use KERI can still sign requests with any RFC 9421 library and an Ed25519 key. `VanillaRfc9421Dialect` verifies those, and presents the signer the same way: as a non-transferable identifier made from its public key.

Here it checks the Ed25519 example request from RFC 9421 itself, [Appendix B.2.6](https://www.rfc-editor.org/rfc/rfc9421#appendix-B.2.6), with the public key the RFC publishes in [Appendix B.1.4](https://www.rfc-editor.org/rfc/rfc9421#appendix-B.1.4):

```python
rfc_key = base64.b64decode("JrQLj5P/89iXES9+vFgrIy29clF9CC/oPPsw3c5D0bs=")
rfc_request = {
    "Host": "example.com",
    "Date": "Tue, 20 Apr 2021 02:07:55 GMT",
    "Content-Type": "application/json",
    "Content-Length": "18",
    "Signature-Input": 'sig-b26=("date" "@method" "@path" "@authority" "content-type" '
                       '"content-length");created=1618884473;keyid="test-key-ed25519"',
    "Signature": "sig-b26=:wqcAqbmYJ2ji2glfAMaRy4gruYYnx2nEFN2HN6jrnDnQCK1u02Gb04v9EDgwUPiu4A0w6"
                 "vuQv5lIp5WPpBKRCw==:",
}
vanilla = VanillaRfc9421Dialect()
request = dict(method="POST", path="/foo?param=Value&Pet=dog", headers=rfc_request,
               body=b'{"hello": "world"}', expected_key=rfc_key,
               max_age=None, authorities={"example.com"})
try:
    vanilla.verify(**request)
except BakoboError as refusal:
    print("the RFC's example, as heti first sees it:", refusal.code)
```

```text
the RFC's example, as heti first sees it: e.rule.coverage.f
```

The signature is valid, and heti refuses it anyway. The request has a query string, `?param=Value&Pet=dog`, and the signature does not cover it, so anyone between the two parties could change the query and the signature would still verify. By default this dialect requires a signature to cover the method, the path, the authority and, when the request has one, the query.

If you have to accept such requests from a peer you cannot change, pass `minimum`. A list of components raises the floor, but cannot drop `@method`, `@path` or `@query` from it; `None` removes the floor altogether, and then checking what the signature covers is up to you:

```python
verdict = vanilla.verify(**request, minimum=None)
assert "@query" not in verdict.covered
print("the RFC's signer, seen through heti:", verdict.aid)
print("covering:", verdict.covered)
```

```text
the RFC's signer, seen through heti: BCa0C4-T__PYlxEvfrxYKyMtvXJRfQgv6Dz7MN3OQ9G7
covering: ('date', '@method', '@path', '@authority', 'content-type', 'content-length')
```

This dialect checks more than the KERI one, and asks you two questions in return:

- `max_age` is how many seconds old a signature may be, judged by the `created` time the signer put in it. Pass `None` only when you mean to accept any age, as this example must for a request signed in 2021. A signer's own `expires`, if it gave one, is enforced either way.
- `authorities` is the set of host names your service answers to. A signature that covers a different `@authority` is refused, so a request signed for one service cannot be replayed to another. Pass `None` to skip the check.

Neither has a default, because only your service knows the answer.

Pass `path` exactly as the request carried it, query string included, because a signature can cover the query. Pass `body` whenever the request has one: if the signature covers `Content-Digest`, this dialect recomputes the digest over the body you pass and refuses a mismatch, and refuses a missing body too.

The verifying key comes from one of two places. If the signer's `keyid` is its raw public key in base64url, heti reads the key from there. Otherwise pass the key you already have for that signer as `expected_key`, 32 bytes, as this example does, and it takes precedence. heti does not look keys up in a JWKS directory, because that needs a network fetch, and nothing in `heti.ephemeral` touches the network.

The identifier you get back names a key, not a party. If you need to know who is behind it, that is a question for identifiers with a history: see [How heti works](../how-heti-works.md#two-strengths-of-proof).

## Where to go next

- [Verify a signature from an identifier that rotates](verify-rotating-identifiers.md) is the same job for identifiers whose keys can change.
- [Handle errors](errors.md) lists what each refusal means.
- The [API reference](../reference/api.md#hetiephemeral) has every argument of `sign_request`, `verify_request` and the two dialects.
