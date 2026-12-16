# heti

[![CI](https://github.com/keri-foundation/heti/actions/workflows/ci.yml/badge.svg)](https://github.com/keri-foundation/heti/actions/workflows/ci.yml)

heti is a Python library for applications that sign things and check signatures and credentials from others, using KERI (Key Event Receipt Infrastructure) identifiers and ACDC (Authentic Chained Data Container) credentials. A KERI identifier is a string derived from a public key whose keys can later be replaced without the identifier changing; an ACDC is a credential that names its issuer by such an identifier. [How heti works](docs/how-heti-works.md) explains both. What a signature proves is control of an identifier's keys, not who is behind them: tying an identifier to a person or an organization is a step your application takes, and heti records it. It is built on [keripy](https://github.com/WebOfTrust/keripy), the reference implementation of those protocols, and turns keripy's primitives into a few calls each: make an identifier, rotate its keys, issue a credential, present it, verify it. Every verification either returns what it established or raises an error with a stable code saying what it could not.

heti runs inside your own process, and there is no agent server to deploy beside it. Signing HTTP requests with a bare key needs nothing else at all. Identifiers whose keys can rotate are normally backed by witnesses, services that keep copies of each identifier's key history, and learning of revoked credentials without being told needs a Registrar, a service heti does not include and that no public implementation provides yet.

```python
from heti.ephemeral import EphemeralKey, sign_request, verify_request

key = EphemeralKey.generate()
headers = sign_request(key=key, method="GET", path="/things")
verdict = verify_request(method="GET", path="/things", headers=headers)
assert verdict.aid == key.aid
```

That signature covers the method, the path and a timestamp, not the body or the query string, and heti does not reject an old or replayed request; [Sign and verify HTTP requests](docs/guides/http-signatures.md) shows how to cover a body and where freshness checks go. `verdict.aid` names the key that signed, and deciding which keys may do what is up to your application. `EphemeralKey.generate()` makes a key that lasts as long as the process. A service that should keep its identity across restarts stores a seed and uses `EphemeralKey.from_seed(seed)` instead, as [Sign and verify HTTP requests](docs/guides/http-signatures.md) shows.

heti is pre-release, and its interfaces may still change. It is published under the Apache-2.0 license.

## Start here

- [Install heti](docs/installing.md). It needs Python 3.14 or later.
- [The tutorial](docs/tutorial.md) follows one credential from issue to revocation between three parties, in one short script.
- [How heti works](docs/how-heti-works.md) explains the ideas: identifiers made from keys, key histories, witnesses, credentials, and what verifying one involves.
- [The guides](docs/README.md) cover each task in depth, and the [API reference](docs/reference/api.md) lists every public name.

If you would rather type than program, `heti` is a terminal program over the same library: see [Use the terminal](docs/terminal.md), or run `heti demo` to watch three people issue and check a credential in about five seconds.

The documentation is also published as a searchable site at https://keri-foundation.github.io/heti/.

## Contributing

[CONTRIBUTING.md](CONTRIBUTING.md) explains how to run the tests and propose a change, and [SECURITY.md](SECURITY.md) how to report a vulnerability. [Why heti is shaped this way](docs/design/rationale.md) explains the design.
