# heti

[![CI](https://github.com/keri-foundation/heti/actions/workflows/ci.yml/badge.svg)](https://github.com/keri-foundation/heti/actions/workflows/ci.yml)

heti is a Python library for applications that need to prove who they are and check what others claim, using KERI identifiers and ACDC credentials. It is built on [keripy](https://github.com/WebOfTrust/keripy), the reference implementation of those protocols, and turns keripy's primitives into a few calls each: make an identifier, rotate its keys, issue a credential, present it, verify it. Every verification either returns what it established or raises an error with a stable code saying what it could not.

heti runs inside your own process. There is no server to deploy beside it, apart from the witnesses that every KERI identifier relies on.

```python
from heti.ephemeral import EphemeralKey, sign_request, verify_request

key = EphemeralKey.generate()
headers = sign_request(key=key, method="POST", path="/things")
verdict = verify_request(method="POST", path="/things", headers=headers)
assert verdict.aid == key.aid
```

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
