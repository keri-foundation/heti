# Install heti

heti needs Python 3.14 or later. It is not on PyPI yet, so install it from GitHub, pinned to a commit or a tag so that your build does not change under you:

```sh
pip install "heti @ git+https://github.com/keri-foundation/heti@sedi-summit-2026-11"
```

`sedi-summit-2026-11` is the most recent tag. Replace it with a commit hash to pin to something newer. heti is pre-release, and its interfaces may still change between commits.

## Optional parts

The base install is the library alone. Three extras add more:

| Extra | Adds |
|---|---|
| `tui` | the `heti` terminal program, described in [Use the terminal](terminal.md) |
| `offline` | QR code rendering for [offline presentation](guides/offline-presentation.md) |
| `ble` | the Bluetooth Low Energy transport for offline presentation |

Ask for them in the usual way: `pip install "heti[tui] @ git+https://github.com/keri-foundation/heti@sedi-summit-2026-11"`.

## Check that it works

```python
from heti.ephemeral import EphemeralKey, sign_request, verify_request

key = EphemeralKey.generate()
headers = sign_request(key=key, method="POST", path="/things")
verdict = verify_request(method="POST", path="/things", headers=headers)
assert verdict.aid == key.aid
print("heti works")
```

If that prints `heti works`, the install is complete. [Sign and verify HTTP requests](guides/http-signatures.md) explains what it did.

## Which keripy heti uses

heti is built on [keripy](https://github.com/WebOfTrust/keripy), the reference implementation of KERI, and installs it for you. For now it installs a fork, [bakobo/keripy](https://github.com/bakobo/keripy), pinned to one commit. heti was first developed under Bakobo, which publishes that fork and also [bakobo/errors](https://github.com/bakobo/errors), the small error library heti installs and the reason heti's error type is called `BakoboError`. heti uses the fork because it relies on a few changes that are still under review upstream: [verifying a credential's links against the credentials presented with it](https://github.com/WebOfTrust/keripy/pull/1717), [witnesses serving metadata about themselves](https://github.com/WebOfTrust/keripy/pull/1685), and [a member removed from a group processing the rotation that removed it](https://github.com/WebOfTrust/keripy/pull/1716). heti will move back to upstream keripy as they are merged.

If your application also depends on keripy directly, it gets the same fork, because Python can install only one copy. Importing heti also adjusts five keripy functions in place, so keripy code running in the same process as heti behaves as heti needs it to; [Why heti is shaped this way](design/rationale.md) explains why.

## Working on heti itself

To run the tests or change heti, clone it and use [uv](https://docs.astral.sh/uv/):

```sh
git clone https://github.com/keri-foundation/heti
cd heti
uv sync          # create a virtual environment with every dependency and extra the tests need
uv run pytest    # run the test suite
```

The guides that run code are scripts the test suite executes, and several read files from the repository, such as the example credential schema, so they are easiest to follow from a clone. [CONTRIBUTING.md](https://github.com/keri-foundation/heti/blob/main/CONTRIBUTING.md) covers the rest.
