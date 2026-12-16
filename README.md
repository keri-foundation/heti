# heti

[![CI](https://github.com/keri-foundation/heti/actions/workflows/ci.yml/badge.svg)](https://github.com/keri-foundation/heti/actions/workflows/ci.yml)

*keripy, made easy to use correctly: identifiers, credentials and signatures for a KERI/ACDC ecosystem, a few calls each.*

> **Status: pre-release.** heti is published under Apache-2.0. Interfaces may still change. It pins its keripy dependency to a commit of the public [`bakobo/keripy`](https://github.com/bakobo/keripy) fork, because a few changes heti relies on are still pending upstream: [WebOfTrust/keripy#1717](https://github.com/WebOfTrust/keripy/pull/1717) (verifying a v2 edge section against far nodes presented with it), [#1685](https://github.com/WebOfTrust/keripy/pull/1685) (witnesses serving declared metadata for discovery) and [#1716](https://github.com/WebOfTrust/keripy/pull/1716) (a member removed from a multisig group processing the rotation that removed it). The pin moves back to upstream keripy as they land. To contribute, see [`CONTRIBUTING.md`](CONTRIBUTING.md); to report a vulnerability, [`SECURITY.md`](SECURITY.md).

heti is a Python library on top of [keripy](https://github.com/WebOfTrust/keripy), the KERI reference implementation. keripy provides every KERI and ACDC primitive and leaves composing them to you: the scheduler that drives them, witness receipting, escrows, and the checks to make before trusting a credential. heti composes them, so that an application — a web service, an agent, a wallet, a tool — can **prove** things cryptographically and **verify** things others prove in a few calls, and every verification refuses, with a stable error code, whatever it cannot establish. It is a component, not a product, and a peer to keripy rather than part of any one application.

**Start here.** The [tutorial](docs/tutorial.md) takes one credential from issue to revocation between three parties in Python, and [concepts](docs/concepts.md) defines each KERI and ACDC term it uses. [Why heti](docs/why-heti.md) does the same work in raw keripy beside it, act by act, so you can see what heti saves and what it checks. The [guide](docs/guide.md) is the reference.

The seam is **evidentiary strength — ephemeral vs anchored** ([`docs/design.md`](docs/design.md) §3),
which gives heti two feature bundles rather than layers: **ephemeral** signatures (bare keys, the KERI
flavor of RFC 9421) and **anchored** identity (KEL/TEL), with the IPEX/PAP choreographies over both.
Both bundles ship today: the ephemeral one whole, and the anchored one through credentials —
lockboxes and facets, delegation, registry and direct issuance, registry revocation, `verify_acdc`,
signed unanchored ACDC verification with a separate challenge nonce seal check,
transferable HTTP request signing, signed unanchored ACDC issuance, and the
IPEX grant→admit→spurn subset ([`docs/anchored-api.md`](docs/anchored-api.md) §2.4–2.5).

There is also an **interactive surface**: `heti`, a terminal session over a lockbox, for the
times a person rather than a process needs to do this work. See [Using it](#using-it) below.

## From a fresh clone to passing tests

Requires [uv](https://docs.astral.sh/uv/) and Python 3.14+.

```sh
uv sync          # create the venv and install deps (dev, and the extras the suite needs)
uv run pytest    # run the suite with the 100% branch-coverage gate
```

## Using it

```python
from heti.ephemeral import EphemeralKey, sign_request, verify_request

key = EphemeralKey.generate()
headers = sign_request(key=key, method="POST", path="/things")
verdict = verify_request(method="POST", path="/things", headers=headers)
assert verdict.aid == key.aid
```

**→ [`docs/guide.md`](docs/guide.md)** is the consumer's guide: signing and verifying, the error
codes and how to branch on them, why transferable AIDs are refused, and the second dialect for parties
who speak plain RFC 9421.

### As a person, at a terminal

The library is the product; `heti` is the way a person drives it directly — creating identifiers
of their own, keeping contacts, and living the credential life. It ships with the library but its
dependencies do not, so ask for them:

```sh
uv pip install 'heti[tui]'   # as a package; in a checkout, `uv sync` above already did it
uv run heti                  # start a session; `help` lists what it knows
```

Everything it does is a call into the library, and nothing it does is only reachable through it —
an agent that never opens a terminal has the same powers. **→ [`docs/tui-design.md`](docs/tui-design.md)**
explains the design, including why identifiers are shown the way they are.

#### A witness to point at, for a first experiment

An identifier worth anything is witnessed, and `mint` refuses to designate a witness it has no
address for — so a first session has nothing to point at unless you are already running one.
`temp-witness` stands one up for you, inside the session:

```
heti> temp-witness
heti> witness <the address it printed>
heti> create ./my-lockbox
Your recovery code is <eight groups of four characters, printed once>.
Type the recovery code back: <the code just printed>
heti> mint --alias mine --witness <the identifier that printed> --toad 1
```

Write that code down and keep it apart from the lockbox and its backups; mint, rotate and abandon
need it. See [Your lockbox, its backup, and its recovery code](docs/guide.md#your-lockbox-its-backup-and-its-recovery-code).

The witnesses are keripy's own — real HTTP, real receipts, real escrow — and **they die when
the session ends**. It is not a deployment, and designating a witness is permanent: an
identifier minted against this one is bound for the rest of its life to something that will
not exist tomorrow. Use it to see how the pieces fit, not to make an identifier you mean to
keep. For that, run a witness that outlives the session and learn it with `witness <url>`.

A throwaway witness says so about itself, in a message it signs, and heti reads it: anything
minted against one gets COIA's `6` flag on its name — *this belongs to a test environment* —
without your having to remember `--test`. The same holds for a witness somebody else runs. A
witness can declare that it is laboratory infrastructure and nothing else, since there is no
`production` tag to claim, and an identifier inherits the marking from any witness in its set.
So `resolve` and `refresh` can tell you that *somebody else's* identifier is a test one. What a
lockbox has once seen a witness declare, it never unsees.

#### Naming your witnesses once, instead of on every line

Once you have witnesses you mean to keep, write them down and stop typing them. heti reads one
file, `~/.config/heti/config.toml` (or `$XDG_CONFIG_HOME/heti/config.toml`):

```toml
[witnesses]
oobis = [
  "http://witness.example:5642/oobi/BGKVzj4ve0VSd8z_AmvhLg4lqcC_9WYX90k03q-R_Ydo/controller",
  "http://witness.example:5643/oobi/BBilc4-L3tFUnfM_wJr4S4OJanAv_VmF_dJNN6vkf2Ha/controller",
]
toad = 2
```

`create` **copies that file into the new lockbox** and tells you it did. From then on the
lockbox's own copy is the only one consulted: `mint` with no witness flags designates that set
at that threshold, and editing the file above changes what your *next* lockbox starts with
rather than what an existing one mints under. Per command, `--witness` names a set outright and
`--toad` names a threshold; `--no-witnesses` mints deliberately without any, which stays
something you say rather than something you omit. A backup carries the copy, so a restored
lockbox mints under the set it was created with.

heti only ever reads this file — it never writes one — so a lockbox's copy is your own text,
comments and all. A lockbox created before you wrote it, or on a machine with no such file,
behaves exactly as it always did.

### Seeing it work, in about five seconds

```sh
uv run heti demo      # or `heti demo --home ./somewhere` to keep the lockboxes
```

Three people — alice, bob and carol — with a lockbox each, behind two real witnesses running in
the same process. They introduce themselves by resolving each other's addresses, and then a
credential is issued, granted, admitted, presented to a third party and checked. Every line in it
is a line you could type yourself; nothing reaches around the screens into the library.

That run is buffered and uncoloured, because it is also the end-to-end oracle CI compares against
a golden transcript. To *watch* it instead, add `--watch`: the lines arrive as they happen, in
colour if your terminal takes it, and the story pauses between acts so you can read one before the
next begins. Answer `q` at a pause to stop there. Add `--keep-witnesses` to a watched run and the
witnesses go on serving after the last act, so the lockboxes left behind at `--home` still have
somewhere to publish and can be experimented with.

It leaves the three lockboxes behind on purpose, so you can open one and look:
`heti`, then `open <home>/alice`.

The transcript it prints ships too, at
[`docs/demo-transcript.txt`](docs/demo-transcript.txt) — worth reading before installing
anything, and compared against a live run on every CI build so it cannot quietly go stale.

### Face to face, with no network

A holder can present a credential in person to a verifier that has no network. The verifier shows an engagement QR, and the holder answers with a sealed presentation, carried as an animated QR or over Bluetooth LE. The verifier decides from state it synced before going offline. `heti.offline` is the transport half, and `OwnFacet.admit_offline` is the admit. Drawing QR codes needs the `offline` extra and the BLE leg needs the `ble` extra (`uv pip install 'heti[offline,ble]'`). **→ [`docs/offline-presentation.md`](docs/offline-presentation.md)** gives the wire formats and what the verifier must hold before it goes offline.

## Design

- [`this.i`](this.i) — the intent tree (**source of truth**; read it before making design decisions).
- [`docs/design.md`](docs/design.md) — the derived design narrative and the open questions.
- [`docs/anchored-api.md`](docs/anchored-api.md) — the anchored bundle's contract, as designed.
- [`AGENTS.md`](AGENTS.md) — the authoritative operating contract for this repo.

*Name: **heti** — coined 2026-07-24 (imbu family).*
