# heti

[![CI](https://github.com/bakobo/heti/actions/workflows/ci.yml/badge.svg)](https://github.com/bakobo/heti/actions/workflows/ci.yml)

*A component for participating in a KERI/ACDC verifiable ecosystem — prove and verify.*

A component — **not a product** — that lets Bakobo processes (imbu, web apps, stewards,
cesrview, …) **prove** things cryptographically and **verify** things others prove, ergonomically, on
top of keripy. It is the substrate below imbu's intent-boundary layer, designed as its own OSS library
(peer to keripy).

The seam is **evidentiary strength — ephemeral vs anchored** (see [`docs/design.md`](docs/design.md) §3): L0 is
ephemeral signatures (bare keys, the KERI flavor of RFC 9421); above it sits anchored identity (KEL/TEL)
and the IPEX/PAP choreographies.

## From a fresh clone to passing tests

Requires [uv](https://docs.astral.sh/uv/).

```sh
uv sync          # create the venv and install deps (incl. dev)
uv run pytest    # run the suite with the 100% branch-coverage gate
```

## Using L0 (ephemeral prove & verify over HTTP)

L0 is the "easy floor": a bare Ed25519 key rendered as a non-transferable AID, applied to an HTTP
request in the KERI flavor of RFC 9421 (the convention keria and signify-ts run). It answers only
*"does this verify right now?"* — no key history, no temporal reasoning.

```python
from heti.l0 import EphemeralKey, sign_request, verify_request

key = EphemeralKey.generate()                       # a bare Ed25519 key == a non-transferable AID
headers = sign_request(key=key, method="POST", path="/things")
#   → {"Signify-Resource", "Signify-Timestamp", "Signature-Input", "Signature"} — send these

result = verify_request(method="POST", path="/things", headers=headers)
#   raises a typed heti.l0.errors.HetiL0Error on any failure (all permanent); otherwise:
assert result.aid == key.aid
```

Verify accepts only **non-transferable** AIDs — a transferable AID needs its key history, which is
anchored (L1) territory, and raises `heti.l0.errors.TransferableAid`.

A second dialect verifies parties that speak **standard RFC 9421 + Ed25519** but not the KERI flavor,
and presents them through the same KERI lens:

```python
from heti.l0 import VanillaRfc9421Dialect

result = VanillaRfc9421Dialect().verify(method="POST", path="/foo", headers=req_headers)
#   key comes from the inline `keyid` (base64url Ed25519), or pass expected_key=<raw 32-byte key>
#   if you hold it out of band. Either way result.aid is a pseudonymous non-transferable AID.
```

## Design

- [`this.i`](this.i) — the intent tree (**source of truth**; read it before making design decisions).
- [`docs/design.md`](docs/design.md) — the derived design narrative and the open questions.
- [`AGENTS.md`](AGENTS.md) — the authoritative operating contract for this repo.

*Name: **heti** — coined 2026-07-24 (imbu family).*
