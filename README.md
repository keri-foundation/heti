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

## Design

- [`this.i`](this.i) — the intent tree (**source of truth**; read it before making design decisions).
- [`docs/design.md`](docs/design.md) — the derived design narrative and the open questions.
- [`AGENTS.md`](AGENTS.md) — the authoritative operating contract for this repo.

*Name: **heti** — coined 2026-07-24 (imbu family).*
