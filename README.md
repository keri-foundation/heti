# heti

*A component for participating in a KERI/ACDC verifiable ecosystem — prove and verify.*

**State:** early design (2026-07-24). Its own repo from day one (`bakobo/heti`, private for now); no product code yet — scaffolding + design brief. Built here rather than incubated inside imbu, so it gets a solid, independent devops framework from the start.

A component — **not a product** — that lets Bakobo processes (imbu CLI, web apps, stewards, cesrview, …) **participate in a KERI/ACDC verifiable ecosystem**: *prove* things cryptographically and *verify* things others prove, ergonomically, on top of keripy.

It is the substrate below imbu's intent-boundary layer — the ergonomic gap between raw keripy and imbu's `Agent` — and it is meant to be consumed in several places, so it is designed as its own OSS library (peer to keripy).

See [`design.md`](design.md) for the accumulated design brief and the open questions the careful-design pass must close.

*Name: **heti** — coined 2026-07-24 via `/name-ideas` (imbu family).*
