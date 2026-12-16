# heti's documentation

## If you are using heti

- [Tutorial](tutorial.md): one credential from issue to revocation between three parties, in Python. Start here.
- [Concepts](concepts.md): the KERI and ACDC terms the tutorial uses, a few sentences each.
- [Why heti](why-heti.md): the tutorial's work done again in raw keripy, act by act, with what each side checks.
- [Guide](guide.md): the reference for signing and verifying, error codes, lockboxes and backups, and testing your own verification paths.
- [A first credential schema](examples/schemas/README.md): a minimal schema to copy, explained field by field.
- [Offline presentation](offline-presentation.md): presenting a credential face to face, by QR code or Bluetooth LE, to a verifier with no network.
- [Demo transcript](demo-transcript.txt): what `heti demo` prints, three people at three terminals.

## If you are working on heti

These record how heti was designed and built. They are accurate about their own time, and several say at the top which parts later decisions superseded. Where any of them disagrees with [`this.i`](../this.i), `this.i` wins.

- [Design](design.md): the derived design narrative and the open questions.
- [Anchored API](anchored-api.md): the contract the anchored bundle was built against.
- [TUI design](tui-design.md): the design of the `heti` terminal session.
- Tranche plans and test strategies: [ACDC plan](acdc-plan.md), [ACDC tests](acdc-tdd.md), [anchored tests](anchored-tdd.md), [produce tests](produce-tdd.md), [delegation plan](delegation-plan.md), [delegation tests](delegation-tdd.md), [parallel tests](parallel-tdd.md).
