# Deploy heti

The other guides run everything in one short script. A service that uses heti for months has more to decide: where the lockbox and its secrets live, how its threads and event loops share the lockbox, which addresses heti may connect to, where verification looks for key histories, and what to watch. This page covers each.

## One lockbox, one process

A lockbox is a directory, and one process at a time may open it. A second process trying to open it is refused with `e.state.conflict.lockbox.held.f`; the lock is released when the first process exits, even if it crashes. Within a process, open the lockbox once and share the `Lockbox` object. It is safe to use from several threads, and a second `Lockbox.open` of the same directory in the same process is refused with `e.state.conflict.lockbox.open.f`.

Acts on different identifiers run in parallel. Acts on one identifier are serialized, and heti batches anchors on one identifier so that a burst of credential issuance produces a few interaction events rather than one per credential.

Drive each lockbox's witnessed identifiers from one `asyncio` event loop. heti keeps one long-lived connection task per witness, and those tasks belong to the loop that started them. A call from a different loop is refused with `e.state.conflict.lockbox.loop.r`, before anything is written. Synchronous verbs, such as `sign` and `pending`, may be called from any thread.

heti runs no background work of its own beyond those witness tasks. Receipts still owed when a call returns are kept on disk and collected the next time the lockbox is open with a loop running. Two housekeeping calls are yours to schedule if you want them: `prune()`, which releases group grants that have waited longer than the lockbox's `retention` (two hours by default), and `pending()`, which lists everything still waiting, for an operator to see.

## Secrets

A lockbox has two secrets, explained in [Keep identifiers in a lockbox](lockbox-and-identifiers.md#create-a-lockbox). The passcode is needed every time the service opens the lockbox, so it belongs in the service's secret store. The recovery code is needed only to create, rotate or retire identifiers, so it belongs with a person, and a service that only signs and issues should never be given it. Pass it to the call that needs it, `rotate(recovery=...)`, rather than to `Lockbox.open`, so that it is held in memory only for that call.

Back up the lockbox with `Lockbox.back_up` after every rotation. An archive made before a rotation cannot sign afterwards.

## Limit where heti connects

heti fetches URLs that other people chose: the OOBIs you configure, the addresses witnesses and contacts report for themselves, and the schema URLs credentials point to. A hostile party can report an address inside your own network, such as a cloud metadata service or an admin interface, and heti would send a request there. If your service runs anywhere such addresses exist, pass an egress policy when you open the lockbox:

```py
from heti.anchored.produce import Egress, Lockbox

box = Lockbox.open(path=home, passcode=passcode, egress=Egress())
```

`Egress()` lets heti connect only to globally routable addresses. It refuses private, loopback, link-local and other special-purpose ranges, including when they are disguised as IPv6 forms of IPv4 addresses. It checks every address a hostname resolves to, and heti then connects to the address it checked, so a hostname that changes what it resolves to between the check and the connection gets nowhere. With an `Egress`, heti also ignores proxy settings in the environment.

To reach witnesses on your own network, name their ranges: `Egress(allow=["10.20.0.0/16"])`. A refused address raises `e.rule.egress.f` or, at connection time, `e.rule.egress.address.f`. Any function from a URL to `True` or `False` also works as a policy, though a plain function can judge only the URL and not the address it resolves to.

The policy is not stored in the lockbox, so pass it every time you open it. The default, `None`, permits every address.

## Where verification looks for key histories

When a lockbox verifies a credential, it needs the issuer's key history, and by default it asks the issuer's own witnesses and falls back on the copy it already holds. `key_state=` on `Lockbox.create` and `Lockbox.open` changes that plan:

```py
from heti.anchored.produce import AskWitnesses, Consult, UseHeld

box = Lockbox.open(path=home, passcode=passcode,
                   key_state=Consult(AskWitnesses(), UseHeld()))   # the default
```

The steps are tried in order: `AskWitnesses()` asks the identifier's witnesses, `UseHeld()` uses the copy the lockbox already has, as long as it is recent enough for the `recency` the call names, and `AskWatcher(watcher)` asks a watcher service you run. Asking witnesses tells them whose history you are interested in, which `AskWatcher` avoids. Like the egress policy, the plan is not stored.

## Configuration

The library reads no configuration file and no environment variable except one. Everything is passed in code, so that an embedding application decides where its settings come from.

The exception is `HETI_LMDB_MAP_SIZE`, the largest size in bytes of each store a lockbox opens. The default is 16 GiB. See [How large a lockbox may grow](lockbox-and-identifiers.md#how-large-a-lockbox-may-grow).

The terminal, `heti`, does read a configuration file, `~/.config/heti/config.toml`, for its default witnesses. Your application can reuse that file through `heti.config.load()` if you want the two to agree. The [configuration reference](../reference/configuration.md) lists its keys.

## Watching what a lockbox does

`on_anchor(callback=...)` calls your function whenever the lockbox writes an interaction event for one of its identifiers, after the event is stored and before witnesses receipt it, with the identifier, the sequence number and the seals the event carries. Use it to feed an audit log or a metric. It runs on the thread that wrote the event, so keep it quick; exceptions it raises are logged and otherwise ignored. It is not a durable record, because the key history already is one.

## Learning of revocations

A verifier that should notice a revoked credential without waiting to be told needs a current copy of the credential's registry. heti includes an Observer for that, `python -m heti.observer`, which runs beside the verifier, subscribes to a Registrar that distributes registry updates, and serves the verified histories over loopback. `Lockbox.verify_current_acdc` reads it. The Registrar is run on the issuer's behalf, and heti does not include one. The protocol between a Registrar and an Observer is heti's own, not yet written down as a specification, and no Registrar that speaks it is publicly available yet. So an Observer is useful only with an issuer that runs a compatible Registrar. The Observer reads its lockbox passcode from `HETI_OBSERVER_PASSCODE`; `python -m heti.observer --help` lists its options.
