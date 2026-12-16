# Present a credential offline

Sometimes a holder has to show a credential to a verifier in person, somewhere neither of them has a network: a door, a checkpoint, a field office. `heti.offline` supports that. The verifier shows a QR code, the holder answers with a sealed presentation over an animated QR or Bluetooth Low Energy, and the verifier decides using only what it already holds. This page explains what the verifier must prepare while it is still online, how the exchange runs, and what an offline verdict can and cannot tell you.

It is a prototype. The [wire format](../reference/offline-wire-format.md) is versioned so that it can change, and the Bluetooth transport has not yet been tested on a real radio.

## Prepare while you are online

An offline verifier cannot ask anybody anything, so it has to collect beforehand everything it will rely on, and it trusts nothing the holder says about whether a credential is still current. Before going offline it needs:

- the issuer's key history, from `Lockbox.add_other` and kept recent with `refresh()`;
- the credential's schema, learned with `learn_schema`;
- a recent copy of the credential's registry history, which says whether the credential has been revoked.

The last of these comes from an Observer: a small service, `python -m heti.observer`, that runs on the verifier's own machine, subscribes to a Registrar that distributes registry updates, and keeps the latest verified registry histories. The verifier reads it over loopback, so reading it needs no network.

The Registrar is run on the issuer's behalf, and heti does not include one. The protocol between a Registrar and an Observer is heti's own, not yet written down as a specification, and no Registrar that speaks it is publicly available yet. So offline verification works only with an issuer that runs a compatible Registrar. Without an Observer, the verifier has no registry history to check against.

A verifier that never collected an issuer's key history refuses that issuer's credentials offline. A verifier whose copy of the registry is older than its `freshness` limit refuses with `e.state.pending.freshness.r`, and says how old its copy is.

## The exchange

```py
from heti.anchored.produce import RegistrySource
from heti.offline import Engagement, Offer, admit, present

# The verifier makes an engagement and shows it as a QR code.
engagement = Engagement.create(verifier=door.aid)
show_as_qr(engagement.encode())

# The holder scans it and answers.
offer = Offer.decode(scanned_text)
sealed = present(ada, offer=offer, acdc=credential.acdc, tel=credential.tel,
                 blinders=credential.blinders)

# The verifier opens the answer and decides, with no network.
# observer_aid is the identifier the Observer prints as JSON when it starts.
observer = RegistrySource(url="http://127.0.0.1:5700", aid=observer_aid)
result = await admit(door, presentation=sealed, engagement=engagement,
                     source=observer, freshness=3600, recency=86400)
```

`show_as_qr` and `scanned_text` stand for your application's own camera and display code. `heti.offline.qr` turns the sealed presentation, which is too large for one QR code, into the frames of an animated one and back, and `heti.offline.ble` carries it over Bluetooth instead, if you install heti with the `ble` extra and create the engagement with `channels=("qr", "ble")`.

The engagement carries a fresh challenge and a one-time public key. The holder's answer signs the challenge, and is sealed to that key, so a presentation filmed off the screen or recorded from the radio cannot be replayed to this verifier or opened by anyone else. Each engagement accepts one presentation.

`freshness` is how old, in seconds, the Observer's copy of the registry may be. `recency` is how old the verifier's copy of the issuer's key history may be. Both are required, because only you know how stale is too stale for what the credential unlocks.

## What an offline verdict cannot tell you

The verifier checks the credential, the issuer's anchor, the registry and the holder's signature, in that order, and refuses at the first failure. The list is in the [wire format](../reference/offline-wire-format.md#what-the-verifier-checks).

What it cannot check is whether the holder's keys are current. The holder brings its own key history, and offline there is nobody to ask whether it has rotated since. So the result says `presenter_key_state = "presented"`, not that the holder was confirmed. If the holder's keys were stolen and the holder rotated them away, a verifier offline cannot know until it is next online.

The engagement is not signed either, so the holder cannot tell which verifier it is answering. That matches the ISO 18013-5 mobile driving licence standard with its optional reader authentication turned off, and it is a stated limit of this version.

## Where to go next

- [Issue, present and revoke credentials](credentials.md) covers the online equivalent, and how a holder presents less than the whole credential.
- [The wire format](../reference/offline-wire-format.md) is the specification another implementation would follow.
