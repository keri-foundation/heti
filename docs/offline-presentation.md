# Offline face-to-face presentation

A holder presents a credential to a verifier in person, and the verifier decides with no network. This answers why-acdc gap G18 (tick `6u32`) and Utah's SEDI-SDI-06, which says an offline presentation must not depend on any other network service. The decisions are in `this.i`: @8wvrnmd3 (what is presented), @4y3slxc2 (where freshness comes from) and @0d2clccd (how it is framed and carried). This document describes the wire formats, so another implementation can interoperate with heti's. It is a prototype: the formats are versioned so that they can change.

## What the verifier must hold before it goes offline

The verifier trusts nothing the holder says about currency. Before it goes offline it must have:

- the issuer's KEL, gathered within its `recency` bound (`Lockbox.add_other`, then `Facet.refresh`);
- the credential's schema (`Lockbox.learn_schema`);
- its own Observer, subscribed to the issuer's Registrar, holding the registry's state within its `freshness` bound.

The Observer runs on the verifier's own device and is reached over loopback, so reading it is not a network dependency. A verifier that never synced an issuer refuses that issuer's credentials offline, just as an mDL reader refuses a licence from an authority whose certificate it lacks.

## The flow

1. The verifier creates an engagement and shows it as one QR code.
2. The holder scans it, builds a grant that signs the engagement's challenge, and seals the grant and its own KEL to the engagement's one-time key.
3. The holder sends the sealed presentation back, either as an animated QR or over BLE.
4. The verifier opens it, replays the holder's KEL, checks the challenge and the grant's signature, reads the registry state from its own Observer, and verifies the credential against the issuer KEL it already holds.

## Engagement

One line of text: the scheme `heti-offline:` followed by a compact JSON object (no whitespace).

| field | meaning |
|---|---|
| `v` | version, the integer `1` |
| `i` | the verifier's AID, qb64; the grant is addressed to it |
| `n` | the challenge: a fresh 128-bit nonce as a qb64 salt (code `0A`, 24 characters) |
| `k` | a one-time X25519 public key, qb64 (code `C`) |
| `c` | the return channels offered, a non-empty list drawn from `"qr"` and `"ble"`, with no repeats |
| `u` | the BLE GATT service UUID; present exactly when `c` includes `"ble"` |

No other fields are allowed, and the whole text is at most 1024 characters. The engagement is not signed, so the holder does not authenticate the verifier. That is the same as ISO 18013-5 with its optional reader authentication switched off, and it is a stated limit of this version.

## Presentation

The holder builds an IPEX grant addressed to `i`. It is heti's grant: the fork's grant shape, widened by `a.tel` and `a.far` as described in `src/heti/anchored/produce/ipex.py`, and widened once more by `a.challenge`, which carries `n` unchanged. The grant is signed by the holder's current keys.

The envelope is binary:

| bytes | content |
|---|---|
| 0–3 | the magic `HOP1` |
| 4–7 | the KEL's length, big-endian unsigned |
| 8–11 | the grant's length, big-endian unsigned |
| 12– | the holder's KEL (genus-pinned CESR, its events with their signatures and witness receipts), then the grant (genus-pinned CESR) |

The lengths must account for every byte, and each part is at most 16 MiB. The envelope uses length prefixes because two genus-pinned CESR streams carry no boundary a parser can find, and splitting on the second genus code would misread a qb64 value that happens to contain it.

The envelope is sealed with a libsodium sealed box (`crypto_box_seal`) to `k`. The key is one-time, so a presentation filmed off the screen or recorded from the radio opens for nobody else, ever.

## What the verifier checks

In this order, refusing by name at the first failure (`OwnFacet.admit_offline`):

1. The sealed box opens with the engagement's secret key, and the envelope is well formed.
2. The grant parses, and every nested artifact matches the SAIDs its `a` section signed.
3. The grant is addressed to this verifier, and `a.challenge` equals this engagement's `n`.
4. Every event in the presented KEL belongs to the grant's sender, and none is a delegated inception or rotation; the KEL replays and establishes the sender.
5. The grant's signatures satisfy the sender's current key state as that KEL shows it, meeting its threshold in full. A partial group endorsement is refused, because face to face there is no later delivery.
6. The credential names a registry, the verifier's Observer holds it, is not in a gap, and heard from the Registrar within `freshness` seconds. Otherwise the refusal says how old the state is.
7. The credential verifies as `verify_acdc` verifies it, with the TEL taken from the Observer and never from the holder, and the issuer's KEL taken from the verifier's last gather within `recency`.
8. A targeted credential is presented by its issuee or its issuer.

The result says `presenter_key_state = "presented"`. Offline, nothing shows that the holder's keys are current. A rotation the holder made after a key compromise stays invisible until the verifier is next online.

## QR transport

The engagement fits one QR code. The presentation is too large for one, so it travels as a [Blockchain Commons UR](https://github.com/BlockchainCommons/Research/blob/master/papers/bcr-2020-005-ur.md) of type `bytes`: the sealed presentation as a CBOR byte string, split into fountain-coded parts and shown as an animated QR. Each part is upper-cased so that QR alphanumeric mode applies. Fountain coding lets the verifier finish from any sufficient subset of parts, in any order, so a missed frame costs only time. `heti.offline.qr` implements the encoder and decoder against the reference implementation's test vectors.

## BLE transport

Not yet written; this section will describe it when M4 lands.
