"""Adopting a Signify-held AID into heti's KERI 1.x holder (`this.i` @7sh085tq, why-acdc G17, tick 6bec).

Veridian keeps its holder's keys the way signify-ts does: a per-AID random salt, sealed to the
controller's ``aeid`` as ``sxlt``, and signing seeds stretched from that salt along the path
``signify:aid`` + ridx + kidx in hex at ``Tier.low``. Anyone holding the recovery bran and the
sealed salt can therefore re-derive the keys, which is what lets a holder leave Veridian for heti
without the issuer reissuing anything.

The vectors were produced by signify-ts itself at the commit Veridian pins (62a646f), by
``keri-conformance-suite/interop/two-wallets/veridian-driver/bin/vectors``, never by heti: the
property under test is that heti agrees with signify-ts, and a vector heti generated would only
show that heti agrees with heti. The ``witnessed`` vector is a live Veridian holder's KEL as a
1.x demo witness served it.
"""

from __future__ import annotations

import inspect
import json
import pathlib

import pytest
from bakobo.errors import BakoboError

from heti.anchored.interop import keri1

VECTORS = json.loads((pathlib.Path(__file__).resolve().parents[1] / "fixtures" / "keri1"
                      / "signify-salty-62a646f.json").read_text())
OFFLINE = VECTORS["vectors"]
WITNESSED = VECTORS["witnessed"]


@pytest.fixture
def holder(tmp_path, passcode):
    with keri1.Holder.create(path=str(tmp_path / "keri1"), passcode=passcode) as opened:
        yield opened


@pytest.mark.parametrize("vector", OFFLINE, ids=lambda v: v["bran"])
def test_heti_derives_the_keys_signify_derived(vector):
    keys = keri1.signify_keys(bran=vector["bran"], sxlt=vector["sxlt"])

    assert keys.salt == vector["salt_qb64_decrypted"]
    assert keys.current == tuple(vector["keys"])
    assert keys.next_digests == tuple(vector["ndigs"])


def test_a_bran_that_does_not_open_the_sealed_salt_is_refused():
    one, other = OFFLINE[0], OFFLINE[1]

    with pytest.raises(BakoboError) as caught:
        keri1.signify_keys(bran=other["bran"], sxlt=one["sxlt"])

    assert caught.value.code == keri1.SEALED_SALT_UNOPENED.code


def test_a_bran_that_is_not_a_signify_bran_is_refused_before_any_stretching():
    with pytest.raises(BakoboError) as caught:
        keri1.signify_keys(bran="short", sxlt=OFFLINE[0]["sxlt"])

    assert caught.value.code == keri1.BRAN_MALFORMED.code


@pytest.mark.parametrize("vector", OFFLINE, ids=lambda v: v["bran"])
def test_adopting_an_unwitnessed_signify_aid_yields_the_same_prefix(holder, vector):
    aid = holder.adopt(bran=vector["bran"], sxlt=vector["sxlt"], kel=vector["icp_raw"].encode())

    assert aid == vector["prefix"]
    assert holder.aids() == (aid,)


def test_adopting_a_live_veridian_holder_from_its_witnessed_kel(holder):
    aid = holder.adopt(bran=WITNESSED["bran"], sxlt=WITNESSED["sxlt"],
                       kel=WITNESSED["kel_cesr"].encode())

    assert aid == WITNESSED["aid"]
    assert holder.aids() == (aid,)


def test_keys_that_do_not_control_the_kel_are_refused_and_nothing_is_kept(holder):
    mine, theirs = OFFLINE[0], OFFLINE[1]

    with pytest.raises(BakoboError) as caught:
        holder.adopt(bran=mine["bran"], sxlt=mine["sxlt"], kel=theirs["icp_raw"].encode())

    assert caught.value.code == keri1.KEYS_DO_NOT_CONTROL.code
    assert theirs["prefix"] in str(caught.value)
    assert holder.aids() == ()


def test_a_kel_whose_signature_does_not_verify_is_refused(holder):
    vector = OFFLINE[0]
    forged = vector["icp_raw"][:-6] + ("AAAAAA" if not vector["icp_raw"].endswith("AAAAAA")
                                       else "BBBBBB")

    with pytest.raises(BakoboError) as caught:
        holder.adopt(bran=vector["bran"], sxlt=vector["sxlt"], kel=forged.encode())

    assert caught.value.code == keri1.KEL_UNVERIFIED.code
    assert holder.aids() == ()


def test_an_oversized_kel_is_refused_before_it_is_parsed(holder):
    vector = OFFLINE[0]

    with pytest.raises(BakoboError) as caught:
        holder.adopt(bran=vector["bran"], sxlt=vector["sxlt"],
                     kel=b"x" * (keri1.MAX_STREAM + 1))

    assert caught.value.code == keri1.STREAM_TOO_LARGE.code


def test_adopting_the_same_aid_twice_is_idempotent(holder):
    vector = OFFLINE[0]
    first = holder.adopt(bran=vector["bran"], sxlt=vector["sxlt"], kel=vector["icp_raw"].encode())
    second = holder.adopt(bran=vector["bran"], sxlt=vector["sxlt"], kel=vector["icp_raw"].encode())

    assert first == second
    assert holder.aids() == (first,)


def test_an_adopted_aid_survives_closing_and_reopening(tmp_path, passcode):
    vector = OFFLINE[0]
    path = str(tmp_path / "keri1")
    with keri1.Holder.create(path=path, passcode=passcode) as holder:
        aid = holder.adopt(bran=vector["bran"], sxlt=vector["sxlt"],
                           kel=vector["icp_raw"].encode())

    with keri1.Holder.open(path=path, passcode=passcode) as holder:
        assert holder.aids() == (aid,)


def test_every_public_call_on_the_bridge_is_keyword_only():
    calls = [keri1.signify_keys, keri1.Holder.create, keri1.Holder.open, keri1.Holder.adopt]
    for call in calls:
        positional = [p for p in inspect.signature(call).parameters.values()
                      if p.kind in (p.POSITIONAL_ONLY, p.POSITIONAL_OR_KEYWORD)
                      and p.name not in ("self", "cls")]
        assert positional == [], f"{call.__qualname__} takes {positional} positionally"


def _rotated_kel(vector, *, rot_version=None) -> bytes:
    """The vector's AID after one rotation, built by stock keripy 1.x from the same seeds.

    Signify's next key is kidx 1, so the rotated AID's current key is no longer the one adopt
    derives; the refusal must still say *rotated*, not that the keys control nothing."""
    from keri.app import habbing
    from keri.core.eventing import messagize
    from keri.kering import Vrsn_1_0

    seeds = keri1._signers(vector["bran"], vector["sxlt"])
    third = seeds[0].signer(path="signify:aid02", tier="low", transferable=True)
    with habbing.openHby(name="g17-rotated", temp=True, version=Vrsn_1_0) as hby:
        hab = hby.makeHab(name="rotated", secrecies=[[seeds[1].qb64], [seeds[2].qb64],
                                                     [third.qb64]], version=Vrsn_1_0)
        assert hab.pre == vector["prefix"]
        # The fork's Hab.rotate defaults to a 2.0 event even on a 1.x AID, and Habery.replay
        # frames a 1.x KEL with 2.0 count codes, so both are pinned to 1.x here by hand, which is
        # how a 1.x witness would serve the KEL (~7e4u, ~6b2k).
        if rot_version is None:
            hab.rotate(version=Vrsn_1_0, gvrsn=Vrsn_1_0)
        else:
            hab.rotate(version=rot_version)
        kel = bytearray()
        for said in (hab.pre, hab.kever.serder.said):
            serder = hby.db.evts.get(keys=(hab.pre, said))
            sigers = hby.db.sigs.get(keys=(hab.pre, said))
            kel.extend(messagize(serder, sigers=sigers, framed=True, gvrsn=Vrsn_1_0))
        return bytes(kel)


def test_a_rotated_signify_aid_is_refused_by_name(holder):
    vector = OFFLINE[0]

    with pytest.raises(BakoboError) as caught:
        holder.adopt(bran=vector["bran"], sxlt=vector["sxlt"], kel=_rotated_kel(vector))

    assert caught.value.code == keri1.ROTATED_UNSUPPORTED.code
    assert holder.aids() == ()


def test_a_kel_that_ends_in_an_event_heti_cannot_read_is_refused_not_truncated(holder):
    """keripy's 1.x parser drops a 2.0 event without a word and goes on; adopting what was left
    would take the AID at a key state its controller has already rotated away from."""
    from keri.kering import Vrsn_2_0

    vector = OFFLINE[0]
    mixed = _rotated_kel(vector, rot_version=Vrsn_2_0)

    with pytest.raises(BakoboError) as caught:
        holder.adopt(bran=vector["bran"], sxlt=vector["sxlt"], kel=mixed)

    assert caught.value.code == keri1.KEL_UNVERIFIED.code
    assert holder.aids() == ()


def test_a_kel_whose_later_event_does_not_verify_is_refused_not_truncated(holder):
    vector = OFFLINE[0]
    kel = _rotated_kel(vector)
    forged = kel[:-6] + (b"AAAAAA" if not kel.endswith(b"AAAAAA") else b"BBBBBB")

    with pytest.raises(BakoboError) as caught:
        holder.adopt(bran=vector["bran"], sxlt=vector["sxlt"], kel=forged)

    assert caught.value.code == keri1.KEL_UNVERIFIED.code
    assert holder.aids() == ()


def test_a_kel_cut_off_inside_a_later_event_is_refused_not_truncated(holder):
    """A stream that ends partway through an event parses its earlier events and leaves the rest
    unconsumed without raising; adopting then would take the AID at a stale key state."""
    vector = OFFLINE[0]
    kel = _rotated_kel(vector)
    cut = kel[: kel.index(b'"t":"rot"') + 40]

    with pytest.raises(BakoboError) as caught:
        holder.adopt(bran=vector["bran"], sxlt=vector["sxlt"], kel=cut)

    assert caught.value.code == keri1.KEL_UNVERIFIED.code
    assert holder.aids() == ()
