"""Sam Smith's SEDI identifiers, pinned to ec307cd74:tests/sedi/test_sedi.py:1566-1752."""

import pytest
from keri.acdc import messaging
from keri.core import MtrDex, Noncer, Salter, eventing
from keri.kering import InvalidCodeError, Kinds, Vrsn_2_0

from heti.anchored import produce
from heti.anchored.produce import registries

from .witnesses import Pool


SIGNERS = Salter(raw=b"sediacdcworksalt").signers(count=10, transferable=True, temp=True)
WITNESSES = Salter(raw=b"sediacdcworkwits").signers(
    count=5, transferable=False, temp=True
)
STAMP = "2026-09-00T08:30:00.000000+00:00"
AIDS = (
    "EKBCU6u_xObNhFc9uuz1VdntNt99xmB2fA5qz7Li-Sl-",  # Sue
    "EAgq2LY03zk9NUempbqdLzG4PiGnmVMqTD0DfrY9Whwh",  # Pat
    "EDB8gKNwzurf33pV2hsyGR9XFOmitDhc0LUzDamcU2JR",  # Guy
    "EIaSWASllNlAuAFcDG1xbXGEkVw_oL0CX8_o1XkFTegY",  # Gal
    "EKr8JLtfqWCmHrxO3yu8ocS2n9o0Tlspeaqm9ZOf3FM1",  # Wyn
)
SUE_RIP = "ECvi_BgZw_Jp3qaVoNC-kOjW7X33i7fVQ0vIITy8Nfr5"
GUY_PRESENTATION_RIPS = (
    "ELVWDaNYJW8uOv-_D92PvlTO7Syyy2MH04q2wi7cd-zK",
    "ELb9THYBfn68rUybNhAc-7ZHhJHSlfJ7WxNEN2zLAgtF",
)


def test_sam_source_vectors_are_stable_and_expose_the_next_key_mismatch():
    """ec307cd74:1566-1752 constructs these SAIDs, but its `n` is a public key."""
    events = [eventing.incept(
        keys=[SIGNERS[2 * i].verfer.qb64],
        ndigs=[SIGNERS[2 * i + 1].verfer.qb64],
        wits=[WITNESSES[i].verfer.qb64],
        code=MtrDex.Blake3_256, version=Vrsn_2_0, kind=Kinds.json,
    ) for i in range(5)]
    assert tuple(event.said for event in events) == AIDS
    assert events[0].sad["n"] == [SIGNERS[1].verfer.qb64]
    with pytest.raises(InvalidCodeError, match="Unsupported Digest code=D"):
        _ = events[0].ndigers

    sue_nonce = Noncer(raw=b"sediacdcworkreg0").qb64
    assert messaging.regcept(israid=AIDS[0], uuid=sue_nonce, stamp=STAMP).said == SUE_RIP
    salter = Salter(raw=b"sedipresregisalt")
    nonces = [Noncer(raw=salter.stretch(size=16, path=f"{i:x}", temp=True)).qb64
              for i in range(2)]
    assert tuple(messaging.regcept(israid=AIDS[2], uuid=nonce, stamp=STAMP).said
                 for nonce in nonces) == GUY_PRESENTATION_RIPS


@pytest.mark.asyncio
async def test_seeded_heti_mint_and_registry_use_the_sam_inputs(home, passcode, monkeypatch):
    """Seeded real paths differ only because a valid KEL commits to next-key digests."""
    pool = await Pool(count=5, seeds=tuple(s.qb64 for s in WITNESSES)).start()
    try:
        with produce.Lockbox.create(path=home, passcode=passcode, timeout=8.0) as box:
            known = tuple([await box.learn_witness(oobi=pool.oobi(aid))
                           for aid in pool.aids])
            assert known == tuple(s.verfer.qb64 for s in WITNESSES)

            make_hab = box._hby.makeHab
            position = 0

            def seeded_hab(*args, **kwargs):
                nonlocal position
                seeds = [SIGNERS[position].qb64, SIGNERS[position + 1].qb64]
                position += 2
                return make_hab(*args, secrecies=[[seeds[0]], [seeds[1]]], **kwargs)

            monkeypatch.setattr(box._hby, "makeHab", seeded_hab)
            facets = [await box.mint(witnesses=(wit,), toad=1)
                      for wit in known]
            assert tuple(facet.aid for facet in facets) != AIDS
            assert position == 10
            for i, facet in enumerate(facets):
                event = box._hby.habs[facet.aid].kever.serder
                assert event.sad["k"] == [SIGNERS[2 * i].verfer.qb64]
                assert event.sad["b"] == [WITNESSES[i].verfer.qb64]
                assert event.sad["n"] != [SIGNERS[2 * i + 1].verfer.qb64]
                assert len(event.ndigers) == 1

            monkeypatch.setattr(registries, "nowIso8601", lambda: STAMP)
            sue = facets[0]
            nonce = Noncer(raw=b"sediacdcworkreg0").qb64
            assert (await sue.create_registry(nonce=nonce)).regid == messaging.regcept(
                israid=sue.aid, uuid=nonce, stamp=STAMP).said

            guy = facets[2]
            salter = Salter(raw=b"sedipresregisalt")
            nonces = [Noncer(raw=salter.stretch(size=16, path=f"{i:x}", temp=True)).qb64
                      for i in range(2)]
            assert tuple([(await guy.create_registry(nonce=nonce)).regid
                          for nonce in nonces]) == tuple(
                messaging.regcept(israid=guy.aid, uuid=nonce, stamp=STAMP).said
                for nonce in nonces)
    finally:
        await pool.stop()
