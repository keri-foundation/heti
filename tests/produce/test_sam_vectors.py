"""Sam Smith's SEDI identifiers, pinned to 927c0cb8:tests/sedi/test_sedi.py (test_sedi_acdcs), unchanged since 80f77b73."""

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
STAMP = "2026-09-01T08:30:00.000000+00:00"
AIDS = (
    "EKBCU6u_xObNhFc9uuz1VdntNt99xmB2fA5qz7Li-Sl-",  # Sue
    "EAgq2LY03zk9NUempbqdLzG4PiGnmVMqTD0DfrY9Whwh",  # Pat
    "EDB8gKNwzurf33pV2hsyGR9XFOmitDhc0LUzDamcU2JR",  # Guy
    "EIaSWASllNlAuAFcDG1xbXGEkVw_oL0CX8_o1XkFTegY",  # Gal
    "EKr8JLtfqWCmHrxO3yu8ocS2n9o0Tlspeaqm9ZOf3FM1",  # Wyn
)
SUE_RIP = "EDOfxmEeOsWdi5ZQyuy98W4s15vmV1RWVFuqm4GZflTn"
GUY_PRESENTATION_RIPS = (
    "ELUW5D0X0pMFM30ZHZKB997lad86PISushrKkKzlhQrl",
    "EKhN2CBz3b_4fFj9mA3j5URZf2ULQTG7on32rX7V9yFe",
)


def _sue_registry_nonce():
    """Sam's first registry nonce for Sue, from her registry salt."""
    return Noncer(raw=Salter(raw=b"suesregistrysalt").stretch(size=16, path="0", temp=True)).qb64


def test_sam_source_vectors_are_stable_and_expose_the_next_key_mismatch():
    """927c0cb8's test_sedi_acdcs constructs these SAIDs, but its `n` is a public key."""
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

    sue_nonce = _sue_registry_nonce()
    assert messaging.regcept(israid=AIDS[0], uuid=sue_nonce, stamp=STAMP).said == SUE_RIP
    salter = Salter(raw=b"guypresntregsalt")
    nonces = [Noncer(raw=salter.stretch(size=16, path=f"{i:x}", temp=True)).qb64
              for i in range(2)]
    assert tuple(messaging.regcept(israid=AIDS[2], uuid=nonce, stamp=STAMP).said
                 for nonce in nonces) == GUY_PRESENTATION_RIPS


@pytest.mark.asyncio
async def test_seeded_heti_mint_and_registry_use_the_sam_inputs(home, passcode, monkeypatch, recovery):
    """Seeded real paths differ only because a valid KEL commits to next-key digests."""
    pool = await Pool(count=5, seeds=tuple(s.qb64 for s in WITNESSES)).start()
    try:
        with produce.Lockbox.create(path=home, passcode=passcode, timeout=8.0, recovery=recovery) as box:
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
            nonce = _sue_registry_nonce()
            assert (await sue.create_registry(nonce=nonce)).regid == messaging.regcept(
                israid=sue.aid, uuid=nonce, stamp=STAMP).said

            guy = facets[2]
            salter = Salter(raw=b"guypresntregsalt")
            nonces = [Noncer(raw=salter.stretch(size=16, path=f"{i:x}", temp=True)).qb64
                      for i in range(2)]
            assert tuple([(await guy.create_registry(nonce=nonce)).regid
                          for nonce in nonces]) == tuple(
                messaging.regcept(israid=guy.aid, uuid=nonce, stamp=STAMP).said
                for nonce in nonces)
    finally:
        await pool.stop()
