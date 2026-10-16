"""heti's replacement for keripy's Kever.locallyContributedIndices (tick 6ftf, the node beneath
@7z63w6ld). The removal rows in test_membership.py are what it exists for; these pin the
replacement's own properties and the guard that says when it can go.
"""

from keri.core import coring, eventing
from keri.core.signing import Signer

from heti.anchored.produce import keripatch

from .test_grouping import first  # noqa: F401
from .test_membership import _pair


def _verfer(seed: bytes) -> coring.Verfer:
    return Signer(raw=seed.ljust(32, b"\0")[:32], transferable=True).verfer


async def test_keripys_own_method_still_raises_for_a_member_not_in_the_list(first):
    """THE GUARD. While this passes, keripy still crashes on a removed member and the
    replacement is needed; when it fails, keripy has been fixed — delete keripatch."""
    _, _, membership = await _pair(first)
    kever = first._hby.kevers[membership.group.aid]
    try:
        keripatch.ORIGINAL(kever, [_verfer(b"a stranger")])
    except ValueError:
        return
    raise AssertionError("keripy no longer raises here: remove heti.anchored.produce.keripatch")


async def test_the_replacement_is_installed():
    assert eventing.Kever.locallyContributedIndices is keripatch.contributed


async def test_a_member_absent_from_the_list_contributed_nothing(first):
    _, _, membership = await _pair(first)
    kever = first._hby.kevers[membership.group.aid]
    assert kever.locallyContributedIndices([_verfer(b"a stranger")]) == []


async def test_every_key_the_member_ever_had_is_found_not_only_its_current_one(first):
    """Where keripy's version is looser: after the member rotates its own identifier, the key
    it contributed to the group's event is no longer its current one, and keripy would miss it."""
    alice, _, membership = await _pair(first)
    kever = first._hby.kevers[membership.group.aid]
    contributed = list(kever.verfers)
    cached = first._hby.habs[membership.group.aid].mhab
    old = cached.kever.verfers[0].qb64
    await first.facet(aid=cached.pre).rotate()
    assert cached.kever.verfers[0].qb64 != old, "the member's current key has moved"
    index = [verfer.qb64 for verfer in contributed].index(old)
    assert index in kever.locallyContributedIndices(contributed)


# --- @3hdhgz66: fetchWitnessState answered from key state ---


async def test_the_witness_state_replacement_is_installed():
    assert eventing.Kevery.fetchWitnessState is keripatch.witness_state


async def test_the_witness_state_replacement_agrees_with_keripys_walk_at_every_event(
        home, passcode, recovery):
    """Same answer at every sequence number, across rotations that change the witness set, and
    for a prefix the Kevery has never seen."""
    from heti.anchored import produce
    from .witnesses import Pool

    pool = await Pool(count=3).start()
    try:
        with produce.Lockbox.create(path=home, passcode=passcode, timeout=8.0,
                                    recovery=recovery) as box:
            first, second, third = [await box.learn_witness(oobi=pool.oobi(aid))
                                    for aid in pool.aids]
            facet = await box.mint(witnesses=(first, second), toad=1)
            await facet.anchor(seals=({"d": _digest("one")},))
            await facet.rotate(adds=[third], toad=2)
            await facet.anchor(seals=({"d": _digest("two")},))
            await facet.rotate(cuts=[first])
            await facet.anchor(seals=({"d": _digest("three")},))

            kevery = box._hab(facet.aid).kvy
            for sn in range(facet.key_state.sn + 2):
                ours = [prefixer.qb64 for prefixer in kevery.fetchWitnessState(facet.aid, sn)]
                theirs = [prefixer.qb64 for prefixer in
                          keripatch.ORIGINAL_WITNESS_STATE(kevery, facet.aid, sn)]
                assert ours == theirs, f"the answers differ at sn {sn}"
            assert kevery.fetchWitnessState("Eunknown", 0) == []
    finally:
        await pool.stop()


def _digest(label: str) -> str:
    return coring.Diger(ser=label.encode()).qb64
