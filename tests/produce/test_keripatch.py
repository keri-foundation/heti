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
