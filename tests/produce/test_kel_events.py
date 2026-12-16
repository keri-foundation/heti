"""The V1 core read API: KEL event listing (docs/history/tui-design.md §6, vertical V1).

``Facet.events()`` is a read model over the same bytes ``kel()`` returns — one
``KelEvent`` per event, each field read off the serder and none of them judged. The tests
therefore compare the listing against what the *mutators* say happened, never against a
re-implementation of parsing.

The consumer-side tests build their contact through a non-public door
(``lockbox._absorb_replies``): ``add_other`` needs a network, and the Pool harness is
deliberately confined to the modules that test the network itself. Absorbing the
stranger's own ``kel()`` bytes puts the identical evidence in the consumer's store that a
resolution would have replayed, which is exactly what a read model reads.
"""

from keri.app import habbing

from heti.anchored import produce
from heti.anchored.consume.types import KelEvent
from heti.anchored.produce import errors
from heti.anchored.produce.facets import OtherFacet
from heti.anchored.produce.lockbox import _absorb_replies

NONE = dict(witnesses=(), toad=0)
"""No witnesses, threshold nil: the one posture that completes with no network at all."""


async def test_a_minted_facet_lists_its_inception(home, passcode, recovery):
    with produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery) as box:
        facet = await box.mint(**NONE)
        listed = facet.events()
        assert len(listed) == 1
        (inception,) = listed
        assert isinstance(inception, KelEvent)
        assert inception.sn == 0
        assert inception.ilk == "icp"
        assert inception.said == facet.key_state.said
        assert inception.keys == 1
        assert inception.threshold == "1"
        assert inception.seals == 0


async def test_rotation_and_anchor_extend_the_listing_in_order(home, passcode, recovery):
    with produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery) as box:
        facet = await box.mint(**NONE)
        await facet.rotate()
        await facet.anchor(seals=[{"d": "E" + "A" * 43}])

        listed = facet.events()
        assert [(event.sn, event.ilk) for event in listed] == [
            (0, "icp"), (1, "rot"), (2, "ixn"),
        ]
        rotation, interaction = listed[1], listed[2]
        assert rotation.keys == 1
        assert rotation.threshold == "1"
        assert interaction.keys == 0, "an interaction lists no keys, and 0 states that"
        assert interaction.threshold is None, "an interaction states no threshold at all"
        assert interaction.seals == 1
        assert listed[-1].said == facet.key_state.said


async def test_the_listing_describes_the_same_bytes_kel_returns(home, passcode, recovery):
    """The read model reads the KEL, so every SAID it reports is in the replay itself."""
    with produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery) as box:
        facet = await box.mint(**NONE)
        await facet.rotate()
        stream = facet.kel()
        listed = facet.events()
        assert len(listed) == 2
        for event in listed:
            assert event.said.encode() in stream


async def test_an_other_facet_lists_the_same_history_from_the_consumer_side(tmp_path,
                                                                            passcode, recovery):
    with produce.Lockbox.create(path=str(tmp_path / "stranger"),
                                passcode=passcode, recovery=recovery) as stranger:
        theirs = await stranger.mint(alias="me", **NONE)
        await theirs.rotate()
        story = [(event.sn, event.ilk, event.said) for event in theirs.events()]
        stream = theirs.kel()
        aid = theirs.aid

    with produce.Lockbox.create(path=str(tmp_path / "consumer"), passcode=passcode, recovery=recovery) as box:
        _absorb_replies(box._hby.db, stream)  # the non-public door — module docstring
        contact = OtherFacet(lockbox=box, aid=aid)
        assert [(event.sn, event.ilk, event.said) for event in contact.events()] == story


async def test_a_contact_with_no_recorded_history_lists_nothing(home, passcode, recovery):
    """No bytes, no events: the read model reports what the store holds, never more."""
    with produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery) as box:
        contact = OtherFacet(lockbox=box, aid="E" + "M" * 43)
        assert contact.events() == ()


async def test_a_weighted_threshold_is_stated_never_interpreted(home, passcode, recovery):
    """A fractional threshold is the controller's stated policy, relayed verbatim.

    heti's own ``mint`` cannot produce one, so the history comes from a bare keripy
    environment — which is also the realistic case: a *contact's* KEL is whatever its
    controller wrote, not what heti would have written.
    """
    with habbing.openHby(name="weighted", temp=True) as hby:
        hab = hby.makeHab(name="weighted", icount=2, isith=["1/2", "1/2"],
                          transferable=True)
        stream = b"".join(bytes(message) for message in hby.db.clonePreIter(pre=hab.pre))
        aid = hab.pre

    with produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery) as box:
        _absorb_replies(box._hby.db, stream)
        contact = OtherFacet(lockbox=box, aid=aid)
        (inception,) = contact.events()
        assert inception.keys == 2
        assert inception.threshold == "1/2,1/2"


async def test_events_on_a_closed_lockbox_raises(home, passcode, raises_code, recovery):
    box = produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery)
    facet = await box.mint(**NONE)
    box.close()
    with raises_code(errors.LOCKBOX_CLOSED):
        facet.events()
