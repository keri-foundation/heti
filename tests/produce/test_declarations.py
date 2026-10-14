"""What a witness declares about itself, and what an identifier inherits from its witness set.

`this.i` @0uq4v4fg: a witness can say it is laboratory infrastructure, and an AID witnessed by one
inherits that. @39j9vrt2 fixes the carrier — a signed ``/decl/tags`` reply on the OOBI rails heti
already resolves — and the rule that what heti has once seen it never unsees.

Three properties are under guard here, and the third is the one a laundering witness would attack.

**The union is monotone.** One witness declaring ``testnet`` taints the set, and no quorum of
silent ones excuses it, because a witness set is only as production-ready as its least
production-ready member.

**Silence is not assurance, and not having asked is not silence.** A witness heti holds an endpoint
for and no declaration from has said nothing; a witness in somebody else's set that heti has never
reached has not been asked. Collapsing the two would read as "nothing claimed" when one of them is
really "heti does not know".

**What heti has seen, it never unsees.** BADA is last-writer-wins by timestamp, so a witness that
re-declares with an empty tag list overwrites keripy's record of what it said — and heti re-resolves
its standing witnesses at every mint. Without a memory of its own, a laboratory witness could
launder every identifier minted against it afterwards simply by re-declaring.

The witnesses here are real, serving real OOBIs, and they declare through their own parsers. A mock
would be a second implementation of the route, and a bug shared between the mock and heti's
expectations would hide in both (@4zqk7d).
"""

import json
import os

import pytest

from heti.anchored import produce
from heti.anchored.produce import declaring, errors

from .witnesses import Pool

LAB = [declaring.TESTNET]


@pytest.fixture
async def pool():
    running = await Pool(count=2).start()
    try:
        yield running
    finally:
        await running.stop()


@pytest.fixture
def box(home, passcode, recovery):
    with produce.Lockbox.create(path=home, passcode=passcode, timeout=8.0, recovery=recovery) as opened:
        yield opened


@pytest.fixture
def stranger(tmp_path, passcode, recovery):
    """A second lockbox, which has met none of these witnesses."""
    with produce.Lockbox.create(path=str(tmp_path / "stranger"), passcode=passcode,
                                timeout=8.0, recovery=recovery) as opened:
        yield opened


# --- D1-D4: what a witness set says about an identifier ---


async def test_a_declaring_witness_taints_an_identifier_minted_against_it(box, pool):
    """D1. The whole point: heti learns it from the OOBI it resolves to designate the witness."""
    pool.declare(pool.aids[0], LAB)

    witness = await box.learn_witness(oobi=pool.oobi(pool.aids[0]))
    inherited = box.inherited(witnesses=(witness,))

    assert inherited.tags == (declaring.TESTNET,)
    assert inherited.declared == (witness,)
    assert inherited.silent == ()
    assert inherited.unasked == ()


async def test_a_witness_that_declares_nothing_is_silent_rather_than_unasked(box, pool):
    """D2. heti reached it and it said nothing, which is a different fact from not knowing."""
    witness = await box.learn_witness(oobi=pool.oobi(pool.aids[0]))

    inherited = box.inherited(witnesses=(witness,))

    assert inherited.tags == ()
    assert inherited.silent == (witness,)
    assert inherited.unasked == ()


def test_a_witness_heti_has_never_reached_is_unasked():
    """D3. The member that says "heti does not know" rather than "the witness said nothing".

    Driven at the pure function, which is why it is pure (@dhh2gnvv). The situation it models is a
    lockbox holding an identifier's key state without an address for one of its witnesses — a
    restored archive whose re-resolution report still names that witness, or key state learned
    from an evidence stream rather than from an OOBI. It cannot be reached through the pool below,
    and the test after this one records why.
    """
    inherited = declaring.inherit(
        witnesses=("Bknown", "Bstranger"),
        fresh={"Bknown": (), "Bstranger": ()},
        held={},
        reachable=lambda aid: aid == "Bknown",
    )

    assert inherited.silent == ("Bknown",)
    assert inherited.unasked == ("Bstranger",)


async def test_resolving_one_witness_teaches_heti_where_the_co_witnesses_are(box, pool, stranger):
    """D3's measured counterpart, and the reason the case above needs no witnesses.

    Measured 2026-09-16: a witness serving an OOBI replays the loc scheme of every witness in the
    resolved identifier's set, not only its own, so a lockbox that has spoken to one witness of a
    healthy set holds an address for all of them. Both come back ``silent``, which is the honest
    answer — heti can reach them and they have declared nothing.
    """
    both = tuple([await box.learn_witness(oobi=pool.oobi(aid)) for aid in pool.aids])
    mine = await box.mint(witnesses=both, toad=2)

    served = pool.relays[pool.aids[0]].url
    theirs = await stranger.add_other(oobi=f"{served}oobi/{mine.aid}/witness")

    assert set(theirs.inherited.silent) == set(pool.aids)
    assert theirs.inherited.unasked == ()


async def test_one_declaring_witness_among_silent_ones_taints_the_whole_set(box, pool):
    """D4. Monotone, which is the only merge rule a witness set admits."""
    pool.declare(pool.aids[1], LAB)
    both = tuple([await box.learn_witness(oobi=pool.oobi(aid)) for aid in pool.aids])

    inherited = box.inherited(witnesses=both)

    assert inherited.tags == (declaring.TESTNET,)
    assert inherited.declared == (pool.aids[1],)
    assert inherited.silent == (pool.aids[0],)


async def test_a_witness_named_twice_is_still_one_witness(box, pool):
    """D4's edge. A repeated designation is a mistake, not two opinions."""
    pool.declare(pool.aids[0], LAB)
    witness = await box.learn_witness(oobi=pool.oobi(pool.aids[0]))

    inherited = box.inherited(witnesses=(witness, witness))

    assert inherited.declared == (witness,)


async def test_an_identifier_with_no_witnesses_inherits_nothing(box):
    """D4's other edge, and the common case for a lockbox that mints offline."""
    inherited = box.inherited(witnesses=())

    assert inherited == declaring.Inherited(tags=(), declared=(), silent=(), unasked=())


# --- D5-D6: what heti has seen, it never unsees ---


async def test_a_witness_that_stops_declaring_is_still_remembered(box, pool):
    """D5. The laundering attack: re-declare as production and every past mint is clean."""
    aid = pool.aids[0]
    pool.declare(aid, LAB)
    await box.learn_witness(oobi=pool.oobi(aid))
    assert box.inherited(witnesses=(aid,)).tags == (declaring.TESTNET,)

    pool.declare(aid, [])
    await box.learn_witness(oobi=pool.oobi(aid))

    assert box.inherited(witnesses=(aid,)).tags == (declaring.TESTNET,)


async def test_the_memory_survives_closing_and_reopening_the_lockbox(home, passcode, pool, recovery):
    """D6. It is a fact about this consumer, so it lives in the home and travels with it."""
    aid = pool.aids[0]
    pool.declare(aid, LAB)
    with produce.Lockbox.create(path=home, passcode=passcode, timeout=8.0, recovery=recovery) as opened:
        await opened.learn_witness(oobi=pool.oobi(aid))
        assert opened.inherited(witnesses=(aid,)).tags == (declaring.TESTNET,)

    with produce.Lockbox.open(path=home, passcode=passcode, timeout=8.0) as reopened:
        assert reopened.inherited(witnesses=(aid,)).tags == (declaring.TESTNET,)


async def test_a_memory_heti_cannot_read_stops_the_act_and_names_the_file(box, pool):
    """D9. Silently forgetting is exactly the laundering the memory exists to prevent."""
    with open(declaring.memory_file(home=box.path), "w", encoding="utf-8") as sink:
        sink.write("{not json at all")

    with pytest.raises(errors.BakoboError) as raised:
        box.inherited(witnesses=(pool.aids[0],))

    assert raised.value.code == errors.DECLARATIONS_UNREADABLE.code
    assert declaring.MEMORY_FILE in str(raised.value)


async def test_a_memory_of_the_wrong_shape_is_refused_too(box, pool):
    """D9's other half: valid JSON saying something heti never wrote."""
    with open(declaring.memory_file(home=box.path), "w", encoding="utf-8") as sink:
        json.dump({"witnesses": ["not", "a", "mapping"]}, sink)

    with pytest.raises(errors.BakoboError):
        box.inherited(witnesses=(pool.aids[0],))


# --- D7-D8: the declaration is somebody else's bytes, so it is bounded ---


def test_a_declaration_of_too_many_tags_admits_none_of_them():
    """D7. Size before shape: a flood is refused whole rather than truncated silently."""
    flood = [f"vendor.tag-{which}" for which in range(declaring.MAX_TAGS + 1)]

    assert declaring.admitted(tags=flood) == ()


def test_a_declaration_keeps_the_names_that_are_names_and_drops_the_rest():
    """D8. An unrecognized bare name passes through opaquely; a malformed one is not a name."""
    admitted = declaring.admitted(tags=
        [declaring.TESTNET, "bakobo.pool", "NOT LOWERCASE", "9leading-digit", "", 7,
         "x" * (declaring.MAX_TAG_LENGTH + 1)]
    )

    assert admitted == ("bakobo.pool", declaring.TESTNET)


def test_an_absent_declaration_is_no_tags_at_all():
    """D8's edge, and the state every witness in the world is in today."""
    assert declaring.admitted(tags=None) == ()


def test_a_memory_larger_than_heti_writes_is_refused_before_it_is_parsed(tmp_path):
    """D7's sibling on this lockbox's own file: size first, and before json.loads."""
    home = str(tmp_path)
    with open(declaring.memory_file(home=home), "w", encoding="utf-8") as sink:
        sink.write(" " * (declaring.MEMORY_CAP + 1))

    with pytest.raises(errors.BakoboError) as raised:
        declaring.remembered(home=home)

    assert raised.value.code == errors.DECLARATIONS_UNREADABLE.code


def test_a_memory_the_filesystem_will_not_hand_over_is_the_filesystem_s_refusal(tmp_path):
    """The other failure, and it is not the same one: the file never opened."""
    home = str(tmp_path)
    os.mkdir(declaring.memory_file(home=home))  # a directory where the file belongs

    with pytest.raises(errors.BakoboError) as raised:
        declaring.remembered(home=home)

    assert raised.value.code == errors.FILESYSTEM_REFUSED.code


def test_a_lockbox_that_has_seen_nothing_remembers_nothing(tmp_path):
    """Every lockbox made before this existed, and every one that has met no declaring witness."""
    assert declaring.remembered(home=str(tmp_path)) == {}


def test_remembering_what_is_already_remembered_writes_nothing(tmp_path):
    """A mint against the same witness twice is one act repeated, not two records."""
    home = str(tmp_path)
    declaring.remember(home=home, seen={"Bwit": (declaring.TESTNET,)})
    before = os.stat(declaring.memory_file(home=home))

    declaring.remember(home=home, seen={"Bwit": (declaring.TESTNET,)})

    assert os.stat(declaring.memory_file(home=home)).st_mtime_ns == before.st_mtime_ns


def test_remembering_unions_rather_than_replacing(tmp_path):
    """A second declaration adds to what was seen; it never takes a tag away."""
    home = str(tmp_path)
    declaring.remember(home=home, seen={"Bwit": (declaring.TESTNET,)})

    declaring.remember(home=home, seen={"Bwit": ("bakobo.pool",)})

    assert declaring.remembered(home=home) == {"Bwit": ("bakobo.pool", declaring.TESTNET)}


def test_a_memory_heti_cannot_write_is_the_filesystem_s_refusal(tmp_path):
    """Nothing is half-written: the temporary file goes and the caller hears why."""
    home = str(tmp_path / "gone")

    with pytest.raises(errors.BakoboError) as raised:
        declaring.remember(home=home, seen={"Bwit": (declaring.TESTNET,)})

    assert raised.value.code == errors.FILESYSTEM_REFUSED.code


async def test_an_entry_written_down_rather_than_resolved_inherits_nothing(box):
    """A contact with no key state has no witness set, and heti will not invent one (@93zcwvcs)."""
    written = box.remember(aid="BGKV4jTP0knoGNmTsbgLR0NNqMh7i68QhhSbHHw6G1tl", alias="somebody")

    assert written.inherited == declaring.Inherited(tags=(), declared=(), silent=(), unasked=())


def test_a_write_that_fails_part_way_leaves_no_temporary_behind(tmp_path, monkeypatch):
    """The rename is the atomic step, so a failure at it is the one that can strand a file.

    Injected at ``os.replace`` rather than contrived from the filesystem: every natural way to make
    the rename fail — a directory where the file belongs, an unwritable home — is refused earlier,
    when the memory is read back or the temporary is created, so the branch is unreachable from
    outside. What it guards is a lockbox slowly filling with hidden half-written files that nothing
    would ever mention.
    """
    home = str(tmp_path)
    monkeypatch.setattr(declaring.os, "replace",
                        lambda *args: (_ for _ in ()).throw(OSError(13, "Permission denied")))

    with pytest.raises(errors.BakoboError) as raised:
        declaring.remember(home=home, seen={"Bwit": (declaring.TESTNET,)})

    assert raised.value.code == errors.FILESYSTEM_REFUSED.code
    assert os.listdir(home) == []
