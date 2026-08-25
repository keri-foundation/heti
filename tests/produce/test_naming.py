"""How an address-book entry is named (plan group `N`), and what heti remembers about it.

`this.i` @8t5uez4y: heti stores *who* an identifier is for, in what *role*, in what *scope*, and
renders the alias from those parts. The library is where they live (@8eunte04) — beside the alias
and the confirmed decision in keripy's own contact store, rather than in a second store of the
display layer's own, because two stores that must agree is how an alias saying CEO ends up beside
parts saying CFO.

Two properties are under guard here and neither is about COIA, which this layer has never heard of.

**The alias and its parts move together or not at all.** One mutator takes both, so there is no
call that can leave a rendering disagreeing with what it was rendered from. A rename that supplies
only a string is not half an update — it is a complete one that says this entry has no parts, which
is the state every alias in every existing lockbox is already in and the one a person who insists
on their own label stays in.

**Reflexivity is stated, never inferred.** An entry whose subject is the lockbox's owner records
that as a fact, because the alternative is looking at the string to guess — the method COIA's own
registry rules out, and the fact that decides whether the unverified flag may be written at all.

The flags themselves are opaque text here. The library stores what it is handed and never reads a
digit, which is the alias quarantine (@9z0gf872) holding at the storage layer: what heti produces
and verifies must not be reachable from a nickname, so this plane may not know what one means.
"""

import pytest

from heti.anchored import produce
from heti.anchored.produce import errors

NONE = dict(witnesses=(), toad=0)


@pytest.fixture
def box(home, passcode):
    with produce.Lockbox.create(path=home, passcode=passcode, timeout=8.0) as opened:
        yield opened


@pytest.fixture
async def mine(box):
    """One of this lockbox's own identifiers, minted offline and named the old way."""
    return await box.mint(alias="whoever", **NONE)


# --- N1: an entry that has never been given parts ---


async def test_an_entry_starts_partless_with_only_the_string_it_was_given(mine) -> None:
    """N1. Every alias in every lockbox made before this existed is in exactly this state."""
    named = mine.naming
    assert named.alias == "whoever"
    assert named.who == ""
    assert named.role == ""
    assert named.scope == ""
    assert named.reflexive is False
    assert named.flags == ""
    assert named.parted is False


async def test_an_entry_with_no_alias_at_all_is_still_readable(box) -> None:
    """A facet minted without a name has nothing in any of the fields, and answering with a
    Naming full of empties is what lets a caller ask one question instead of two."""
    facet = await box.mint(**NONE)
    assert facet.naming.alias is None
    assert facet.naming.parted is False


# --- N2: the single mutator ---


async def test_the_parts_and_the_rendering_are_written_in_one_call(mine) -> None:
    """N2. @8eunte04's whole point: neither can be updated without the other."""
    mine.rename(alias="cecilia-as-ceo-at-acme", who="Cecilia", role="CEO", scope="Acme")

    named = mine.naming
    assert named.alias == "cecilia-as-ceo-at-acme"
    assert (named.who, named.role, named.scope) == ("Cecilia", "CEO", "Acme")
    assert named.parted is True


async def test_the_scope_is_optional_because_a_context_may_be_unconstrained(mine) -> None:
    mine.rename(alias="fred-as-cofounder", who="Fred", role="cofounder")
    assert mine.naming.parted is True
    assert mine.naming.scope == ""


async def test_a_reflexive_entry_records_that_it_is_one(mine) -> None:
    """The subject is the owner, so there is no name to keep: the pronoun belongs to whatever
    language renders it, and freezing one here would freeze the language with it."""
    mine.rename(alias="me-as-ceo-at-acme", role="CEO", scope="Acme", reflexive=True)

    named = mine.naming
    assert named.reflexive is True
    assert named.who == ""
    assert named.parted is True


async def test_renaming_with_a_string_alone_makes_an_entry_partless(mine) -> None:
    """The property that closes the drift. A free-string rename is a complete statement — this
    entry is now a label nobody can render — and never a rendering left over from parts that are
    still in the store saying something else."""
    mine.rename(alias="cecilia-as-ceo-at-acme", who="Cecilia", role="CEO", scope="Acme")
    mine.rename(alias="Ceci")

    named = mine.naming
    assert named.alias == "Ceci"
    assert (named.who, named.role, named.scope, named.reflexive) == ("", "", "", False)
    assert named.parted is False


async def test_dropping_the_alias_drops_the_parts_with_it(mine) -> None:
    mine.rename(alias="cecilia-as-ceo-at-acme", who="Cecilia", role="CEO", scope="Acme")
    mine.rename(alias=None)
    assert mine.naming.alias is None
    assert mine.naming.parted is False


# --- N3: what the mutator refuses ---


async def test_parts_without_a_rendering_are_refused(mine) -> None:
    """Parts with no alias would be exactly the disagreement the single mutator exists to
    prevent, arriving through the mutator itself."""
    with pytest.raises(TypeError, match="alias"):
        mine.rename(alias=None, who="Cecilia", role="CEO")


async def test_a_role_needs_either_a_subject_or_the_reflexive_mark(mine) -> None:
    with pytest.raises(TypeError, match="who"):
        mine.rename(alias="as-ceo", role="CEO")


async def test_a_subject_and_the_reflexive_mark_together_are_refused(mine) -> None:
    """Reflexive means the subject is the owner, so naming somebody else as well is a caller
    saying two incompatible things in one call."""
    with pytest.raises(TypeError, match="reflexive"):
        mine.rename(alias="cecilia-as-ceo", who="Cecilia", role="CEO", reflexive=True)


@pytest.mark.parametrize(
    "given",
    [
        dict(who="Cecilia"),
        dict(scope="Acme"),
        dict(reflexive=True),
        dict(who="Cecilia", scope="Acme"),
    ],
)
async def test_a_part_other_than_the_role_is_refused_without_one(mine, given: dict) -> None:
    """The role is what makes an entry parted, because it is the part COIA cannot do without —
    an alias with no role discriminates nothing. Anything else arriving alone is half an
    update, and half an update is what this signature exists to make unsayable."""
    with pytest.raises(TypeError, match="role"):
        mine.rename(alias="something", **given)


@pytest.mark.parametrize(
    "given",
    [
        dict(alias=7),
        dict(alias="a", who=7, role="CEO"),
        dict(alias="a", who="C", role=7),
        dict(alias="a", who="C", role="CEO", scope=7),
        dict(alias="a", flags=7),
        dict(alias="a", who="C", role="CEO", reflexive="yes"),
    ],
)
async def test_a_value_of_the_wrong_type_is_a_programming_error(mine, given: dict) -> None:
    with pytest.raises(TypeError):
        mine.rename(**given)


# --- N4: flags, stored and never read ---


async def test_flags_are_stored_beside_the_entry_and_returned_unchanged(mine) -> None:
    """Opaque text. The library never reads a digit — what one means is the display layer's,
    and the quarantine is what keeps it there."""
    mine.rename(alias="bob-as-payee,96", who="Bob", role="payee", flags="96")
    assert mine.naming.flags == "96"


async def test_a_partless_alias_may_carry_flags(mine) -> None:
    """@8t5uez4y: if and only if the person put them there. The library's part of that rule is
    simply not to require parts before it will store a flag."""
    mine.rename(alias="Ceci,0", flags="0")
    assert mine.naming.parted is False
    assert mine.naming.flags == "0"


async def test_a_rename_that_says_nothing_about_flags_clears_them(mine) -> None:
    """Every field this mutator governs is stated on every call, because a merge would let one
    call leave a flag standing that the alias it just wrote no longer shows."""
    mine.rename(alias="bob-as-payee,96", who="Bob", role="payee", flags="96")
    mine.rename(alias="bob-as-payee", who="Bob", role="payee")
    assert mine.naming.flags == ""


# --- N5: the acceptance record ---


async def test_an_entry_accepts_nothing_until_somebody_says_so(mine) -> None:
    assert mine.accepted_weaknesses == ""


async def test_what_was_accepted_is_remembered_and_replaced_whole(mine) -> None:
    """COIA §6.4 requires an implementation to have a policy for when the unfit flag is re-set,
    and a policy needs to know which weaknesses were already accepted. What a weakness is called
    is the display layer's; this stores the answer and never reads it."""
    mine.accept_weaknesses(record="witnesses,toad")
    assert mine.accepted_weaknesses == "witnesses,toad"
    mine.accept_weaknesses(record="witnesses")
    assert mine.accepted_weaknesses == "witnesses"
    mine.accept_weaknesses(record="")
    assert mine.accepted_weaknesses == ""


async def test_an_acceptance_of_the_wrong_type_is_a_programming_error(mine) -> None:
    with pytest.raises(TypeError):
        mine.accept_weaknesses(record=7)


# --- N6: it is one store, and it persists ---


async def test_naming_survives_closing_and_reopening_the_lockbox(home, passcode) -> None:
    """The parts are in the contact store inside the home, so a backup carries them for the same
    reason it carries everything else: it carries the whole home."""
    with produce.Lockbox.create(path=home, passcode=passcode, timeout=8.0) as box:
        facet = await box.mint(alias="x", **NONE)
        facet.rename(alias="me-as-ceo-at-acme", role="CEO", scope="Acme", reflexive=True)
        facet.accept_weaknesses(record="witnesses")
        aid = facet.aid

    with produce.Lockbox.open(path=home, passcode=passcode, timeout=8.0) as reopened:
        named = reopened.facet(aid=aid).naming
        assert named.alias == "me-as-ceo-at-acme"
        assert (named.role, named.scope, named.reflexive) == ("CEO", "Acme", True)
        assert named.who == ""
        assert reopened.facet(aid=aid).accepted_weaknesses == "witnesses"


async def test_somebody_elses_entry_is_named_the_same_way(box) -> None:
    """One book, both kinds. A contact written down rather than resolved reaches the parts
    through the same door, because @9ezdh7cn made them the same kind of thing."""
    from keri.core import signing

    aid = signing.Salter(raw=b"a witness aid---").signers(
        count=1, transferable=False)[0].verfer.qb64
    contact = box.remember(aid=aid, alias="the notary")
    contact.rename(alias="wanda-as-witness,0", who="Wanda", role="witness", flags="0")

    named = contact.naming
    assert named.parted is True
    assert (named.who, named.role, named.flags) == ("Wanda", "witness", "0")
    assert box.facet(alias="wanda-as-witness,0").aid == aid


async def test_a_closed_lockbox_answers_nothing_about_naming(home, passcode) -> None:
    """The standing rule for every read: a facet held across a close says so rather than
    answering from a stale copy."""
    with produce.Lockbox.create(path=home, passcode=passcode, timeout=8.0) as box:
        facet = await box.mint(alias="x", **NONE)

    with pytest.raises(errors.BakoboError):
        facet.naming
    with pytest.raises(errors.BakoboError):
        facet.accepted_weaknesses
    with pytest.raises(errors.BakoboError):
        facet.accept_weaknesses(record="witnesses")
    with pytest.raises(errors.BakoboError):
        facet.rename(alias="y")
