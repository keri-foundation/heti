"""Witness designation, decided from the request alone (plan rows M5, M10–M14 and R7–R12).

Every fault here is decidable by inspecting what the caller named, so every one of them is refused
before an event exists and before anybody is asked anything. That is the standard's own boundary
for ``e.input.``, and it is why these codes share the parent ``e.input.format.witness.``
(`this.i` @60sgyvuq).

heti computes no threshold on a caller's behalf, so a designated set with no toad is a programmer
error rather than a number heti invents (@0wrjurj0). These tests are the record of that refusal,
and of the one place a threshold travels by itself: a rotation that says nothing about the
threshold carries forward what the facet already had, and is refused rather than quietly lowered
when the new set can no longer meet it.

Hypothesis appears here and in no other produce test, on the terms `docs/history/produce-tdd.md` §4 sets.
Witness-set arithmetic is where an off-by-one hides and is the only part of this half a generator
can reach without duplicating a signer. The AIDs it draws are real ones made with keripy, so the
generator cannot drift from what a witness's identifier actually looks like.
"""

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st
from keri.core import signing

from heti.anchored.produce import designation, errors
from heti.errors import BakoboError


def witness():
    """A real non-transferable AID, made rather than invented, so it cannot drift from the truth."""
    return signing.Signer(transferable=False).verfer.qb64


def rotatable():
    """A real AID whose keys can rotate — precisely the thing a witness must not be."""
    return signing.Signer(transferable=True).verfer.qb64


MALFORMED = {
    "nothing at all": "",
    "no derivation code": "not-an-aid",
    "cut short": "B" + "A" * 10,
    "trailing rubbish": "B" + "A" * 43 + "ZZZZ",
    "outside base64": "B" + "A" * 42 + "!",
}
"""Five ways to be unreadable. The last two are keripy's own two failure families, measured rather
than assumed: a short or unknown code raises from keripy, while bad base64 raises from the codec
underneath it, and the trailing-rubbish case is accepted by ``Prefixer`` and has to be caught by
comparing what came back against what was handed in."""


# --- M5, M10, M11: the threshold ---

def test_a_designation_comes_back_as_stated_when_nothing_is_wrong_with_it():
    """The accepted arm of M5 and M10: heti changes nothing it did not have to refuse."""
    named = [witness(), witness()]
    assert designation.designate(witnesses=named, toad=2) == (tuple(named), 2)
    assert designation.designate(witnesses=iter(named), toad=1) == (tuple(named), 1)


def test_a_threshold_above_the_witness_count_is_refused(raises_code):
    """M5. A threshold these witnesses can never meet is a designation that can never complete."""
    with raises_code(errors.BAD_TOAD):
        designation.designate(witnesses=[witness(), witness()], toad=3)


def test_a_threshold_of_nought_over_designated_witnesses_is_refused(raises_code):
    """M10. Witnesses no threshold requires are decoration, and keripy's own bound forbids it."""
    with raises_code(errors.BAD_TOAD):
        designation.designate(witnesses=[witness()], toad=0)


def test_no_witnesses_and_no_threshold_is_the_one_posture_that_needs_neither():
    """M9's other arm. With nothing to threshold, nought is the only answer there is."""
    assert designation.designate(witnesses=(), toad=None) == ((), 0)
    assert designation.designate(witnesses=(), toad=0) == ((), 0)


def test_designating_witnesses_without_a_threshold_is_a_programmer_error():
    """M9. heti computes no threshold for the caller; it is a security decision (@0wrjurj0)."""
    with pytest.raises(TypeError):
        designation.designate(witnesses=[witness()], toad=None)


@pytest.mark.parametrize(
    "toad", [1.0, "2", True, False, -1], ids=["float", "str", "true", "false", "negative"],
)
def test_a_threshold_that_is_not_a_whole_count_is_a_programmer_error(toad):
    """M11. ``True`` is an ``int`` in Python and is no threshold, so bools are refused by name."""
    with pytest.raises(TypeError):
        designation.designate(witnesses=(), toad=toad)


# --- M12, M13, M14: the witnesses themselves ---

@pytest.mark.parametrize("named", MALFORMED.values(), ids=MALFORMED)
def test_a_malformed_witness_is_refused_before_any_network_call(named, raises_code):
    """M14. An AID that cannot be read cannot be reached, and reading it costs nothing."""
    with raises_code(errors.MALFORMED_WITNESS):
        designation.designate(witnesses=[named], toad=1)


def test_a_transferable_witness_is_refused_before_anything_is_created(raises_code):
    """M13. A receipt is worth something only if the key that signed it can be recovered from the
    identifier itself, which rotation destroys — and the AID's own derivation code says so."""
    with raises_code(errors.TRANSFERABLE_WITNESS):
        designation.designate(witnesses=[witness(), rotatable()], toad=2)


def test_a_witness_named_twice_is_refused(raises_code):
    """M12. Counted twice it would meet a threshold one machine can meet alone."""
    twice = witness()
    with raises_code(errors.DUPLICATE_WITNESS):
        designation.designate(witnesses=[twice, witness(), twice], toad=2)


@pytest.mark.parametrize("named", [7, b"BAAA", None, ["nested"]])
def test_a_witness_that_is_not_a_string_is_a_programmer_error(named):
    """E5. A caller who passed the wrong type made a mistake no wire-facing code should name."""
    with pytest.raises(TypeError):
        designation.designate(witnesses=[named], toad=1)


def test_a_single_string_is_not_a_list_of_witnesses():
    """A ``str`` iterates into characters, so without this guard one AID would be read as
    forty-four malformed ones and answered with a wire-facing code (@cohnne)."""
    with pytest.raises(TypeError):
        designation.designate(witnesses=witness(), toad=1)


# --- R6, R7: what a rotation carries forward ---

def test_a_rotation_that_says_nothing_carries_the_designation_forward_unchanged():
    """R6's arithmetic half. Silence about witnesses means the facet keeps the ones it has."""
    current = (witness(), witness())
    assert designation.redesignate(current=current, current_toad=2) == (current, 2)


def test_cutting_a_witness_removes_it_and_keeps_the_threshold_the_facet_had():
    """R7. The cut witness is gone from the resulting set and the rest are in their original
    order, because a designation is a sequence the event records verbatim."""
    first, second, third = witness(), witness(), witness()
    resulting = designation.redesignate(
        current=(first, second, third), current_toad=2, cuts=[second],
    )
    assert resulting == ((first, third), 2)


def test_adding_a_witness_widens_the_set_and_keeps_the_threshold_the_facet_had():
    """R2's arithmetic half. Adds land after what was kept, and a threshold the wider set still
    meets travels forward untouched."""
    current, fresh = (witness(),), witness()
    assert designation.redesignate(current=current, current_toad=1, adds=[fresh]) == (
        (*current, fresh), 1,
    )


# --- R8, R9: cuts that contradict something ---

def test_cutting_a_witness_the_facet_never_designated_is_refused(raises_code):
    """R8. There is nothing to cut, and a rotation that silently did nothing would still consume
    the sequence number and the caller's belief that something changed."""
    with raises_code(errors.UNDESIGNATED_WITNESS):
        designation.redesignate(current=(witness(),), current_toad=1, cuts=[witness()])


def test_cutting_and_adding_one_witness_in_a_single_rotation_is_refused(raises_code):
    """R9. The result depends on an order neither side should be relying on."""
    both = witness()
    with raises_code(errors.WITNESS_CUT_AND_ADDED):
        designation.redesignate(
            current=(both, witness()), current_toad=2, cuts=[both], adds=[both],
        )


def test_the_self_contradiction_is_named_before_the_facet_is_even_consulted(raises_code):
    """R9 outranks R8 when both apply, because a request that contradicts itself is wrong on its
    own terms and needs no comparison against what the facet currently has."""
    both = witness()
    with raises_code(errors.WITNESS_CUT_AND_ADDED):
        designation.redesignate(current=(), current_toad=0, cuts=[both], adds=[both])


# --- adds are a designation, and are judged as one ---

def test_an_add_is_validated_exactly_as_a_fresh_designation_is(raises_code):
    """R2's unhappy arms. A witness arriving by rotation is no more trustworthy than one arriving
    at mint, so the same code decides both rather than a second copy of it drifting."""
    with raises_code(errors.MALFORMED_WITNESS):
        designation.redesignate(current=(), current_toad=0, adds=["not-an-aid"], toad=1)
    with raises_code(errors.TRANSFERABLE_WITNESS):
        designation.redesignate(current=(), current_toad=0, adds=[rotatable()], toad=1)


def test_adding_a_witness_the_facet_already_designates_is_refused(raises_code):
    """The rotation face of M12: a set that names one witness twice meets its threshold with one
    machine, whether the repetition arrived in one call or across two."""
    already = witness()
    with raises_code(errors.DUPLICATE_WITNESS):
        designation.redesignate(current=(already,), current_toad=1, adds=[already], toad=1)


def test_adding_the_same_witness_twice_in_one_rotation_is_refused(raises_code):
    """M12 again, within the adds alone."""
    twice = witness()
    with raises_code(errors.DUPLICATE_WITNESS):
        designation.redesignate(current=(), current_toad=0, adds=[twice, twice], toad=1)


# --- R10, R11, R12: the threshold after the change ---

def test_cutting_every_witness_while_the_threshold_stands_is_refused(raises_code):
    """R10. A threshold of one over no witnesses is a facet that can never publish again."""
    only = witness()
    with raises_code(errors.BAD_TOAD):
        designation.redesignate(current=(only,), current_toad=1, cuts=[only])


def test_cutting_to_no_witnesses_at_all_is_allowed_when_the_threshold_goes_with_them():
    """R11. Witnessless is a posture heti supports and never chooses (@0wrjurj0), so the caller
    has to say the nought out loud."""
    only = witness()
    assert designation.redesignate(
        current=(only,), current_toad=1, cuts=[only], toad=0,
    ) == ((), 0)


def test_a_threshold_above_the_resulting_witness_count_is_refused(raises_code):
    """R12. The count that matters is the one the rotation produces, not the one it started from."""
    with raises_code(errors.BAD_TOAD):
        designation.redesignate(current=(witness(),), current_toad=1, adds=[], toad=2)


def test_a_carried_threshold_the_new_set_cannot_meet_is_refused_rather_than_lowered(raises_code):
    """R10's general case. Silently lowering a threshold weakens the facet's guarantee on the
    caller's behalf, which is the one thing heti will not do with a security knob (@0wrjurj0)."""
    first, second = witness(), witness()
    with raises_code(errors.BAD_TOAD):
        designation.redesignate(current=(first, second), current_toad=2, cuts=[first])


def test_the_first_witness_of_a_witnessless_facet_needs_a_threshold_stated(raises_code):
    """Carrying nought forward onto a designated set would be M10 arrived at by inheritance, so
    the same refusal applies to a threshold heti carried as to one the caller stated."""
    with raises_code(errors.BAD_TOAD):
        designation.redesignate(current=(), current_toad=0, adds=[witness()])


# --- docs/history/produce-tdd.md §4: the arithmetic, over generated sets ---

POOL = tuple(witness() for _ in range(8))
"""Real witness AIDs to draw from. Minting one costs microseconds, but a strategy that made them
per example would put a keypair generator inside Hypothesis's shrinker for no benefit."""


@settings(max_examples=100)
@given(data=st.data())
def test_an_accepted_threshold_is_nought_for_an_empty_set_and_within_the_count_otherwise(data):
    """§4. Over any designation heti accepts, the threshold is between 1 and the number of
    witnesses when there are any, and exactly 0 when there are none."""
    named = data.draw(st.lists(st.sampled_from(POOL), unique=True))
    stated = 0 if not named else data.draw(st.integers(min_value=1, max_value=len(named)))
    witnesses, toad = designation.designate(witnesses=named, toad=stated)

    assert witnesses == tuple(named)
    if witnesses:
        assert 1 <= toad <= len(witnesses)
    else:
        assert toad == 0


@settings(max_examples=200)
@given(data=st.data())
def test_an_accepted_rotation_yields_the_current_set_less_its_cuts_plus_its_adds(data):
    """§4. Over any rotation heti accepts: the cuts were a subset of the current set, the cuts and
    the adds did not intersect, and the resulting set is exactly ``(current - cuts) | adds``.

    A refusal is the business of the example-based rows above, so this reads as an implication and
    lets one go by. What it must never let go by is an accepted result that breaks the arithmetic.
    """
    current = data.draw(st.lists(st.sampled_from(POOL), unique=True))
    cuts = data.draw(st.lists(st.sampled_from(POOL), unique=True, max_size=3))
    outside = [aid for aid in POOL if aid not in current]
    adds = data.draw(st.lists(st.sampled_from(outside), unique=True)) if outside else []
    current_toad = 0 if not current else data.draw(
        st.integers(min_value=1, max_value=len(current)),
    )
    stated = data.draw(st.integers(min_value=0, max_value=len(POOL)))

    try:
        resulting, toad = designation.redesignate(
            current=tuple(current), current_toad=current_toad, cuts=cuts, adds=adds, toad=stated,
        )
    except BakoboError:
        return

    assert set(cuts) <= set(current)
    assert not set(cuts) & set(adds)
    assert set(resulting) == (set(current) - set(cuts)) | set(adds)
    assert len(resulting) == len(set(resulting))
    assert (toad == 0) == (not resulting)
    assert toad <= len(resulting)
