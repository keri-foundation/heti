"""The anchored-consume contract's data types (`this.i` @nh3txp, @4ixjgb, @hba6o7, @tynop7).

Structural tests: these carry no logic beyond `Evidence.stream` and `KeyState.abandoned`, but the
shapes themselves are the contract two other repos will write against, so the shape is the thing
under test.
"""

import dataclasses

import pytest

from heti.anchored.consume import (
    Agreement,
    AnchoredVerdict,
    Evidence,
    KeyState,
    Segment,
    Source,
)

_AID = "EBol0q3I4pcocYRAVPoCqZFg2g2boc_xXwNHzDMZHa6l"
_WIT = "BIqI4910CfGV_VLbLTy6XXLKZwm_HZQSG_N0iAG0D29c"


def _source(**kwargs):
    return Source(**{"aid": _WIT, "first_hand": True, "fn": 0, "observed_at": "", **kwargs})


def _key_state(**kwargs):
    return KeyState(**{
        "aid": _AID, "sn": 2, "said": "E" + "a" * 43, "keys": ("D" + "b" * 43,),
        "threshold": "1", "next_keys": ("E" + "c" * 43,), "next_threshold": "1",
        "witnesses": (_WIT,), "witness_threshold": 1, "traits": (), "delegator": None,
        "established_at": "E" + "d" * 43, "establishment_ilk": "rot", **kwargs,
    })


@pytest.mark.parametrize(
    "value",
    [_source(), Segment(stream=b"", source=None), Evidence(parts=()), _key_state(),
     Agreement(threshold=1, agreed=(), lagging=(), duplicitous=(), silent=())],
    ids=["Source", "Segment", "Evidence", "KeyState", "Agreement"],
)
def test_every_type_crossing_the_boundary_is_a_frozen_dataclass(value):
    assert dataclasses.is_dataclass(value)
    with pytest.raises(dataclasses.FrozenInstanceError):
        value.aid = "tampered"


# --- Evidence: one segment per source (@4ixjgb) ---

def test_stream_is_the_segments_concatenated_in_order():
    evidence = Evidence(parts=(
        Segment(stream=b"-_AAACAAfirst", source=_source()),
        Segment(stream=b"-_AAACAAsecond", source=_source()),
    ))
    assert evidence.stream == b"-_AAACAAfirst-_AAACAAsecond"


def test_empty_evidence_has_an_empty_stream():
    assert Evidence(parts=()).stream == b""


def test_a_segment_may_have_no_source_at_all():
    # Relayed and unendorsed: the bytes still verify, but nothing establishes who supplied them,
    # so the segment counts toward no threshold (@4ixjgb, @hba6o7).
    assert Segment(stream=b"-_AAACAAx", source=None).source is None


def test_a_source_records_whether_heti_observed_the_delivery():
    # first_hand is the distinction @hba6o7 draws: heti sets it, callers must not.
    assert _source(first_hand=True).first_hand is True
    assert _source(first_hand=False).first_hand is False


# --- KeyState: everything heti verified that a verifier acts on (@tynop7) ---

def test_key_state_carries_the_signals_the_spec_makes_a_verifier_act_on():
    state = _key_state()
    for field in ("next_keys", "next_threshold", "traits", "delegator"):
        assert hasattr(state, field), f"KeyState must carry {field} (@tynop7)"


def test_an_empty_next_key_list_means_abandoned():
    # "When the Next, n field value in a Rotation is an empty list, then the associated AID MUST
    # be deemed abandoned" — spec-body.md:340. Derived from the KEL heti just replayed, so it is
    # an integrity fact rather than policy.
    assert _key_state(next_keys=()).abandoned is True


def test_a_live_identifier_is_not_abandoned():
    assert _key_state().abandoned is False


def test_a_root_identifier_has_no_delegator():
    assert _key_state().delegator is None


# --- the verdict ---

def test_a_verdict_has_no_covered_components_unless_a_request_bound_them():
    verdict = AnchoredVerdict(
        aid=_AID, key_state=_key_state(), evidence=Evidence(parts=()),
        agreement=Agreement(threshold=0, agreed=(), lagging=(), duplicitous=(), silent=()),
    )
    assert verdict.covered == ()


def test_a_verdict_carries_the_evidence_it_was_computed_from():
    evidence = Evidence(parts=(Segment(stream=b"-_AAACAAx", source=_source()),))
    verdict = AnchoredVerdict(
        aid=_AID, key_state=_key_state(), evidence=evidence,
        agreement=Agreement(threshold=1, agreed=(_WIT,), lagging=(), duplicitous=(), silent=()),
        covered=("@method", "@path"),
    )
    assert verdict.evidence is evidence
    assert verdict.covered == ("@method", "@path")
