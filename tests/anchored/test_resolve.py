"""Establishing key state from evidence — the operation every other consume call rests on.

heti always verifies (`this.i` @lg5q7y): there is no path that accepts someone else's answer, so
this replays the bytes locally and reports only what the replay established.
"""

import pytest

from heti.anchored import errors
from heti.anchored.consume import AnchoredVerdict, Evidence, resolve_key_state
from heti.testing import Baseline
from heti.testing.mutations import drop_receipts, truncate


@pytest.fixture(scope="module")
def kel():
    return Baseline.inception(witnesses=3, tally=2).interact().rotate()


# --- the happy path ---

def test_resolving_returns_the_state_the_evidence_establishes(kel):
    verdict = resolve_key_state(aid=kel.aid, evidence=kel.evidence())
    assert isinstance(verdict, AnchoredVerdict)
    assert verdict.aid == kel.aid
    assert verdict.key_state.sn == 2
    assert verdict.key_state.witnesses == kel.witnesses
    assert verdict.key_state.witness_threshold == 2


def test_the_verdict_carries_the_evidence_it_was_computed_from(kel):
    evidence = kel.evidence()
    assert resolve_key_state(aid=kel.aid, evidence=evidence).evidence is evidence


def test_resolving_a_key_state_covers_no_request_components(kel):
    assert resolve_key_state(aid=kel.aid, evidence=kel.evidence()).covered == ()


def test_the_key_state_carries_the_signals_a_verifier_acts_on(kel):
    state = resolve_key_state(aid=kel.aid, evidence=kel.evidence()).key_state
    assert state.keys and state.next_keys, "current keys and the pre-rotation commitment"
    assert state.threshold and state.next_threshold
    assert state.delegator is None
    assert state.abandoned is False


# --- what the evidence could not establish ---

def test_no_evidence_at_all_is_a_different_failure_from_bad_evidence(kel):
    with pytest.raises(Exception) as caught:
        resolve_key_state(aid=kel.aid, evidence=Evidence())
    assert caught.value.code == errors.MISSING_EVIDENCE.code


def test_evidence_about_another_identifier_reaches_nothing(kel):
    other = Baseline.inception(salt=b"a-different-one!")
    with pytest.raises(Exception) as caught:
        resolve_key_state(aid=kel.aid, evidence=other.evidence())
    assert caught.value.code == errors.MISSING_KEL.code
    assert caught.value.retryable is True, "gathering the right evidence is the remedy"


def test_evidence_that_stops_short_yields_the_state_it_reached(kel):
    # Truncation is not a forgery: what survives is valid, it just does not reach as far.
    verdict = resolve_key_state(aid=kel.aid, evidence=kel.mutate(truncate()).evidence())
    assert verdict.key_state.sn == 0


def test_unreceipted_events_never_reach_an_accepted_state(kel):
    # keripy fails closed on an under-witnessed log: the events are held, not accepted.
    with pytest.raises(Exception) as caught:
        resolve_key_state(aid=kel.aid, evidence=kel.mutate(drop_receipts()).evidence())
    assert caught.value.code == errors.MISSING_KEL.code


# --- abandonment: reported, never acted on ---

def test_an_abandoned_identifier_still_resolves_and_says_so():
    # "MUST be deemed abandoned" is a verifier obligation derived from the KEL heti just replayed,
    # so heti reports it. Refusing to answer would be a policy heti has no seam for (@tynop7).
    kel = Baseline.inception(witnesses=1, tally=1).abandon()
    verdict = resolve_key_state(aid=kel.aid, evidence=kel.evidence())
    assert verdict.key_state.abandoned is True
    assert verdict.key_state.next_keys == ()


# --- agreement over the sources that supplied it ---

def test_one_source_that_establishes_the_state_agrees(kel):
    agreement = resolve_key_state(aid=kel.aid, evidence=kel.evidence(sources=("BOne",))).agreement
    assert agreement.agreed == ("BOne",)
    assert agreement.lagging == ()
    assert agreement.silent == ()


def test_a_source_supplying_less_than_another_is_lagging(kel):
    evidence = Evidence(parts=(
        kel.segment(source_aid="BAhead"),
        kel.mutate(truncate()).segment(source_aid="BBehind"),
    ))
    agreement = resolve_key_state(aid=kel.aid, evidence=evidence).agreement
    assert agreement.agreed == ("BAhead",)
    assert agreement.lagging == ("BBehind",)


def test_a_lagging_majority_never_outvotes_one_valid_rotation(kel):
    # @3j4skx: the verdict's state is the highest-sn state cryptographically valid on its own
    # evidence. A KEL is not a ballot, and threshold governs duplicity and omission confidence.
    behind = kel.mutate(truncate())
    evidence = Evidence(parts=(
        behind.segment(source_aid="BOne"),
        behind.segment(source_aid="BTwo"),
        kel.segment(source_aid="BThree"),
    ))
    verdict = resolve_key_state(aid=kel.aid, evidence=evidence)
    assert verdict.key_state.sn == 2, "the furthest valid state wins, not the popular one"
    assert verdict.agreement.agreed == ("BThree",)
    assert verdict.agreement.lagging == ("BOne", "BTwo")


def test_an_unattributed_segment_verifies_but_counts_toward_no_threshold(kel):
    # @4ixjgb: the bytes are the bytes. What is missing is any basis for saying who supplied them.
    verdict = resolve_key_state(aid=kel.aid, evidence=kel.evidence(sources=(None,)))
    assert verdict.key_state.sn == 2
    assert verdict.agreement.agreed == ()


def test_a_threshold_the_sources_cannot_meet_is_refused(kel):
    with pytest.raises(Exception) as caught:
        resolve_key_state(aid=kel.aid, evidence=kel.evidence(sources=("BOne",)), threshold=2)
    assert caught.value.code == errors.PENDING_AGREEMENT.code
    assert caught.value.retryable is True


def test_a_met_threshold_reports_every_source_that_met_it(kel):
    verdict = resolve_key_state(
        aid=kel.aid, evidence=kel.evidence(sources=("BOne", "BTwo")), threshold=2,
    )
    assert verdict.agreement.threshold == 2
    assert verdict.agreement.agreed == ("BOne", "BTwo")


def test_a_relayed_segment_cannot_yet_be_counted(kel):
    # Until the endorsement attachment format is pinned (tick 6mov), only first-hand provenance
    # establishes a source, so a relayed segment is fail-closed rather than trusted (@hba6o7).
    evidence = kel.evidence(sources=("BRelay",), first_hand=False)
    assert resolve_key_state(aid=kel.aid, evidence=evidence).agreement.agreed == ()


# --- delegated identifiers: refused, not half-verified (@axzxac) ---

def test_a_delegated_identifier_is_refused_by_name():
    delegated = Baseline.inception(witnesses=1, tally=1).delegate()
    with pytest.raises(Exception) as caught:
        resolve_key_state(aid=delegated.aid, evidence=delegated.evidence())
    assert caught.value.code == errors.UNSUPPORTED_DELEG_AID.code
    assert caught.value.retryable is False, "more evidence will not make heti able to do this"


def test_the_alternative_to_refusing_is_a_permanently_retryable_error():
    """What v1 would otherwise hand a caller: `.r` for a question heti can never answer.

    keripy escrows a delegated inception until its approving seal arrives, so a delegatee's KEL
    alone establishes nothing. Fail-closed, but a liveness trap for a caller who believes the code.
    """
    delegated = Baseline.inception(witnesses=1, tally=1).delegate()
    with pytest.raises(Exception) as caught:
        resolve_key_state(aid=delegated.aid, evidence=delegated.unapproved().evidence())
    assert caught.value.code == errors.MISSING_KEL.code
    assert caught.value.retryable is True
