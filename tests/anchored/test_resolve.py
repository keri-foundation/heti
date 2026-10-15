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


def test_unreceipted_events_are_named_as_awaiting_witnesses(kel):
    """keripy fails closed on an under-witnessed log, and says so in its escrows.

    The reason does not survive `parse`, but the *state* does: keripy files an event it cannot
    accept into the escrow that names why. Reading that reports a fact about the database rather
    than a guess about control flow.
    """
    with pytest.raises(Exception) as caught:
        resolve_key_state(aid=kel.aid, evidence=kel.mutate(drop_receipts()).evidence())
    assert caught.value.code == errors.PENDING_WITNESS.code
    assert caught.value.retryable is True, "more receipts may yet arrive"


def test_an_event_whose_predecessor_is_missing_is_named_as_out_of_order(kel):
    """Every event validly signed and validly receipted, and none of them acceptable.

    Withholding the inception leaves the rest chaining from something never supplied — a different
    obstacle from a witness shortfall, with a different remedy, so it gets a different code.
    """
    from heti.testing.mutations import drop_event

    with pytest.raises(Exception) as caught:
        resolve_key_state(aid=kel.aid, evidence=kel.mutate(drop_event(index=0)).evidence())
    assert caught.value.code == errors.PENDING_ESCROW.code
    assert caught.value.retryable is True
    assert "1" in caught.value.detail, "it names where the gap starts"


def test_evidence_for_an_identifier_never_seen_at_all_is_simply_missing(kel):
    other = Baseline.inception(salt=b"a-stranger-here!")
    with pytest.raises(Exception) as caught:
        resolve_key_state(aid=kel.aid, evidence=other.evidence())
    assert caught.value.code == errors.MISSING_KEL.code, (
        "nothing was held back — there is simply no evidence about this identifier"
    )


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


def test_unattributed_evidence_cannot_hide_a_later_attributed_source(kel):
    """An uncountable first segment must not prevent a later source meeting the threshold."""
    evidence = kel.evidence(sources=(None, "BOne"))
    verdict = resolve_key_state(aid=kel.aid, evidence=evidence, threshold=1)
    assert verdict.agreement.agreed == ("BOne",)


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


def test_one_source_counts_once_however_many_segments_it_supplied(kel):
    """``threshold`` is how many sources independently establish the state, so two segments from
    one witness are one source. Two watchers configured for the same witness produced exactly this,
    and met a threshold of two on one witness's word (codex, 2026-09-26 health review)."""
    twice = kel.evidence(sources=("BOne", "BOne"))
    with pytest.raises(Exception) as caught:
        resolve_key_state(aid=kel.aid, evidence=twice, threshold=2)
    assert caught.value.code == errors.PENDING_AGREEMENT.code
    assert resolve_key_state(aid=kel.aid, evidence=twice).agreement.agreed == ("BOne",)


@pytest.mark.parametrize("order", ["behind first", "ahead first"])
def test_a_source_that_establishes_the_state_anywhere_is_never_also_lagging(kel, order):
    """One witness, two segments reaching different valid points — two watchers straddling a
    rotation. Agreement supersedes lagging in either order: a source that established the state
    did not withhold it, and a source appears in one list only (Copilot, PR #24)."""
    parts = (kel.mutate(truncate()).segment(source_aid="BOne"), kel.segment(source_aid="BOne"))
    evidence = Evidence(parts=parts if order == "behind first" else parts[::-1])
    agreement = resolve_key_state(aid=kel.aid, evidence=evidence).agreement
    assert agreement.agreed == ("BOne",)
    assert agreement.lagging == ()


def test_a_relayed_segment_cannot_yet_be_counted(kel):
    # Until the endorsement attachment format is pinned (tick 6mov), only first-hand provenance
    # establishes a source, so a relayed segment is fail-closed rather than trusted (@hba6o7).
    evidence = kel.evidence(sources=("BRelay",), first_hand=False)
    assert resolve_key_state(aid=kel.aid, evidence=evidence).agreement.agreed == ()


# --- duplicity: a refusal, and one no ordering can hide (@d6gxvs) ---

@pytest.fixture(scope="module")
def trunk():
    return Baseline.inception(witnesses=1, tally=1).interact()


def test_a_forked_log_is_refused_rather_than_answered(trunk):
    """The controller has signed two futures, so answering with either would be heti picking one."""
    forked = trunk.rotate().forked_with(trunk.rotate(data=[{"fork": "elsewhere"}]))
    with pytest.raises(Exception) as caught:
        resolve_key_state(aid=forked.aid, evidence=forked.evidence())
    assert caught.value.code == errors.DUPLICITY.code
    assert caught.value.retryable is False, "more evidence cannot unfork a log"
    assert "2" in caught.value.detail, "it names where the history forks"


def test_a_fork_assembled_from_two_sources_is_the_same_finding(trunk):
    # One fact about the identifier, reached by two routes — @3j4skx's rule that duplicity
    # dominates any agreement count, written as control flow.
    evidence = Evidence(parts=(
        trunk.rotate().segment(source_aid="BOne"),
        trunk.rotate(data=[{"fork": "elsewhere"}]).segment(source_aid="BTwo"),
    ))
    with pytest.raises(Exception) as caught:
        resolve_key_state(aid=trunk.aid, evidence=evidence)
    assert caught.value.code == errors.DUPLICITY.code


def test_the_refusal_names_the_sources_that_supplied_the_branches(trunk):
    evidence = Evidence(parts=(
        trunk.rotate().segment(source_aid="BOne"),
        trunk.rotate(data=[{"fork": "elsewhere"}]).segment(source_aid="BTwo"),
    ))
    with pytest.raises(Exception) as caught:
        resolve_key_state(aid=trunk.aid, evidence=evidence)
    assert caught.value.agreement.duplicitous == ("BOne", "BTwo"), (
        "who to stop believing is what a caller acts on"
    )
    assert caught.value.agreement.silent == ()


def test_an_unattributed_fork_names_no_source(trunk):
    forked = trunk.rotate().forked_with(trunk.rotate(data=[{"fork": "elsewhere"}]))
    with pytest.raises(Exception) as caught:
        resolve_key_state(aid=forked.aid, evidence=forked.evidence(sources=(None,)))
    assert caught.value.agreement.duplicitous == (), "nothing establishes who supplied the bytes"


def test_one_source_supplying_both_branches_is_named_alone(trunk):
    forked = trunk.rotate().forked_with(trunk.rotate(data=[{"fork": "elsewhere"}]))
    with pytest.raises(Exception) as caught:
        resolve_key_state(aid=forked.aid, evidence=forked.evidence(sources=("BBoth",)))
    assert caught.value.agreement.duplicitous == ("BBoth",)


# --- superseding recovery, which looks like a fork and is not (E10 against E3) ---

def test_a_superseding_recovery_still_returns_a_verdict(trunk):
    """A rotation may supersede an interaction at one sn. That is lawful, and it forks the log."""
    recovered = trunk.interact().forked_with(trunk.rotate())
    verdict = resolve_key_state(aid=recovered.aid, evidence=recovered.evidence())
    assert verdict.key_state.sn == 2, "the verdict is on the recovered trunk"


def test_a_sequence_number_uses_the_recovery_not_the_displaced_event(trunk):
    recovery = trunk.rotate().interact()
    recovered = trunk.interact().forked_with(recovery)
    evidence = recovered.evidence()

    at_recovery = resolve_key_state(aid=trunk.aid, evidence=evidence, as_of=2).key_state
    after_recovery = resolve_key_state(aid=trunk.aid, evidence=evidence, as_of=3).key_state
    before_recovery = resolve_key_state(aid=trunk.aid, evidence=evidence, as_of=1).key_state

    assert (at_recovery.sn, at_recovery.latest_ilk) == (2, "rot")
    assert at_recovery.keys == after_recovery.keys
    assert before_recovery.keys != at_recovery.keys
    assert (after_recovery.sn, after_recovery.latest_ilk) == (3, "ixn")


def test_a_recovery_is_not_a_fork_whichever_source_answered_first(trunk):
    """keripy reconciles a recovery only when the superseded event is seen first, so read naively
    its escrow would call a lawful recovery duplicitous whenever the sources answered the other way
    round. heti asks in both orders and reports duplicity only if neither reconciles."""
    superseded = trunk.interact().segment(source_aid="BSlow")
    recovery = trunk.rotate().segment(source_aid="BFast")
    forwards = resolve_key_state(aid=trunk.aid, evidence=Evidence(parts=(superseded, recovery)))
    backwards = resolve_key_state(aid=trunk.aid, evidence=Evidence(parts=(recovery, superseded)))
    assert forwards.key_state.said == backwards.key_state.said
    assert forwards.key_state.sn == 2


def test_a_recovery_served_whole_by_two_sources_is_not_a_fork(trunk):
    """Two witnesses each serve the whole recovered history, superseded interaction included, and
    the second re-delivers an event keripy already holds under the recovery. Both orders do, so the
    re-ask cannot reconcile it; it is a copy, not a second future (@79mnwny6)."""
    recovered = trunk.interact().forked_with(trunk.rotate())
    evidence = Evidence(parts=(recovered.segment(source_aid="BOne"),
                               recovered.segment(source_aid="BTwo")))
    verdict = resolve_key_state(aid=trunk.aid, evidence=evidence)
    assert (verdict.key_state.sn, verdict.key_state.latest_ilk) == (2, "rot")


def test_a_fork_served_whole_by_two_sources_is_still_refused(trunk):
    # The converse: the copy rule covers an event keripy holds in the log, never a second branch.
    forked = trunk.rotate().forked_with(trunk.rotate(data=[{"fork": "elsewhere"}]))
    evidence = Evidence(parts=(forked.segment(source_aid="BOne"),
                               forked.segment(source_aid="BTwo")))
    with pytest.raises(Exception) as caught:
        resolve_key_state(aid=trunk.aid, evidence=evidence)
    assert caught.value.code == errors.DUPLICITY.code


def test_a_fork_is_refused_whichever_source_answered_first(trunk):
    # The converse, and the one that keeps the reversal from becoming a way to launder a fork.
    one = trunk.rotate().segment(source_aid="BOne")
    other = trunk.rotate(data=[{"fork": "elsewhere"}]).segment(source_aid="BTwo")
    for parts in ((one, other), (other, one)):
        with pytest.raises(Exception) as caught:
            resolve_key_state(aid=trunk.aid, evidence=Evidence(parts=parts))
        assert caught.value.code == errors.DUPLICITY.code


def test_duplicity_dominates_a_threshold_that_was_otherwise_met(trunk):
    evidence = Evidence(parts=(
        trunk.rotate().segment(source_aid="BOne"),
        trunk.rotate(data=[{"fork": "elsewhere"}]).segment(source_aid="BTwo"),
    ))
    with pytest.raises(Exception) as caught:
        resolve_key_state(aid=trunk.aid, evidence=evidence, threshold=1)
    assert caught.value.code == errors.DUPLICITY.code, "never a verdict for a forked identifier"


def test_a_delegatee_without_its_delegator_is_a_shortfall_of_evidence():
    """Fail-closed, and now legibly so: the remedy is the delegator's KEL, and the error names it.

    This was the shape @axzxac refused to ship — a permanently retryable error for a question heti
    could never answer. It is retryable now because it is true: more evidence really does settle it.
    The full delegation rows live in `test_delegation.py`; this one stays here because it is the
    consume half's own account of what a missing KEL means.
    """
    delegated = Baseline.inception(witnesses=1, tally=1).delegate()
    with pytest.raises(Exception) as caught:
        resolve_key_state(aid=delegated.aid, evidence=delegated.unapproved().evidence())
    assert caught.value.code == errors.MISSING_KEL.code
    assert caught.value.retryable is True


# --- as_of: a place in the key history, never a wall clock (@vky5rj) ---

def test_by_default_the_state_is_the_latest_the_evidence_reaches(kel):
    # Not "now": verification consults no peer, so it cannot know now. Under omission the latest
    # event in evidence may be arbitrarily stale, and the pure path cannot bound that.
    assert resolve_key_state(aid=kel.aid, evidence=kel.evidence()).key_state.sn == 2


def test_a_sequence_number_addresses_a_place_in_the_history(kel):
    verdict = resolve_key_state(aid=kel.aid, evidence=kel.evidence(), as_of=1)
    assert verdict.key_state.sn == 1


def kel_current_keys(state):
    return state.keys


def test_the_keys_at_a_past_place_are_the_ones_that_were_authoritative_then(kel):
    before = resolve_key_state(aid=kel.aid, evidence=kel.evidence(), as_of=1).key_state
    after = resolve_key_state(aid=kel.aid, evidence=kel.evidence(), as_of=2).key_state
    assert before.keys != after.keys, "the rotation at sn 2 changed them"
    assert after.keys == kel_current_keys(after), "and the later state carries the new ones"


def test_an_event_said_addresses_the_same_place(kel):
    by_number = resolve_key_state(aid=kel.aid, evidence=kel.evidence(), as_of=1).key_state
    by_said = resolve_key_state(aid=kel.aid, evidence=kel.evidence(), as_of=by_number.said)
    assert by_said.key_state.said == by_number.said
    assert by_said.key_state.sn == 1


def test_asking_beyond_what_the_evidence_reaches_is_retryable(kel):
    with pytest.raises(Exception) as caught:
        resolve_key_state(aid=kel.aid, evidence=kel.evidence(), as_of=99)
    assert caught.value.code == errors.MISSING_KEL.code
    assert caught.value.retryable is True, "gathering further evidence is exactly the remedy"


def test_an_unknown_said_is_equally_out_of_reach(kel):
    with pytest.raises(Exception) as caught:
        resolve_key_state(aid=kel.aid, evidence=kel.evidence(), as_of="E" + "z" * 43)
    assert caught.value.code == errors.MISSING_KEL.code


def test_a_wall_clock_instant_is_refused_by_name(kel):
    # Mapping an instant to a place in a key history runs through somebody's asserted clock — the
    # controller's own `dt`, which a malicious controller writes, or a source's locally observed
    # first-seen. Accepting one would bury a choice of whose clock to believe (@nh3txp).
    import datetime

    with pytest.raises(Exception) as caught:
        resolve_key_state(
            aid=kel.aid, evidence=kel.evidence(),
            as_of=datetime.datetime(2026, 3, 3, tzinfo=datetime.timezone.utc),
        )
    assert caught.value.code == errors.UNSUPPORTED_TIME_ADDRESSING.code


def test_a_timestamp_spelled_as_a_string_is_refused_the_same_way(kel):
    # SPC-F6: the union already admits `str`, and `Source.observed_at` teaches in the same module
    # that ISO-8601 instants are strings — so without this the refusal would never fire for the
    # spelling a caller reaches for first, and they would get a retryable error for a permanent
    # mistake.
    with pytest.raises(Exception) as caught:
        resolve_key_state(aid=kel.aid, evidence=kel.evidence(), as_of="2026-03-03T00:00:00Z")
    assert caught.value.code == errors.UNSUPPORTED_TIME_ADDRESSING.code
    assert caught.value.retryable is False


def test_the_refusal_names_what_was_asked_for(kel):
    with pytest.raises(Exception) as caught:
        resolve_key_state(aid=kel.aid, evidence=kel.evidence(), as_of="2026-03-03")
    assert "2026-03-03" in caught.value.detail




# --- the genus, which decides how attachments are framed (@4ixjgb) ---

def test_a_segment_with_no_genus_code_is_refused(kel):
    """Not pedantry: without the code, framing is *assumed*.

    keripy's own replay is ungenused and its parser falls back to a default table. Where that
    default is wrong, attachments are mis-framed and controller signatures are dropped silently
    rather than rejected — so heti requires the statement rather than inheriting a guess.
    """
    from heti.testing.mutations import strip_genus

    with pytest.raises(Exception) as caught:
        resolve_key_state(aid=kel.aid, evidence=kel.mutate(strip_genus()).evidence())
    assert caught.value.code == errors.MISSING_GENUS.code
    assert caught.value.retryable is False


def test_a_genus_this_build_has_no_table_for_is_refused_by_name(kel):
    from heti.testing.mutations import unknown_genus

    with pytest.raises(Exception) as caught:
        resolve_key_state(aid=kel.aid, evidence=kel.mutate(unknown_genus()).evidence())
    assert caught.value.code == errors.UNSUPPORTED_GENUS.code
    assert "3.0" in caught.value.detail, "the refusal names the genus it could not speak"


def test_a_genus_the_build_does_speak_is_honoured_not_merely_tolerated(kel):
    # keripy reconfigures its count-code table from an in-stream genus counter, so a correctly
    # labelled v1 stream is parsed by v1 rules. The label is load-bearing in both directions.
    from heti.testing.mutations import regenus

    with pytest.raises(Exception) as caught:
        resolve_key_state(aid=kel.aid, evidence=kel.mutate(regenus(major=1, minor=0)).evidence())
    assert caught.value.code == errors.MALFORMED_EVIDENCE.code, (
        "v2 bytes under a v1 label lose framing outright — malformed, not merely out of reach"
    )


def test_whether_a_stream_states_its_genus_is_asked_of_keripy_s_code_not_a_literal():
    """One definition of "already pinned", taken from keripy's own count-code table.

    ``genusify`` and the test operators each carried ``b"-_A"`` while every pin was built by
    ``Counter.makeGVC`` — two sources for one fact, only one of which a keripy change would move.
    The code is the same in both tables heti speaks, and every pin this build makes begins with it.
    """
    from keri.core import counting
    from keri.core.counting import Counter
    from keri.kering import Vrsn_1_0, Vrsn_2_0

    from heti.anchored.consume.resolve import GENUS_CODE, genus_stated, genusify

    assert GENUS_CODE == counting.CtrDex_2_0.KERIACDCGenusVersion.encode()
    assert GENUS_CODE == counting.CtrDex_1_0.KERIACDCGenusVersion.encode()
    for version in (Vrsn_1_0, Vrsn_2_0):
        pin = bytes(Counter.makeGVC(version=version))
        assert genus_stated(pin + b"{}")
        assert genusify(pin + b"{}") == pin + b"{}", "a stated genus is left as stated"
    assert not genus_stated(b"-_A{}"), "a prefix of the code is not the code"
    bare = genusify(b"{}")
    assert genus_stated(bare) and bare.endswith(b"{}")


# --- short versus desynced, which only the parser can tell us (@wrhnq3) ---

def test_a_stream_cut_too_short_to_establish_anything_is_retryable(kel):
    """CESR is self-framing, so a stream cut mid-primitive looks exactly like one still arriving.

    Nothing in the database can distinguish those — the difference lives in the parse, which is
    why keripy's fault sink is what answers it. More bytes are the remedy, so the code is `.r`.
    """
    from heti.testing.mutations import truncate

    with pytest.raises(Exception) as caught:
        resolve_key_state(aid=kel.aid, evidence=kel.mutate(truncate(keep=120)).evidence())
    assert caught.value.code == errors.MISSING_KEL.code
    assert caught.value.retryable is True


def test_a_message_level_fault_does_not_read_as_a_malformed_stream(kel):
    """`resume` faults are the log's business, not the wire's.

    A delegatee's KEL with no delegator faults with MissingDelegationError and keeps parsing, so
    the bytes were fine — what is missing is evidence. Reading every fault as a framing failure
    would have turned a retryable gap into a permanent refusal.
    """
    delegated = Baseline.inception(witnesses=1, tally=1).delegate()
    with pytest.raises(Exception) as caught:
        resolve_key_state(aid=delegated.aid, evidence=delegated.unapproved().evidence())
    assert caught.value.code == errors.MISSING_KEL.code
    assert caught.value.retryable is True


def test_a_desynced_stream_is_permanent_however_many_bytes_follow(kel):
    from heti.testing.mutations import desync

    with pytest.raises(Exception) as caught:
        resolve_key_state(aid=kel.aid, evidence=kel.mutate(desync()).evidence())
    assert caught.value.code == errors.MALFORMED_EVIDENCE.code
    assert caught.value.retryable is False


def test_a_fault_is_not_a_rejection(kel):
    """keripy is explicit that a fault records what the parse loop did, not the message's fate.

    A stream truncated after its inception faults on the tail and still establishes the inception,
    so heti judges by what was established and consults faults only to explain a failure.
    """
    from heti.testing.mutations import truncate

    verdict = resolve_key_state(aid=kel.aid, evidence=kel.mutate(truncate()).evidence())
    assert verdict.key_state.sn == 0, "the fault on the tail did not cost us the head"


# --- events keripy rejected outright (E1, E2) ---

def test_an_event_signed_by_a_stranger_is_named_as_an_unauthentic_signature(kel):
    """Not an escrow. keripy files an event it might yet accept; this one it rejects, so the
    obstacle is the signature rather than the gap it leaves behind in the log."""
    from heti.testing.mutations import resign_event

    with pytest.raises(Exception) as caught:
        resolve_key_state(aid=kel.aid, evidence=kel.mutate(resign_event(sn=0)).evidence())
    assert caught.value.code == errors.EVENT_SIG_MISMATCH.code
    assert caught.value.code == "e.proof.event.sig.f"
    assert caught.value.retryable is False, "no quantity of further evidence re-signs an event"


def test_a_broken_chain_is_a_different_finding_from_a_bad_signature(kel):
    """E2 against E1. The controller really did sign this one — what fails is the hash chain."""
    from heti.testing.mutations import break_prior_digest, resign_event

    broken = Baseline.inception(witnesses=1, tally=1).mutate(break_prior_digest())
    with pytest.raises(Exception) as caught:
        resolve_key_state(aid=broken.aid, evidence=broken.evidence(), as_of=1)
    assert caught.value.code == "e.proof.event.chain.f"
    assert caught.value.code != errors.EVENT_SIG_MISMATCH.code
    unsigned = kel.mutate(resign_event(sn=0))
    with pytest.raises(Exception) as other:
        resolve_key_state(aid=kel.aid, evidence=unsigned.evidence())
    assert other.value.code != caught.value.code


def test_a_caller_indifferent_to_which_matches_the_shared_prefix(kel):
    """The point of the hierarchy (@2mvzoq): "anything wrong with the proof on an event"."""
    from heti.testing.mutations import resign_event

    with pytest.raises(Exception) as caught:
        resolve_key_state(aid=kel.aid, evidence=kel.mutate(resign_event(sn=0)).evidence())
    assert caught.value.is_a("e.proof.event")
    assert not caught.value.is_a("e.state")


def test_a_forged_event_on_the_tail_does_not_cost_us_the_head(kel):
    """The same rule truncation follows: a verdict is earned by what was established.

    An event keripy refused leaves the valid prefix valid, so the log simply stops earlier rather
    than becoming worthless.
    """
    from heti.testing.mutations import resign_event

    verdict = resolve_key_state(aid=kel.aid, evidence=kel.mutate(resign_event(sn=1)).evidence())
    assert verdict.key_state.sn == 0


def test_a_rejected_event_outranks_the_disorder_it_leaves_behind(kel):
    """Order matters here for the same reason it does for a witness shortfall.

    An event keripy refuses leaves every later event chaining from something never accepted, so the
    log is *also* out of order and stops short. Asked for a place beyond it, heti names the
    refusal — the root — rather than the shortfall it caused, because a shortfall invites a retry
    that can never succeed.
    """
    from heti.testing.mutations import resign_event

    with pytest.raises(Exception) as caught:
        resolve_key_state(
            aid=kel.aid, evidence=kel.mutate(resign_event(sn=1)).evidence(), as_of=2,
        )
    assert caught.value.code == errors.EVENT_SIG_MISMATCH.code
    assert caught.value.retryable is False, "gathering more evidence never re-signs an event"


# --- receipts that do not verify are a shortfall, not a proof failure (E4, E5) ---

def test_a_receipt_over_the_wrong_digest_leaves_the_log_awaiting_witnesses(kel):
    """@2mvzoq: keripy drops the forgery, so the event is short of its tally rather than accepted.
    Another honest witness genuinely settles it, which is what makes this retryable."""
    from heti.testing.mutations import receipt_over

    with pytest.raises(Exception) as caught:
        resolve_key_state(aid=kel.aid, evidence=kel.mutate(receipt_over(sn=0)).evidence())
    assert caught.value.code == errors.PENDING_WITNESS.code
    assert caught.value.retryable is True


def test_a_stranger_cannot_witness_on_a_designated_witness_behalf(kel):
    from heti.testing.mutations import drop_receipts, receipt_from_stranger

    forged = kel.mutate(drop_receipts(sn=0), receipt_from_stranger(sn=0))
    with pytest.raises(Exception) as caught:
        resolve_key_state(aid=kel.aid, evidence=forged.evidence())
    assert caught.value.code == errors.PENDING_WITNESS.code


def test_a_forged_receipt_beside_an_honest_quorum_changes_no_verdict(kel):
    from heti.testing.mutations import receipt_from_stranger

    verdict = resolve_key_state(
        aid=kel.aid, evidence=kel.mutate(receipt_from_stranger(sn=0)).evidence(),
    )
    assert verdict.key_state.sn == 2, "a met quorum is met, whatever else arrived"


# --- reordering must not decide an outcome (@vky5rj) ---

def test_a_complete_log_resolves_the_same_however_it_was_ordered(kel):
    from heti.testing.mutations import reorder

    assert resolve_key_state(aid=kel.aid, evidence=kel.mutate(reorder()).evidence()).key_state \
        == resolve_key_state(aid=kel.aid, evidence=kel.evidence()).key_state


# --- a KEL-less AID is the wrong door, and says so (@gg5s5j) ---

def test_a_non_transferable_aid_is_refused_by_name(kel):
    """The mirror of the ephemeral bundle's refusal of transferable AIDs.

    A non-transferable AID cannot rotate, so it has no key history to reach and no evidence will
    ever supply one. Reporting a shortfall would offer a retry that can never succeed.
    """
    from keri.core import Salter

    bare = Salter(raw=b"heti-baseline!!!").signers(
        count=1, path="bare", transferable=False, temp=True,
    )[0]
    with pytest.raises(Exception) as caught:
        resolve_key_state(aid=bare.verfer.qb64, evidence=kel.evidence())
    assert caught.value.code == errors.UNSUPPORTED_NONTRANS_AID.code
    assert caught.value.retryable is False, "no evidence gives a bare key a key history"
    assert "ephemeral" in caught.value.hint.lower(), "it names the door that does work"


def test_the_refusal_costs_no_replay(kel):
    """The AID's own derivation code decides it, so nothing has to be parsed to know."""
    from keri.core import Salter

    bare = Salter(raw=b"heti-baseline!!!").signers(
        count=1, path="bare", transferable=False, temp=True,
    )[0]
    with pytest.raises(Exception) as caught:
        resolve_key_state(aid=bare.verfer.qb64, evidence=Evidence())
    assert caught.value.code == errors.UNSUPPORTED_NONTRANS_AID.code, (
        "refused before the empty-evidence check, because the AID was never verifiable here"
    )


def test_an_unparseable_aid_is_a_programmer_error_not_a_coded_one(kel):
    # Caught before any evidence is read and never crossing a wire, so it raises ValueError on
    # the same reasoning @cohnne applied to a caller-supplied key of the wrong shape.
    with pytest.raises(ValueError):
        resolve_key_state(aid="not-an-aid-at-all", evidence=kel.evidence())


# --- abandonment is a rotation's verdict, not an empty list's (@gg5s5j) ---

def test_abandonment_is_reported_only_when_a_rotation_declared_it():
    kel = Baseline.inception(witnesses=1, tally=1).abandon()
    state = resolve_key_state(aid=kel.aid, evidence=kel.evidence()).key_state
    assert state.abandoned is True
    assert state.latest_ilk == "rot"


def test_a_live_identifier_is_not_abandoned(kel):
    state = resolve_key_state(aid=kel.aid, evidence=kel.evidence()).key_state
    assert state.abandoned is False
    assert state.latest_ilk == "rot", "the recipe ends in a rotation"


def test_an_empty_next_list_at_inception_means_non_transferable_not_abandoned():
    """spec-body.md:340 draws the distinction heti collapsed.

    The same empty list means "no more events are allowed" either way, but only a rotation says the
    controller *abandoned* an identifier it once could rotate. An inception saying it never had the
    capability is a different fact, and @tynop7 makes a verifier act on the first one.
    """
    from heti.anchored.consume.types import KeyState

    fields = dict(
        aid="Bexample", sn=0, said="Eexample", keys=(), threshold="1", next_keys=(),
        next_threshold="0", witnesses=(), witness_threshold=0, traits=(), delegator=None,
        established_at="Eexample",
    )
    assert KeyState(**fields, latest_ilk="icp").abandoned is False
    assert KeyState(**fields, latest_ilk="rot").abandoned is True


# --- `establishes`: did this one source contribute anything about the AID I asked about? ---

def test_a_source_that_supplied_a_usable_kel_is_credited(kel):
    from heti.anchored.consume.resolve import establishes

    assert establishes(aid=kel.aid, stream=kel.stream())


def test_a_source_that_supplied_a_kel_about_somebody_else_is_not(kel):
    from heti.anchored.consume.resolve import establishes

    assert not establishes(aid="E" + "A" * 43, stream=kel.stream())


def test_a_source_whose_bytes_heti_cannot_even_frame_is_not_credited(kel):
    """A genus this build has no table for is refused by the replay rather than judged.

    `establishes` answers one question — did this source supply enough — and every way of failing
    to is the same answer. Which way it failed is a diagnosis for the caller that is actually
    replaying evidence, not for the one deciding whether a witness answered.
    """
    from heti.anchored.consume.resolve import establishes
    from heti.testing.mutations import unknown_genus

    assert not establishes(aid=kel.aid, stream=kel.mutate(unknown_genus()).stream())


def test_a_weighted_threshold_survives_the_boundary_as_something_tholder_can_read():
    """A weight list crosses as JSON, because `Tholder` parses a threshold with `json.loads`.

    keripy hands `kt` across as a `list`, and `str(["1/2", "1/2"])` renders single quotes that the
    very library which produced the field then refuses — so `verify` died on an uncoded
    `JSONDecodeError` for *every* weighted identifier. That is every real vLEI group, since
    `@8se38kck` keeps flat weights precisely because a QVI group writes a two-of-two as
    `["1/2", "1/2"]`: heti could join one and then not verify it.

    Asserted by round-tripping through `Tholder` rather than by matching the rendered string,
    because the requirement is that the value be *readable*, not that it be spelled one way.
    """
    import types

    from keri.core import coring

    from heti.anchored.consume.resolve import read_key_state

    record = types.SimpleNamespace(
        i="Eexample", s="0", d="Eexample",
        k=("DOne", "DTwo", "DThree"), kt=["0", "1/2", "1/2"],
        n=("EOne", "ETwo"), nt=["1/2", "1/2"],
        b=(), bt="0", c=(), di=None, ee=types.SimpleNamespace(d="Eexample"), et="icp",
    )

    state = read_key_state(record)

    assert coring.Tholder(sith=state.threshold).weighted
    assert coring.Tholder(sith=state.threshold).satisfy([1, 2])
    assert not coring.Tholder(sith=state.threshold).satisfy([0])
    assert coring.Tholder(sith=state.next_threshold).weighted
