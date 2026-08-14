"""Delegated identifiers in the consume half (plan group `D`), which is `@8zy2zrh3` made behaviour.

A delegation is a pair of events in two KELs (`spec-body.md:1609`): the delegatee's `dip` names its
delegator in `di`, and the delegator anchors a Key Event seal for that exact event in its own KEL.
Neither half establishes anything alone, so the unit of evidence for a delegated AID is the whole
chain — which is what keripy's own OOBI replay serves, root-first, via `db.cloneDelegation`.

The kit builds those chains for real. `Baseline.delegate()` returns a recipe whose material is
keripy's own output for a root plus one delegated link; `.delegate()` again adds another, and
`.refusing_to_delegate()` puts the `DND` trait on the root, which a validator must refuse to
delegate under.
"""

import pytest

from heti.anchored.consume import resolve as _pure
from heti.anchored.consume.scratch import scratch
from heti.testing.baseline import Baseline


def _established(*materials):
    """Which identifiers a replay of these streams accepted."""
    with scratch() as db:
        return set(_pure._accumulate(db, tuple(m.stream() for m in materials)).kevers)


# --- D1, D2: the escrow fixed point (@3gx32zqn) ---

def test_a_one_deep_chain_establishes_every_link():
    """D1. The baseline case, which one escrow pass already handled."""
    chain = Baseline.inception(witnesses=1, tally=1).delegate()

    assert _established(chain) == set(chain.chain)


def test_a_two_deep_chain_establishes_every_link():
    """D2. The row the fixed point exists for.

    A leaf whose own delegator is promoted during a pass cannot be promoted by that same pass, so a
    single `processEscrows` call establishes the root and the middle and leaves the leaf escrowed
    forever — measured in every input order, including one root-first blob. Driving escrows until a
    pass changes nothing is what makes depth a property of the evidence rather than of heti.
    """
    chain = Baseline.inception(witnesses=1, tally=1).delegate().delegate()

    assert len(chain.chain) == 3, "the recipe really is two delegated links deep"
    assert _established(chain) == set(chain.chain)


def test_a_chain_deeper_than_two_needs_no_further_help():
    """D3. The loop is a fixed point rather than a second pass bolted on."""
    chain = Baseline.inception(witnesses=1, tally=1).delegate().delegate().delegate()

    assert _established(chain) == set(chain.chain)


def test_settling_escrows_does_not_invent_state_for_an_unapproved_delegatee():
    """D4. Iterating must not become a way of eventually accepting what fails closed.

    A delegatee whose delegator never sealed anything is escrowed forever *correctly*. If the fixed
    point were reached by relaxing rather than by repeating, this is the row that would notice.
    """
    chain = Baseline.inception(witnesses=1, tally=1).delegate()

    assert chain.aid not in _established(chain.unapproved())


def test_a_delegator_that_forbids_delegation_establishes_only_itself():
    """D5. The `DND` config trait, which a validator MUST refuse to delegate under (spec `:381`).

    keripy enforces it, and this row is what proves heti gets that enforcement rather than assuming
    it — the root establishes, and the identifier it purported to delegate does not.
    """
    chain = Baseline.inception(witnesses=1, tally=1).delegate().refusing_to_delegate()

    assert _established(chain) == {chain.chain[0]}


# --- D6 to D11: what a verdict says, and what a refusal names ---

def _verdict(material, **kwargs):
    return _pure.resolve_key_state(aid=material.aid, evidence=material.evidence(), **kwargs)


def test_a_delegated_identifier_resolves_rather_than_being_refused():
    """D6. The blanket refusal is gone (`@8zy2zrh3`); an explicit one survives for D9."""
    chain = Baseline.inception(witnesses=1, tally=1).delegate()

    verdict = _verdict(chain)

    assert verdict.key_state.aid == chain.aid
    assert verdict.key_state.delegator == chain.delegator_aid


def test_the_verdict_carries_the_chain_immediate_delegator_first():
    """D7. A verifier must act on facts about the delegators, so heti reports them (`@tynop7`).

    Immediate delegator first up to the root, because that is the order in which a caller asks
    "who authorised this, and who authorised them".
    """
    chain = Baseline.inception(witnesses=1, tally=1).delegate().delegate()

    verdict = _verdict(chain)

    assert [state.aid for state in verdict.delegation] == list(reversed(chain.chain[:-1]))
    assert verdict.delegation[-1].delegator is None, "the last link is the root"


def test_a_root_identifier_carries_an_empty_chain():
    """D8. Empty rather than absent, so a caller never has to test for two shapes."""
    verdict = _verdict(Baseline.inception(witnesses=1, tally=1))

    assert verdict.delegation == ()


def test_evidence_without_the_delegator_names_the_delegator():
    """D9. The refusal that survives, and the reason it had to change what it says.

    Told only that the subject has no key history, a caller goes and fetches more of the subject —
    which is exactly the material it already has. Naming the delegator is what makes the error
    actionable, and it is read off keripy's partially-delegated escrow rather than guessed at.
    """
    chain = Baseline.inception(witnesses=1, tally=1).delegate()

    with pytest.raises(Exception) as caught:
        _pure.resolve_key_state(aid=chain.aid, evidence=chain.unapproved().evidence())

    assert caught.value.code == "e.state.missing.kel.r"
    assert chain.delegator_aid in caught.value.detail, "the delegator is named, not implied"


def test_a_delegated_identifier_can_be_rewound_to_a_point_in_its_own_history():
    """D10. `as_of` over a chain, which needs the delegator loaded before the subject replays.

    The rewind re-establishes state event by event in a fresh environment. For a delegated AID
    that environment must hold the chain first, or the subject's own inception establishes nothing
    and every `as_of` reports a missing KEL.
    """
    chain = Baseline.inception(witnesses=1, tally=1).delegate()

    verdict = _verdict(chain, as_of=0)

    assert verdict.key_state.sn == 0
    assert verdict.key_state.aid == chain.aid


def test_a_fork_above_the_subject_is_duplicity_and_names_where_it_was_found():
    """D11. A fork in a delegator's KEL destroys the subject's verifiability.

    Reported under the same code, because it IS-A the same fact in a different place (`@jqffos`) —
    but carrying the AID, since "duplicity at sn 1" with no identifier reads as a fact about the
    subject a caller asked about.
    """
    chain = Baseline.inception(witnesses=1, tally=1).delegate()
    other = chain.with_forked_delegator()
    assert other.delegator_aid == chain.delegator_aid, "one delegator, two versions of its event"
    assert other.aid == chain.aid, "and the subject's own KEL is untouched"

    with pytest.raises(Exception) as caught:
        _pure.resolve_key_state(aid=chain.aid, evidence=chain.forked_with(other).evidence())

    assert caught.value.code == "e.state.conflict.duplicity.f"
    assert chain.delegator_aid in caught.value.detail, (
        "the fork was found in the delegator, and saying so is what makes the report actionable"
    )


def test_somebody_elses_incomplete_chain_is_not_blamed_on_the_identifier_you_asked_about():
    """D12. The escrow is keyed by identifier, and the reading of it has to be too.

    Evidence can hold more than one party's material, so an unapproved delegatee sitting in the
    escrow says nothing about a different AID that simply is not there. Reporting its delegator
    would send a caller off to fetch a KEL for a party they never asked about.
    """
    chain = Baseline.inception(witnesses=1, tally=1).delegate()
    absent = Baseline.inception(witnesses=1, tally=1, salt=b"a-different-one!").aid

    with pytest.raises(Exception) as caught:
        _pure.resolve_key_state(aid=absent, evidence=chain.unapproved().evidence())

    assert caught.value.code == "e.state.missing.kel.r"
    assert absent in caught.value.detail, "the identifier asked about is the one named"
    assert chain.delegator_aid not in caught.value.detail


# --- D13: what a server actually serves alongside key events ---

def test_a_replay_is_not_derailed_by_the_endpoint_replies_an_oobi_carries():
    """D13. An OOBI response is key events *and* signed `rpy` messages in one stream (`@9ffgeyjj`).

    Those replies carry the subject's own prefix, so a replay that faults on them attributes the
    fault to the identifier under test — and `_rejected` maps a `ValidationError` to
    `e.proof.event.sig.f`. Measured before the fix: a healthy KEL plus the controller's own
    end-role reply was reported as a controller signature that does not verify, at "sequence number
    None". Nothing was unsound, because the report only fires where something else already failed;
    it was unfalsifiable rather than wrong, which is worse.
    """
    introduced = Baseline.inception(witnesses=1, tally=1).interact().introduced()

    faults = []
    with scratch() as db:
        _pure._accumulate(db, (introduced.stream(),), faults)

    assert _pure._rejected(faults, introduced.aid) is None, (
        "an endpoint designation is not a malformed key event"
    )


def test_the_reply_really_is_about_the_identifier_under_test():
    """The row above is only worth having if the fixture reproduces the dangerous shape."""
    base = Baseline.inception(witnesses=1, tally=1).interact()

    faults = []
    with scratch() as db:
        _pure._accumulate(db, (base.introduced().stream(),), faults)

    assert base.aid.encode() in base.introduced().stream()
    assert base.introduced().stream().startswith(base.stream())
    assert base.introduced().witnesses == base.witnesses, (
        "an introduction says where to reach an identifier; it never changes who witnesses it"
    )


def test_an_oobi_shaped_stream_still_rewinds():
    """D13's consequence, which is where the misreport actually reached a caller.

    `_rewind` falls back to `_rejected` when it runs off the end of the log, so asking for a place
    past the evidence returned a signature-mismatch verdict instead of a shortfall of evidence.
    """
    introduced = Baseline.inception(witnesses=1, tally=1).interact().introduced()

    with pytest.raises(Exception) as caught:
        _pure.resolve_key_state(aid=introduced.aid, evidence=introduced.evidence(), as_of=9)

    assert caught.value.code == "e.state.missing.kel.r"
