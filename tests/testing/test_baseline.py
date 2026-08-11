"""The baseline builder: valid material, built by keripy, ready to be mutated.

The rule this enforces (`this.i` @4zqk7d): heti never hand-rolls KERI events. A homegrown builder
would be a second implementation of event construction, and any bug it shared with heti's verifier
would hide in both. So the baseline is keripy's own `Habery`/`eventing` output, and every
adversarial fixture is a *named deviation* from it.

The check that the material is real is that keripy itself accepts it — a fresh `Kevery` with no
prior knowledge replays the stream and arrives at the key state we claim.
"""

import inspect

import pytest
from keri.core import Kevery, Parser

from heti.testing import Baseline
from heti.testing.baseline import Material


@pytest.fixture(scope="module")
def kel():
    """A witnessed KEL with an inception, an interaction and a rotation."""
    return Baseline.inception(witnesses=3, tally=2).interact().rotate()


def _replay(stream):
    """Replay a stream through a fresh keripy verifier and return its key states."""
    from keri.app import habbing

    with habbing.openHby(name="verifier", base="heti-test") as hby:
        kvy = Kevery(db=hby.db, lax=False, local=False)
        Parser().parse(ims=bytearray(stream), kvy=kvy, local=False)
        kvy.processEscrows()
        return {pre: kever.state() for pre, kever in kvy.kevers.items()}


# --- the material is real ---

def test_keripy_itself_accepts_the_baseline(kel):
    states = _replay(kel.stream())
    assert kel.aid in states, "a fresh keripy verifier must accept the baseline"
    assert int(states[kel.aid].s, 16) == 2, "inception, interaction, rotation"


def test_the_witnesses_are_designated_in_the_events_themselves(kel):
    state = _replay(kel.stream())[kel.aid]
    assert list(state.b) == list(kel.witnesses)
    assert int(state.bt, 16) == 2, "the tally we asked for is the one in the event"


def test_the_identifier_is_transferable_so_it_has_a_key_history_at_all(kel):
    assert kel.aid.startswith("E"), "a self-addressing, transferable AID"


def test_an_unwitnessed_baseline_is_valid_too():
    kel = Baseline.inception()
    state = _replay(kel.stream())[kel.aid]
    assert state.b == []
    assert int(state.s, 16) == 0


# --- determinism, because a fixture that moves is not a fixture ---

def test_the_same_recipe_produces_the_same_identifier():
    first = Baseline.inception(witnesses=2, tally=1).interact()
    second = Baseline.inception(witnesses=2, tally=1).interact()
    assert first.aid == second.aid
    assert first.witnesses == second.witnesses


def test_a_different_salt_produces_a_different_identifier():
    assert Baseline.inception().aid != Baseline.inception(salt=b"9" * 16).aid


def test_the_recipe_is_immutable_so_a_chain_never_mutates_its_prefix():
    icp = Baseline.inception(witnesses=1, tally=1)
    icp.interact().rotate()
    assert _replay(icp.stream())[icp.aid].s == "0", "the original still ends at inception"


# --- the shape heti consumes ---

def test_the_stream_is_genus_pinned_so_a_parser_cannot_misframe_it(kel):
    # @4ixjgb: keripy's own replay is ungenused, and the v1/v2 count-code tables reassign the same
    # code points, so an unpinned stream can be silently mis-framed rather than cleanly rejected.
    assert kel.stream().startswith(b"-_A"), "a KERI/ACDC genus-version count code"


def test_a_segment_carries_the_stream_and_its_source(kel):
    segment = kel.segment(source_aid="BWatcher", first_hand=False)
    assert segment.stream == kel.stream()
    assert segment.source.aid == "BWatcher"
    assert segment.source.first_hand is False


def test_a_segment_is_first_hand_by_default_because_the_fake_watcher_is_in_process(kel):
    assert kel.segment().source.first_hand is True


def test_an_unattributed_segment_has_no_source_at_all(kel):
    assert kel.segment(source_aid=None).source is None


def test_evidence_wraps_the_segments_it_was_given(kel):
    evidence = kel.evidence(sources=("BOne", "BTwo"))
    assert len(evidence.parts) == 2
    assert [part.source.aid for part in evidence.parts] == ["BOne", "BTwo"]
    assert evidence.stream == kel.stream() * 2


def test_evidence_defaults_to_one_source(kel):
    assert len(kel.evidence().parts) == 1


# --- abandonment, which the spec makes a verifier act on ---

def test_abandoning_rotates_to_a_null_pre_rotation_commitment():
    kel = Baseline.inception(witnesses=1, tally=1).abandon()
    state = _replay(kel.stream())[kel.aid]
    assert state.n == [], "an empty next-key list is how a controller says 'no more events'"


# --- forks, built as two recipes rather than by byte surgery ---

def _conflicts(stream, aid):
    """The sequence numbers keripy filed as likely duplicitous while replaying this stream."""
    from keri.app import habbing

    with habbing.openHby(name="verifier", base="heti-test") as hby:
        kvy = Kevery(db=hby.db, lax=False, local=False)
        Parser().parse(ims=bytearray(stream), kvy=kvy, local=False)
        kvy.processEscrows()
        return [sn for (pre,), sn, _ in hby.db.ldes.getAllItemIter() if pre == aid]


def test_two_branches_off_one_trunk_share_an_identifier():
    """The fork builder's whole premise: the same salt gives the same keys, so both branches are
    validly signed by the controller and the conflict is real rather than forged."""
    trunk = Baseline.inception(witnesses=1, tally=1).interact()
    assert trunk.rotate().aid == trunk.interact().aid == trunk.aid


def test_committed_data_distinguishes_two_otherwise_identical_events():
    trunk = Baseline.inception(witnesses=1, tally=1)
    plain = trunk.interact()
    marked = trunk.interact(data=[{"fork": "elsewhere"}])
    assert plain.stream() != marked.stream()
    assert int(_replay(marked.stream())[marked.aid].s, 16) == 1, "still valid, merely different"


def test_a_fork_carries_both_branches_in_one_stream():
    trunk = Baseline.inception(witnesses=1, tally=1)
    forked = trunk.interact().forked_with(trunk.interact(data=[{"fork": "elsewhere"}]))
    assert forked.aid == trunk.aid
    assert forked.witnesses == trunk.witnesses
    assert forked.stream().startswith(b"-_A"), "one genus code, at the front, for one segment"
    assert forked.stream().count(b"-_A") == 1


def test_keripy_calls_two_conflicting_interactions_duplicitous():
    """The deviation has to be observable, or the fixture proves nothing.

    Two interaction events at one sn, both validly signed, neither superseding the other: keripy
    accepts the first and files the second in the duplicitous escrow.
    """
    trunk = Baseline.inception(witnesses=1, tally=1)
    forked = trunk.interact().forked_with(trunk.interact(data=[{"fork": "elsewhere"}]))
    assert _conflicts(forked.stream(), forked.aid) == [1]


def test_a_superseding_recovery_is_not_a_fork():
    """E10 against E3. A rotation may supersede an interaction at one sn — that is lawful recovery,
    and keripy reconciles it rather than filing it as duplicitous."""
    trunk = Baseline.inception(witnesses=1, tally=1)
    recovered = trunk.interact().forked_with(trunk.rotate())
    assert _conflicts(recovered.stream(), recovered.aid) == []
    assert int(_replay(recovered.stream())[recovered.aid].s, 16) == 1


def test_a_fork_leaves_both_branches_intact():
    trunk = Baseline.inception(witnesses=1, tally=1)
    branch = trunk.interact()
    branch.forked_with(trunk.rotate())
    assert int(_replay(branch.stream())[branch.aid].s, 16) == 1


# --- the shared contract ---

def test_material_names_the_three_things_a_fixture_must_supply():
    """Everything else — a segment, evidence, a mutation — is expressed in terms of these."""
    incomplete = type("Incomplete", (Material,), {})()
    with pytest.raises(NotImplementedError):
        incomplete.stream()
    with pytest.raises(NotImplementedError):
        incomplete.aid
    with pytest.raises(NotImplementedError):
        incomplete.witnesses


def test_building_the_same_recipe_from_many_threads_is_safe(kel):
    """heti's contract is that every public entry is safe from any thread (@vpttan)."""
    import threading

    built = [None] * 8

    def build(index):
        built[index] = Baseline.inception(witnesses=2, tally=1).interact().stream()

    threads = [threading.Thread(target=build, args=(i,)) for i in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    assert len(set(built)) == 1, "one recipe, one set of bytes, however many threads asked"


# --- delegation, which v1 refuses rather than half-verifies (@axzxac) ---

def test_a_delegated_identifier_names_its_delegator_in_its_key_state():
    delegated = Baseline.inception(witnesses=1, tally=1).delegate()
    state = _replay(delegated.stream())[delegated.aid]
    assert state.di == delegated.delegator_aid


def test_a_delegatee_alone_establishes_nothing_at_all():
    """keripy fails closed: a delegated inception is escrowed until its approving seal turns up.

    So refusing delegated AIDs is a legibility fix, not a soundness one — without it a caller
    receives a permanently retryable error for a question heti will never be able to answer.
    """
    delegated = Baseline.inception(witnesses=1, tally=1).delegate()
    assert delegated.aid not in _replay(delegated.unapproved().stream())


def test_delegated_material_completes_the_same_contract():
    delegated = Baseline.inception(witnesses=2, tally=1).delegate()
    assert delegated.witnesses == Baseline.inception(witnesses=2, tally=1).witnesses
    unapproved = delegated.unapproved()
    assert unapproved.aid == delegated.aid
    assert unapproved.witnesses == (), "the delegatee designates none of its own"


# --- the published surface (@tax6he, closing @gsjd5k's hold) ---

def test_every_operator_the_kit_offers_is_reachable_from_the_package():
    """Publishing means the surface is the contract, so it is asserted rather than assumed.

    A consumer writing against `heti.testing` should never have to reach into a submodule for an
    operator; if one is missing here it is missing from the API, whatever the module holds.
    """
    import heti.testing as kit
    from heti.testing import mutations

    operators = {
        name for name, value in vars(mutations).items()
        if not name.startswith("_") and inspect.isfunction(value)
        and value.__module__ == mutations.__name__
    }
    assert operators <= set(kit.__all__), "every operator is exported by name"
    for name in kit.__all__:
        assert hasattr(kit, name), f"{name} is exported but not importable"


def test_the_operator_kinds_are_not_part_of_the_published_surface():
    """`BuildOp` and `StreamOp` stay internal, deliberately.

    They are how `mutate` dispatches, not something a consumer names. Publishing them would offer
    an extension seam for writing new operators that nobody has asked for, and @4zqk7d is explicit
    that the kit must not accumulate surface consumers then depend on.
    """
    import heti.testing as kit

    assert "BuildOp" not in kit.__all__
    assert "StreamOp" not in kit.__all__


def test_material_is_published_because_it_is_the_type_a_fixture_has():
    """`mutate` and `forked_with` return `Material`, not `Baseline`, so a consumer annotating a
    helper needs the name. That is a typing obligation rather than an invitation to subclass."""
    from heti.testing import Baseline, Material

    kel = Baseline.inception(witnesses=1, tally=1)
    assert isinstance(kel.mutate(), Material)
