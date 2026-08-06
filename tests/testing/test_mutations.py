"""Mutation operators: one named deviation from valid material.

Each operator names exactly what it breaks, so a fixture reads as "the baseline, except this".
That is what keeps the kit from becoming a second event builder (`this.i` @4zqk7d) — the valid
material is keripy's, and the deviation is a single readable step on top of it.
"""

import pytest
from keri.core import Kevery, Parser

from heti.testing import Baseline
from heti.testing.mutations import desync, drop_receipts, regenus, strip_genus, truncate


@pytest.fixture(scope="module")
def kel():
    return Baseline.inception(witnesses=3, tally=2).interact().rotate()


def _reached(stream, aid):
    """Replay a stream and report how far the log actually got: a sequence number, or None.

    Outcome, not exception. keripy's `Parser` absorbs faults rather than raising (pinned below),
    so what a stream is *worth* is measured by what it established, never by what it survived.
    """
    from keri.app import habbing

    with habbing.openHby(name="verifier", base="heti-test") as hby:
        kvy = Kevery(db=hby.db, lax=False, local=False)
        Parser().parse(ims=bytearray(stream), kvy=kvy, local=False)
        kvy.processEscrows()
        kever = kvy.kevers.get(aid)
        return None if kever is None else kever.sn


def test_keripys_parser_absorbs_faults_rather_than_raising(kel):
    """Pinned because heti's error mapping depends on it.

    A tolerant parser means heti cannot classify a fault by catching an exception from `parse` —
    it must judge by what the evidence established. That is the fail-closed direction anyway: a
    verdict is earned by reaching a state, never by nothing having gone wrong.
    """
    for broken in (kel.mutate(truncate()), kel.mutate(desync()), kel.mutate(drop_receipts())):
        _reached(broken.stream(), kel.aid)  # raises nothing at all


# --- the shape of the kit ---

def test_a_mutation_keeps_the_baseline_it_came_from_intact(kel):
    before = kel.stream()
    kel.mutate(truncate())
    assert kel.stream() == before


def test_mutated_material_offers_the_same_surface_as_a_baseline(kel):
    mutated = kel.mutate(strip_genus())
    assert mutated.aid == kel.aid
    assert mutated.witnesses == kel.witnesses
    assert isinstance(mutated.stream(), bytes)
    assert mutated.segment().stream == mutated.stream()
    assert mutated.evidence().parts[0].stream == mutated.stream()


def test_operators_apply_in_the_order_given(kel):
    assert kel.mutate(strip_genus(), truncate(keep=10)).stream() == \
        kel.mutate(strip_genus()).stream()[:10]


# --- the genus, which decides how attachments are framed ---

def test_strip_genus_removes_the_only_thing_saying_which_code_table_applies(kel):
    stripped = kel.mutate(strip_genus()).stream()
    assert not stripped.startswith(b"-_A")
    assert stripped == kel.stream()[len(b"-_AAACAA"):]


def test_regenus_relabels_the_stream_as_a_genus_it_was_not_built_under(kel):
    # The v1 and v2 count-code tables reassign the same code points — '-A' is ControllerIdxSigs in
    # v1 and GenericGroup in v2 — so the label is load-bearing, not decoration (@4ixjgb).
    relabelled = kel.mutate(regenus(major=1, minor=0)).stream()
    assert relabelled.startswith(b"-_A")
    assert relabelled != kel.stream()
    assert relabelled[len(b"-_AAACAA"):] == kel.stream()[len(b"-_AAACAA"):]


# --- short versus desynced, which is the distinction @wrhnq3 rests on ---

def test_truncation_leaves_the_log_short_of_where_it_should_reach(kel):
    # CESR is self-framing, so a stream cut mid-primitive is indistinguishable from one whose
    # remainder has not arrived — which is why more evidence is the remedy for it (@wrhnq3).
    assert _reached(kel.stream(), kel.aid) == 2
    assert _reached(kel.mutate(truncate()).stream(), kel.aid) == 0


def test_truncate_keeps_the_prefix_it_was_asked_to_keep(kel):
    assert kel.mutate(truncate(keep=64)).stream() == kel.stream()[:64]


def test_truncate_halves_the_stream_by_default(kel):
    assert len(kel.mutate(truncate()).stream()) == len(kel.stream()) // 2


def test_desync_costs_the_log_everything_after_the_corruption(kel):
    # The opposite disposition: no quantity of further bytes rescues a stream that can no longer
    # be framed. Corrupted at the head, nothing is established at all.
    assert _reached(kel.mutate(desync()).stream(), kel.aid) is None


# --- receipts ---

def test_dropping_receipts_leaves_the_events_signed_but_unbacked(kel):
    # The controller's own signatures are still valid; what is missing is the witnesses' backing.
    # keripy fails closed on that: an unreceipted event never reaches the threshold, so it is
    # escrowed rather than accepted.
    bare = kel.mutate(drop_receipts())
    assert len(bare.stream()) < len(kel.stream())
    assert _reached(bare.stream(), kel.aid) is None


def test_dropping_one_events_receipts_stops_the_log_exactly_there(kel):
    assert _reached(kel.mutate(drop_receipts(sn=2)).stream(), kel.aid) == 1


def test_an_unpinned_genus_is_assumed_rather_than_rejected(kel):
    # CSR-F1, demonstrated rather than asserted: strip the genus and keripy silently applies its
    # own default table. It happens to be the right one here — which is the whole danger, and why
    # every segment heti hands over carries the code (@4ixjgb).
    assert _reached(kel.mutate(strip_genus()).stream(), kel.aid) == 2


def test_a_wrong_genus_label_misframes_the_attachments(kel):
    assert _reached(kel.mutate(regenus(major=1, minor=0)).stream(), kel.aid) is None


def test_receipts_can_be_dropped_from_one_event_only(kel):
    partial = kel.mutate(drop_receipts(sn=2)).stream()
    assert len(kel.mutate(drop_receipts()).stream()) < len(partial) < len(kel.stream())
