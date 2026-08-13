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
