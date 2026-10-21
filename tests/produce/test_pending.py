"""The pending view: what waits, read off the escrows keripy already keeps (plan group `Q`).

`@3k0l2kdk` is the requirement. It is a **read model** — no transport, no background loop, no
courier — that names, per event in flight, which identifier it belongs to, what kind of act it is,
how many signatures or receipts are missing and from whom, and **whether the next move is mine or
somebody else's**. That last distinction is the point: a person opening a wallet wants to know who
they are blocking. So the rows here run in pairs, one asserting each answer, because a flag with
only one tested value is a flag that could be a constant.

Built heti-wide rather than multisig-only, because an unapproved delegated identifier is the same
shape of fact as an unsigned group event. Two kinds this tranche: `delegation-approval`, where
somebody else must act, and `witness-receipts`, where heti's own `publish()` finishes it. Group
rows arrive later and are deliberately absent.

`Q8` is tick `4fur` — "no public read of witness receipts held, so a screen cannot say '1 of 2
receipts in'" — discharged.

Real witnesses, two real lockboxes, and nothing faked: a queue built over a mocked store would be
a queue over heti's imagination (`@4zqk7d`). See `witnesses.py`.
"""

import dataclasses

import pytest

from heti.anchored import produce
from heti.anchored.produce import errors

from .witnesses import DROP, Pool, settle

DELEGATION = "delegation-approval"
WITNESS = "witness-receipts"


@pytest.fixture
async def pool():
    running = await Pool(count=2).start()
    try:
        yield running
    finally:
        await running.stop()


@pytest.fixture
def boss(home, passcode, recovery):
    """The delegator's lockbox, and the one most single-party rows run in."""
    with produce.Lockbox.create(path=home, passcode=passcode, timeout=8.0, recovery=recovery) as opened:
        yield opened


@pytest.fixture
def staff(tmp_path, passcode, recovery):
    """The delegatee's lockbox — a second party, not a mock of one."""
    with produce.Lockbox.create(path=str(tmp_path / "staff"), passcode=passcode,
                                timeout=8.0, recovery=recovery) as opened:
        yield opened


@pytest.fixture
def outsider(tmp_path, passcode, recovery):
    """A third party who controls neither identifier and only watches.

    A delegator cannot hold its own delegatee as a *contact*: keripy sends a nonlocally sourced
    event whose delegator is a local hab to the misfit escrow, which is the spec's "protected
    channel" rule for approval (`:1777`) enforced one layer down. So the party that ends up with
    somebody else's delegated identifier in its address book is somebody outside the ceremony.
    """
    with produce.Lockbox.create(path=str(tmp_path / "outsider"), passcode=passcode,
                                timeout=8.0, recovery=recovery) as opened:
        yield opened


async def known(party, pool):
    """Learn where both witnesses live, by the OOBI route a real caller would use."""
    return tuple([await party.learn_witness(oobi=pool.oobi(aid)) for aid in pool.aids])


async def delegation(boss, staff, pool):
    """A delegator facet and an unapproved delegatee facet, both fully witnessed."""
    top = await boss.mint(witnesses=await known(boss, pool), toad=2, alias="boss")
    sub = await staff.mint(witnesses=await known(staff, pool), toad=2, alias="staff",
                           delegator=top.aid)
    return top, sub


async def complete(top, sub):
    """Drive the whole ceremony: request, approve, accept."""
    approval = await top.approve(request=sub.approval_request())
    return await sub.accept(approval=approval)


# --- Q1 to Q7: what waits on a delegator ---

async def test_a_delegated_facet_awaiting_its_seal_is_one_row(boss, staff, pool):
    """Q1. The fact the queue exists to show: an identifier that exists and cannot yet be used.

    keripy accepts a delegatee's own `dip` locally, so the facet has a key state and looks ready
    (`@8vhr5458`). What is missing is one seal from one party, which is what the counts say.
    """
    top, sub = await delegation(boss, staff, pool)

    (row,) = staff.pending()

    assert row.aid == sub.aid
    assert row.alias == "staff"
    assert row.act == DELEGATION
    assert row.sn == 0
    assert row.said == sub.key_state.said
    assert (row.held, row.needed, row.missing) == (0, 1, (top.aid,))


async def test_the_move_is_not_mine_when_the_delegator_is_a_stranger(boss, staff, pool):
    """Q2. **[D]** Half of `@3k0l2kdk`'s "who am I blocking". The delegatee cannot finish this
    alone and neither party can (`:1609`), so the queue must not tell its owner to act."""
    _, sub = await delegation(boss, staff, pool)

    (row,) = staff.pending()

    assert row.waiting_on_me is False


async def test_the_move_is_mine_when_the_delegator_is_also_one_of_mine(boss, pool):
    """Q3. **[D]** The other half, and not a curiosity: two AIDs in one process is an explicitly
    supported deployment (`@8vhr5458`), which is exactly why heti carries bytes instead of a
    transport. The same fact about the same delegation flips answer on who holds the keys."""
    witnesses = await known(boss, pool)
    top = await boss.mint(witnesses=witnesses, toad=2, alias="boss")
    sub = await boss.mint(witnesses=witnesses, toad=2, alias="staff", delegator=top.aid)

    (row,) = boss.pending()

    assert row.aid == sub.aid
    assert row.missing == (top.aid,)
    assert row.waiting_on_me is True


async def test_a_root_facet_waits_for_nobody(boss, pool):
    """Q4. Nothing above it, so nothing to wait for — one shape, not two (`@8vhr5458`)."""
    await boss.mint(witnesses=await known(boss, pool), toad=2, alias="boss")

    assert boss.pending() == ()


async def test_a_completed_ceremony_leaves_nothing_waiting(boss, staff, pool):
    """Q5. The queue empties when the thing it was reporting is done."""
    top, sub = await delegation(boss, staff, pool)

    await complete(top, sub)

    assert staff.pending() == ()
    assert sub.approved is True


async def test_an_interaction_does_not_put_a_settled_delegation_back_in_the_queue(boss, staff,
                                                                                  pool):
    """Q6. A delegator seals establishment events, and an `ixn` is not one (`:1615`).

    The queue asks whether the latest *establishment* event carries a seal, so an anchor — which
    changes no keys and needs nobody's approval — leaves the delegation settled. Reading the
    latest event of any kind instead would invent a row nobody is waiting on.
    """
    top, sub = await delegation(boss, staff, pool)
    await complete(top, sub)

    await sub.anchor(seals=[{"d": "E" + "A" * 43}])

    assert sub.key_state.sn == 1, "the interaction event is in the key history"
    assert staff.pending() == ()


async def test_a_delegated_rotation_waits_all_over_again_at_its_own_sn(boss, staff, pool):
    """Q7. Every delegated establishment event is sealed, not just the first (`:1615`, K7).

    The row tracks the event actually in flight, so its `sn` and `said` move with the rotation
    rather than staying on the inception the ceremony already settled.
    """
    top, sub = await delegation(boss, staff, pool)
    await complete(top, sub)

    await sub.rotate()

    (row,) = staff.pending()
    assert row.act == DELEGATION
    assert row.sn == 1
    assert row.said == sub.key_state.said
    assert row.waiting_on_me is False


# --- Q8 to Q12: what waits on witnesses ---

async def test_a_facet_short_of_toad_says_how_many_receipts_are_in(boss, pool):
    """Q8. Tick `4fur`: "a screen cannot say '1 of 2 receipts in'". Now it can, and it can name
    which witness still owes one — the designation is public, so the shortfall is nameable."""
    witnesses = await known(boss, pool)
    pool.set(witnesses[1], DROP)
    with pytest.raises(errors.BakoboError) as caught:
        await boss.mint(witnesses=witnesses, toad=2, alias="mine", timeout=4.0)
    aid = caught.value.code_args[0]

    (row,) = boss.pending()

    assert row.aid == aid
    assert row.alias == "mine"
    assert row.act == WITNESS
    assert row.sn == 0
    assert row.said == boss.facet(aid=aid).key_state.said
    assert (row.held, row.needed) == (1, 2)
    assert row.missing == (witnesses[1],), "the witness that answered is not owed anything"


async def test_the_move_is_mine_when_receipts_are_owed(boss, pool):
    """Q9. **[D]** heti's own `publish()` finishes this, so the next move is the owner's — the
    answer `@3k0l2kdk` wants a wallet to be able to show without asking anybody."""
    witnesses = await known(boss, pool)
    for aid in witnesses:
        pool.set(aid, DROP)
    with pytest.raises(errors.BakoboError) as caught:
        await boss.mint(witnesses=witnesses, toad=2, timeout=4.0)

    (row,) = boss.pending()

    assert row.aid == caught.value.code_args[0]
    assert row.waiting_on_me is True
    assert (row.held, row.needed) == (0, 2)
    assert row.missing == witnesses, "both were designated and neither has receipted"


async def test_a_facet_at_exactly_its_toad_is_not_pending(boss, pool):
    """Q10. The boundary, stated rather than guessed: short of toad is `held < needed`, strictly.

    At toad the event has occurred and the controller is accountable for it (`@0wrjurj0`), so a
    queue that listed it would be asking somebody to finish something that is finished. A receipt
    arriving above toad is kept and does not make it pending either.
    """
    witnesses = await known(boss, pool)
    await boss.mint(witnesses=witnesses, toad=2, alias="exactly")
    await boss.mint(witnesses=witnesses, toad=1, alias="over")

    assert boss.pending() == ()


async def test_a_facet_with_no_witnesses_is_not_pending(boss):
    """Q11. Toad 0 is satisfied trivially, and nothing is owed by nobody."""
    await boss.mint(witnesses=(), toad=0, alias="alone")

    assert boss.pending() == ()


async def test_somebody_elses_identifier_is_never_in_my_queue(boss, staff, outsider, pool):
    """Q12. **[D]** The queue is what *this party* is waiting on, or is being waited on for.

    A third party watches the whole ceremony from outside and ends up holding both identifiers in
    its address book — including a delegated one whose approving seal is nowhere in *its* store,
    because `aess` is written only where an approval was taken up. So a queue built over every key
    state a lockbox holds, rather than over its own facets, would report a stranger's delegation
    as pending and tell this party about a wait that was never theirs. It can neither publish for
    somebody else nor approve on their behalf, so there is nothing here for it to do.
    """
    top, sub = await delegation(boss, staff, pool)
    await complete(top, sub)
    await settle()  # the witnesses' own scheduler has to catch up before one will serve the KEL

    for aid in (top.aid, sub.aid):
        witness = pool.aids[0]
        await outsider.add_other(oobi=f"{pool.relays[witness].url}oobi/{aid}/witness/{witness}",
                                 alias="theirs")

    assert outsider.facet(aid=sub.aid).key_state.delegator == top.aid, "the contact really is here"
    assert outsider.pending() == ()


# --- Q13 to Q16: the shape of the answer ---

def test_an_empty_lockbox_has_an_empty_queue(home, passcode, recovery):
    """Q13. A lockbox with no facets is waiting on nothing, which is an answer and not an error."""
    with produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery) as box:
        assert box.pending() == ()


def test_a_row_is_frozen_and_the_type_is_part_of_the_package():
    """Q13b. A read model a screen cannot edit under itself, named where every other read model
    in this package is named — `CredentialEntry`, `SchemaEntry`, `AcdcVerdict`."""
    from heti.anchored.produce import Pending

    row = Pending(aid="EAID", alias=None, act=WITNESS, sn=0, said="ESAID",
                  waiting_on_me=True, held=1, needed=2, missing=("BWIT",))

    with pytest.raises(dataclasses.FrozenInstanceError):
        row.held = 2


async def test_the_queue_is_ordered_and_the_same_on_every_reading(boss, staff, pool):
    """Q14. Ordered by `(aid, sn, act)` ascending, so two machines holding the same facts list
    them the same way and a screen does not reshuffle between refreshes. The AIDs are digests, so
    their order is unrelated to the order the facets were minted in."""
    top = await boss.mint(witnesses=await known(boss, pool), toad=2, alias="boss")
    witnesses = await known(staff, pool)
    minted = [await staff.mint(witnesses=witnesses, toad=2, delegator=top.aid) for _ in range(3)]

    rows = staff.pending()

    assert [row.aid for row in rows] == sorted(facet.aid for facet in minted)
    assert rows == staff.pending(), "two readings of an unchanged store disagreed"


async def test_two_kinds_of_wait_on_one_facet_are_two_rows(boss, staff, pool):
    """Q15. **[D]** Fail closed: never let one fact hide another (ledger #16).

    A delegated facet short of its own toad is waiting on both, and the two waits are genuinely
    different — the receipts are the owner's to finish, and until they are in, the delegator is
    forbidden to seal anything (`:1777`, K11). So one row would have to drop a true fact, and the
    same identifier at the same sequence number honestly answers "is this mine" both ways.
    """
    top = await boss.mint(witnesses=await known(boss, pool), toad=2, alias="boss")
    designated = await known(staff, pool)
    pool.set(designated[1], DROP)
    sub = await staff.mint(witnesses=designated, toad=2, alias="staff", delegator=top.aid,
                           timeout=4.0)

    rows = staff.pending()

    assert [row.aid for row in rows] == [sub.aid, sub.aid]
    assert [row.sn for row in rows] == [0, 0]
    assert [row.act for row in rows] == [DELEGATION, WITNESS]
    assert [row.waiting_on_me for row in rows] == [False, True]
    assert [row.missing for row in rows] == [(top.aid,), (designated[1],)]


def test_reading_the_queue_of_a_closed_lockbox_raises(home, passcode, raises_code, recovery):
    """Q16. The whole surface shuts, read models included — a closed lockbox never quietly
    reopens itself to answer a question."""
    box = produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery)
    box.close()

    with raises_code(errors.LOCKBOX_CLOSED):
        box.pending()


# --- Q17 to Q19: a multisig in flight, which is what tick `3wdu` was about ---
#
# `@3k0l2kdk` planned these rows over `db.gpse`, `db.gdee` and `db.gpwe` — keripy's `Counselor`
# escrows. That plan was wrong, and measuring it is what showed why: **heti does not run the
# `Counselor`** (@8vhr5458 refused its whole stack), so those escrows are never written and stay
# empty however many ceremonies are in flight. What heti's own path leaves behind is the group
# itself — a hab with an identifier, absent from `kevers` because its inception is still short of
# signatures — and `db.sigs`, which holds one indexed signature per member who has signed. Roster
# order comes from `smids` and the threshold from the inception's own `kt`, so every field of a row
# is derivable without the escrows the design named.

MULTISIG = "multisig-inception"


async def proposed(first, second, pool, **overrides):
    """A multisig one member has signed and the other has not: the ordinary in-flight state."""
    witnesses = tuple([await first.learn_witness(oobi=pool.oobi(aid)) for aid in pool.aids])
    for aid in pool.aids:
        await second.learn_witness(oobi=pool.oobi(aid))
    alice = await first.mint(witnesses=witnesses, toad=2, alias="alice")
    bob = await second.mint(witnesses=witnesses, toad=2, alias="bob")
    await first.add_other(oobi=bob.oobis[0], alias="bob")
    await second.add_other(oobi=alice.oobis[0], alias="alice")
    settings = dict(members=[alice.aid, bob.aid], isith="2", witnesses=witnesses, toad=2)
    settings.update(overrides)
    return alice, bob, witnesses, alice.propose_group(**settings)


async def test_a_multisig_short_of_its_signatures_is_one_row(boss, staff, pool):
    """Q17. **[3wdu]** The row a person needs to see that a ceremony is under way at all.

    One signature of the two in hand, and the member still owed named rather than counted — the
    same "1 of 2, and here is who" `Q8` gives for receipts.
    """
    alice, bob, _, _ = await proposed(boss, staff, pool)

    rows = [row for row in boss.pending() if row.act == MULTISIG]

    assert len(rows) == 1
    assert rows[0].held == 1
    assert rows[0].needed == 2
    assert rows[0].missing == (bob.aid,)
    assert rows[0].alias is None
    assert alice.aid not in rows[0].missing


async def test_the_move_is_not_mine_while_another_member_owes_a_signature(boss, staff, pool):
    """Q18. **[3wdu]** Deriving is what signs, so a member holding the group has already signed.

    What is missing is somebody else's, which is exactly the fact `@3k0l2kdk` says the queue
    exists to report: a person opening a wallet wants to know who they are blocking, and here
    they are not the blocker.
    """
    await proposed(boss, staff, pool)

    rows = [row for row in boss.pending() if row.act == MULTISIG]

    assert rows[0].waiting_on_me is False


async def test_a_weighted_multisig_counts_the_fewest_signatures_that_could_finish_it(boss, staff,
                                                                                    pool):
    """Q19. **[3wdu]** A weighted threshold is not a count, so the count has to be derived.

    `["1/2","1/2"]` is vlei-qvi's own two-of-two written as weights, and a queue that reported
    the roster size would be right here by accident. Reporting the fewest signatures whose
    weights can reach unity is right for any weighting.
    """
    await proposed(boss, staff, pool, isith=["1/2", "1/2"])

    rows = [row for row in boss.pending() if row.act == MULTISIG]

    assert rows[0].held == 1
    assert rows[0].needed == 2


async def test_an_assembled_multisig_is_no_longer_waiting_for_signatures(boss, staff, pool):
    """Q20. **[3wdu]** Once the threshold is met the group has key state, and the row goes.

    The queue asks the store whether the inception was accepted, never whether heti folded
    enough artifacts to think it should have been.
    """
    alice, bob, _, proposal = await proposed(boss, staff, pool)
    signature = bob.join_group(proposal=proposal)
    # Asserted before as well as after, or "no row" would be trivially true of a build with no
    # such row at all, and this would pass while proving nothing (ledger #22).
    assert [row for row in boss.pending() if row.act == MULTISIG] != []

    await alice.assemble_group(proposal=proposal, signatures=[signature], timeout=8.0)

    assert [row for row in boss.pending() if row.act == MULTISIG] == []


# --- Q21 to Q23: a multisig ROTATION in flight ---
#
# A group whose members are still signing an *inception* has no key state, which is what `Q17`
# keys on. A group rotating has key state — the accepted event is the old one, with its receipts
# complete — so none of the rows above fire and the queue went quiet at exactly the moment a
# person most needs it. Detection is keripy's own: an unaccepted event sits in `db.pses` at
# `kever.sn + 1`, which is where `getEscrowedEvent` looks for it too.

ROTATION = "multisig-rotation"


async def rotating(first, second, pool):
    """A complete group whose members have proposed a rotation nobody else has signed."""
    alice, bob, _, proposal = await proposed(first, second, pool)
    signature = bob.join_group(proposal=proposal)
    group = await alice.assemble_group(proposal=proposal, signatures=[signature],
                                       alias="board", timeout=8.0)
    # Both parties assemble. A member signs from the key state ITS OWN store holds, so a member
    # that joined but never assembled is still at the previous event and cannot act on the next
    # one — which is a trap for a test author rather than a defect.
    await bob.assemble_group(proposal=proposal, signatures=[proposal], alias="board", timeout=8.0)
    # `rekey` is the precondition for any group rotation: every member rotates its own facet, and
    # every party then LOOKS, because another party's rotation is invisible until somebody does.
    # Reused from the grouping bundle rather than re-derived — the reason is written there.
    from .test_grouping import rekey

    await rekey((first, alice), (second, bob))
    rotation = group.propose_rotation(members=[alice.aid, bob.aid], isith="2", nsith="2")
    return alice, bob, group, rotation


async def test_a_multisig_rotation_short_of_its_signatures_is_one_row(boss, staff, pool):
    """Q21. **[3wdu]** The row that keeps the queue answering once a group can act.

    A rotating group has key state, so nothing above it fires: `approved` is true and the accepted
    event's receipts are complete. Without this row a person driving the ceremony that changes who
    controls their identifier sees an empty queue.
    """
    alice, bob, group, _ = await rotating(boss, staff, pool)

    rows = [row for row in boss.pending() if row.act == ROTATION]

    assert len(rows) == 1
    assert rows[0].aid == group.group.aid
    assert rows[0].alias == "board"
    assert rows[0].sn == 1, "the rotation in flight, not the inception already accepted"
    assert rows[0].held == 1
    assert rows[0].needed == 2
    assert rows[0].missing == (bob.aid,)
    assert rows[0].waiting_on_me is False


async def test_an_assembled_rotation_leaves_the_queue_empty_again(boss, staff, pool):
    """Q22. **[3wdu]** The row goes when keripy accepts the event, not when heti folds enough.

    Asserted before as well as after, or "no row" would be trivially true of a build that never
    produced one, and this would pass while proving nothing (ledger #22).
    """
    alice, bob, group, rotation = await rotating(boss, staff, pool)
    assert [row for row in boss.pending() if row.act == ROTATION] != []

    signature = bob.join_group(proposal=rotation)
    await alice.assemble_group(proposal=rotation, signatures=[signature], timeout=8.0)

    assert [row for row in boss.pending() if row.act == ROTATION] == []


async def test_a_rotation_row_still_names_who_owes_it_after_a_restart(
        boss, staff, pool, home, passcode):
    """Q21 across a close. A reopened lockbox holds only its own key state in memory, and keripy's
    ``kevers.items()`` walks memory alone, so the member still owed went unnamed (imbu ad3b07c)."""
    _, bob, _, _ = await rotating(boss, staff, pool)
    boss.close()

    with produce.Lockbox.open(path=home, passcode=passcode, timeout=8.0) as reopened:
        (row,) = [row for row in reopened.pending() if row.act == ROTATION]
        assert row.missing == (bob.aid,)


def test_the_owed_are_named_from_the_parties_that_could_sign_and_never_a_remote_group():
    """The restart fix's hostile pass, p1.1 and p1.2. A remote group shares its first member's key
    and carries no ``mhab`` here, and an identifier no party here could sign as is never loaded."""
    from types import SimpleNamespace

    from heti.anchored.produce import pending

    from .test_readthrough import _AfterRestart

    def kever(*keys):
        return SimpleNamespace(verfers=[SimpleNamespace(qb64=key) for key in keys])

    class Watched(_AfterRestart):
        def __contains__(self, aid):
            assert aid != "Estranger", "every stored key state was walked"
            return super().__contains__(aid)

    kevers = Watched(Egroup=kever("Ka", "Kb"), Ealice=kever("Ka"), Ebob=kever("Kb"),
                     Etheirs=kever("Kb", "Kc"), Estranger=kever("Ks"))
    lockbox = SimpleNamespace(
        _hab=lambda aid: SimpleNamespace(smids=["Ealice", "Ebob"], rmids=["Ealice", "Ebob"]),
        _hby=SimpleNamespace(kevers=kevers, habs={"Egroup": SimpleNamespace(mhab=object()),
                                                  "Ealice": SimpleNamespace(mhab=None)}),
        _contacts=SimpleNamespace(list=lambda: [{"id": "Etheirs"}, {"id": "Ebob"},
                                                {"id": "Eunresolved"}]))
    assert pending._unsigned(lockbox, "Egroup", ["Ka", "Kb"], {0}) == ("Ebob",)
    assert pending._unsigned(lockbox, "Egroup", ["Ka", "Kb"], set()) == ("Ealice", "Ebob")


async def test_an_inception_and_a_rotation_are_never_the_same_row(boss, staff, pool):
    """Q23. The two multisig rows key on opposite facts, and one group is only ever in one.

    An inception in flight has no key state; a rotation in flight has it. A group cannot be in
    both conditions, and a queue that reported both for one identifier would be describing a
    state that cannot exist.
    """
    alice, bob, group, _ = await rotating(boss, staff, pool)

    acts = [row.act for row in boss.pending() if row.aid == group.group.aid]

    assert acts == [ROTATION]


async def test_a_rotation_names_the_member_still_owed_and_never_the_group_itself(boss, staff, pool):
    """Q24. **[P-7DPC]** A group's own current keys ARE its members' keys.

    So resolving an event's key list back to identifiers over every key state in the store maps a
    member's key to whichever identifier the walk reached first — and for a group that can be the
    group. A queue saying an identifier owes itself a signature is nonsense a person cannot act on,
    and it hid behind the two-member case where the group and the first member share a key.

    **Honest about its own reach:** whether the defect MANIFESTS depends on which member sorts
    first, since the group's first key is the lexicographically first member's and the misnaming
    only shows when that member is the one still owed. So this row catches a regression about half
    the time on random key material. It is stated as a property over every named party rather than
    as one expected value, because that is the claim that is true on every run.
    """
    alice, bob, group, _ = await rotating(boss, staff, pool)

    rows = [row for row in boss.pending() if row.act == ROTATION]

    assert group.group.aid not in rows[0].missing, "a group never owes itself a signature"
    assert set(rows[0].missing) <= {alice.aid, bob.aid}, (
        f"every party named as owing must be a member, got {rows[0].missing}"
    )
