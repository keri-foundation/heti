"""What a former member's screens say (@6z382ntl, tick 6sad).

A member that departed cooperatively assembles its own removal, so its lockbox knows it took
part and no longer does. Removal by the others is the half that waits on tick 6ftf.
"""

from .conftest import RECOVERY

import pytest
from produce.test_grouping import assembled_trio, introduced, rekey
from produce.witnesses import Pool

from heti.anchored import produce
from heti.tui.commands import run_line
from heti.tui.session import Session

PASSCODE = "former-member-passcode-0123"


@pytest.fixture
async def pool():
    running = await Pool(count=2).start()
    try:
        yield running
    finally:
        await running.stop()


@pytest.fixture
def lockboxes(tmp_path):
    opened = [produce.Lockbox.create(recovery=RECOVERY, path=str(tmp_path / name), passcode=PASSCODE, timeout=8.0)
              for name in ("first", "second", "third")]
    try:
        yield opened
    finally:
        for box in opened:
            box.close()


async def test_a_former_members_screens_say_it_took_part_and_cannot_act(
        lockboxes, pool, console_factory):
    first, second, third = lockboxes
    alice, bob, carol, witnesses = await introduced(pool, first, second, third)
    ours, theirs, hers = await assembled_trio(alice, bob, carol, witnesses)
    hers.group.rename(alias="the-board")
    await rekey((first, alice), (second, bob), (third, carol))
    proposal = ours.propose_rotation(members=[alice.aid, bob.aid], isith=["1/2", "1/2"],
                                     departing=[carol.aid], nsith="2")
    signatures = [theirs.join(proposal=proposal), hers.join(proposal=proposal)]
    await ours.assemble(proposal=proposal, signatures=signatures)
    await hers.assemble(proposal=proposal, signatures=[proposal, signatures[0]])

    # The ordinary case, for contrast: alice's lockbox holds one current member, so `use` on
    # the multisig acts through it without asking which.
    ours.group.rename(alias="the-board")
    theirs_live = Session(console=console_factory())
    theirs_live.lockbox = first
    assert run_line("use the-board", theirs_live) == 0
    assert theirs_live.active.member.aid == alice.aid

    live = Session(console=console_factory())
    live.lockbox = third
    assert run_line("whois the-board", live) == 0
    assert "a multisig of 3 members, and you took part." in live.console.out.getvalue()
    assert run_line("use the-board", live) == 2
    assert "e.state.conflict.facet.notmember.f" in live.console.err.getvalue()
    assert live.active is None
