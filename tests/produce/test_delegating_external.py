"""A delegated identifier whose keys an external signer holds (`this.i` @02wuqkny).

The ceremony is @8vhr5458's, run by two real lockboxes against real witnesses, exactly as
`test_delegating.py` runs it; what changes is that the delegatee's keys, and in one row the
delegator's, live in a signer heti never sees inside. heti builds a `dip` and every later `drt`,
and the signer protocol is the same four operations a root identifier uses.

The fake signer here is an enclave: its keys live in a closure, it has no attribute that reveals
them, and the only thing it ever hands heti is a public key, a digest or a signature. The test
keeps a private copy of every seed it made so it can prove none of them reached anything heti
wrote or emitted.
"""

import os

import pytest
from keri.core import Salter

from heti.anchored import produce
from heti.anchored.consume import Evidence, Segment, resolve_key_state
from heti.anchored.produce import errors, signers

from .witnesses import Pool

A_DIGEST = "EBelQskn5B8W5CF6NeuDnyETFUCPcB4pHCL31SChQh9Z"


def enclave(spill: list):
    """A signer whose keys cannot be read back out of it, only used.

    ``spill`` is the test's side channel: each seed is appended as it is made, so a row can search
    heti's output for it. Nothing heti is handed carries it.
    """
    salter = Salter()
    made = []  # signers by index, closed over; the object below has no attribute holding them
    state = {"index": None, "last": False}

    def key(index):
        while len(made) <= index:
            signer = salter.signer(path=str(len(made)), transferable=True, temp=True)
            spill.append(signer)
            made.append(signer)
        return made[index]

    def keys():
        index = state["index"]
        upcoming = None if state["last"] else signers.digest_of(key(index + 1).verfer.qb64)
        return signers.SignerKeys(verkey=key(index).verfer.qb64, next_digest=upcoming)

    class Enclave:
        __slots__ = ()

        async def incept(self):
            if state["index"] is not None:
                raise RuntimeError("already incepted")
            state["index"] = 0
            return keys()

        async def rotate(self, *, current, last=False):
            if current != key(state["index"]).verfer.qb64 or state["last"]:
                raise RuntimeError("not the current key")
            state["index"] += 1
            state["last"] = bool(last)
            return keys()

        async def keys(self):
            return None if state["index"] is None else keys()

        async def sign(self, *, data):
            return bytes(key(state["index"]).sign(bytes(data)).raw)

    return Enclave()


@pytest.fixture
async def pool():
    running = await Pool(count=2).start()
    try:
        yield running
    finally:
        await running.stop()


@pytest.fixture
def boss(home, passcode, recovery):
    """The delegator's lockbox."""
    with produce.Lockbox.create(path=home, passcode=passcode, timeout=8.0,
                                recovery=recovery) as opened:
        yield opened


@pytest.fixture
def staff_home(tmp_path):
    return str(tmp_path / "staff")


@pytest.fixture
def staff(staff_home, passcode, recovery):
    """The delegatee's lockbox, a second party."""
    with produce.Lockbox.create(path=staff_home, passcode=passcode, timeout=8.0,
                                recovery=recovery) as opened:
        yield opened


@pytest.fixture
def spill():
    return []


async def known(party, pool):
    return tuple([await party.learn_witness(oobi=pool.oobi(aid)) for aid in pool.aids])


async def delegation(boss, staff, pool, spill, *, boss_signer=None):
    top = await boss.mint(witnesses=await known(boss, pool), toad=2, alias="boss",
                          signer=boss_signer)
    sub = await staff.mint(witnesses=await known(staff, pool), toad=2, alias="staff",
                           delegator=top.aid, signer=enclave(spill))
    return top, sub


async def complete(top, sub):
    return await sub.accept(approval=await top.approve(request=sub.approval_request()))


def _ilks(facet):
    return [event.ilk for event in facet.events()]


def _verified(facet, delegator):
    """Key state a third party establishes from the two KELs alone, delegation chain included."""
    return resolve_key_state(aid=facet.aid, evidence=Evidence(parts=(
        Segment(stream=facet.kel(), source=None), Segment(stream=delegator.kel(), source=None))))


def _demand_unspilled(spill, *, box, emitted, home):
    """No seed the enclave made appears in anything heti emitted, stored or wrote to disk."""
    keystore = box._hby.mgr.ks
    for signer in spill:
        assert keystore.pris.get(signer.verfer.qb64, decrypter=box._hby.mgr.decrypter) is None
        for needle in (signer.qb64b, bytes(signer.raw)):
            for blob in emitted:
                assert needle not in blob
            for root, _, files in os.walk(home):
                for name in files:
                    with open(os.path.join(root, name), "rb") as handle:
                        assert needle not in handle.read(), os.path.join(root, name)


# --- D1: minting ---

async def test_a_delegated_external_identifier_is_a_dip_awaiting_approval(boss, staff, pool,
                                                                          spill):
    top, sub = await delegation(boss, staff, pool, spill)

    assert isinstance(sub, produce.OwnFacet)
    assert sub.approved is False
    assert sub.key_state.delegator == top.aid
    assert _ilks(sub) == ["dip"]
    assert sub.key_state.keys == (spill[0].verfer.qb64,)
    assert sub.key_state.next_keys == (signers.digest_of(spill[1].verfer.qb64),)
    assert staff._hby.mgr.ks.sits.get(sub.aid) is None


async def test_an_unapproved_external_delegatee_refuses_what_a_verifier_would_reject(
        boss, staff, pool, spill, raises_code):
    _, sub = await delegation(boss, staff, pool, spill)

    for act in (lambda: sub.sign_async(data=b"x"), lambda: sub.rotate(), lambda: sub.abandon(),
                lambda: sub.anchor(seals=({"d": A_DIGEST},))):
        with raises_code(errors.PENDING_APPROVAL):
            await act()
    assert _ilks(sub) == ["dip"]


async def test_a_delegated_external_identifier_still_refuses_algorithm_and_recovery(
        boss, staff, pool, spill, recovery):
    top = await boss.mint(witnesses=(), toad=0)

    with pytest.raises(TypeError, match="algorithm"):
        await staff.mint(witnesses=(), toad=0, delegator=top.aid, signer=enclave(spill),
                         algorithm=produce.Algorithm.P256)
    with pytest.raises(TypeError, match="recovery"):
        await staff.mint(witnesses=(), toad=0, delegator=top.aid, signer=enclave(spill),
                         recovery=recovery)


# --- D2: the ceremony, which carries no key ---

async def test_the_ceremony_completes_and_no_seed_leaves_the_signer(boss, staff, staff_home, pool,
                                                                   spill):
    top, sub = await delegation(boss, staff, pool, spill)

    request = sub.approval_request()
    approval = await top.approve(request=request)
    state = await sub.accept(approval=approval)
    signature = await sub.sign_async(data=b"now this means something")
    await sub.anchor(seals=({"d": A_DIGEST},))

    assert sub.approved is True and state.delegator == top.aid
    assert signature
    assert _verified(sub, top).key_state.delegator == top.aid
    _demand_unspilled(spill, box=staff, emitted=(request, approval, sub.kel(), signature),
                      home=staff_home)


async def test_an_external_delegator_approves(boss, staff, pool, spill):
    top, sub = await delegation(boss, staff, pool, spill, boss_signer=enclave([]))

    await complete(top, sub)

    assert sub.approved is True
    assert _ilks(top) == ["icp", "ixn"]


# --- D3: delegated rotation and abandonment ---

async def test_rotating_an_external_delegatee_is_a_drt_that_needs_approving_again(
        boss, staff, pool, spill):
    top, sub = await delegation(boss, staff, pool, spill)
    await complete(top, sub)

    state = await sub.rotate()

    assert _ilks(sub) == ["dip", "drt"]
    assert state.keys == (spill[1].verfer.qb64,)
    assert sub.approved is False, "a drt is an establishment event and needs its own seal"

    await complete(top, sub)
    assert sub.approved is True
    assert _verified(sub, top).key_state.sn == 1


async def test_abandoning_an_external_delegatee_is_a_drt_to_nothing(boss, staff, pool, spill):
    top, sub = await delegation(boss, staff, pool, spill)
    await complete(top, sub)

    state = await sub.abandon()

    assert _ilks(sub) == ["dip", "drt"]
    assert state.next_keys == ()
    await complete(top, sub)
    assert sub.approved is True


# --- D4: a reopened lockbox ---

async def test_accept_needs_no_signer_and_attach_works_on_an_unapproved_facet(
        boss, staff_home, passcode, recovery, pool, spill, raises_code):
    top = await boss.mint(witnesses=await known(boss, pool), toad=2, alias="boss")
    signer = enclave(spill)
    with produce.Lockbox.create(path=staff_home, passcode=passcode, timeout=8.0,
                                recovery=recovery) as staff:
        sub = await staff.mint(witnesses=await known(staff, pool), toad=2, delegator=top.aid,
                               signer=signer)
        request, aid = sub.approval_request(), sub.aid
    approval = await top.approve(request=request)

    with produce.Lockbox.open(path=staff_home, passcode=passcode, timeout=8.0) as staff:
        sub = staff.facet(aid=aid)
        await sub.accept(approval=approval)
        assert sub.approved is True
        with raises_code(errors.SIGNER_DETACHED):
            await sub.sign_async(data=b"x")

        await staff.attach_signer(aid=aid, signer=signer)
        assert await sub.sign_async(data=b"x")


async def test_a_signer_attaches_to_a_delegatee_still_awaiting_approval(
        boss, staff_home, passcode, recovery, pool, spill):
    top = await boss.mint(witnesses=await known(boss, pool), toad=2, alias="boss")
    signer = enclave(spill)
    with produce.Lockbox.create(path=staff_home, passcode=passcode, timeout=8.0,
                                recovery=recovery) as staff:
        aid = (await staff.mint(witnesses=await known(staff, pool), toad=2, delegator=top.aid,
                                signer=signer)).aid

    with produce.Lockbox.open(path=staff_home, passcode=passcode, timeout=8.0) as staff:
        await staff.attach_signer(aid=aid, signer=signer)
        sub = staff.facet(aid=aid)
        assert sub.approved is False
        await complete(top, sub)
        assert sub.approved is True


async def test_an_approval_from_a_delegator_that_forbids_delegation_is_refused(
        boss, staff, pool, spill, raises_code):
    top = await boss.mint(witnesses=await known(boss, pool), toad=2, do_not_delegate=True)
    sub = await staff.mint(witnesses=await known(staff, pool), toad=2, delegator=top.aid,
                           signer=enclave(spill))
    event = sub.events()[-1]
    await top.anchor(seals=[dict(i=sub.aid, s=format(event.sn, "x"), d=event.said)])

    with raises_code(errors.DELEGATION_FORBIDDEN):
        await sub.accept(approval=top.kel())
    assert sub.approved is False


async def test_a_malformed_delegator_is_refused_before_the_signer_makes_keys(staff, spill):
    signer = signers.SoftwareSigner()

    with pytest.raises(ValueError, match="delegator"):
        await staff.mint(witnesses=(), toad=0, delegator="wrong", signer=signer)

    assert signer.index is None, "the signer was asked for nothing"
