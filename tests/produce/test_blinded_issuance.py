"""Blinded issuance, one registry per credential (tick 7vhf, the node beneath @895yr58n).

Issuing a credential incepts a registry of its own and blinds its issued state in a ``bup``; the
registry's salt is held encrypted by the issuer and handed to the issuee sealed to its keys. The
oracle for "a stock-keripy verifier accepts it" is keripy's own ``regeventing.vetBinds``.
"""

import pytest
from keri.acdc import regeventing
from keri.core import BlindState, Blinder, serdering
from keri.core.signing import Decrypter
from keri.kering import Ilks

from heti.anchored import produce

from .test_registries import ATTRS, SCHEMA_RAW

NONE = dict(witnesses=(), toad=0)


@pytest.fixture
def box(home, passcode):
    with produce.Lockbox.create(path=home, passcode=passcode) as opened:
        yield opened


async def _issuer_and_holder(box):
    issuer = await box.mint(alias="issuer", **NONE)
    holder = await box.mint(alias="holder", **NONE)
    return issuer, holder, box.learn_schema(raw=SCHEMA_RAW)


def _events(chain: bytes):
    """The TEL events in a genus-pinned chain, in order."""
    body = chain[chain.index(b"{"):]
    events = []
    while body:
        serder = serdering.SerderACDC(raw=body)
        events.append(serder)
        body = body[serder.size:]
    return events


async def test_each_credential_incepts_a_registry_of_its_own(box):
    issuer, holder, schema = await _issuer_and_holder(box)
    one = await issuer.issue(schema=schema, attributes=ATTRS, issuee=holder.aid)
    two = await issuer.issue(schema=schema, attributes=ATTRS, issuee=holder.aid)
    assert one.regid != two.regid
    for issuance in (one, two):
        acdc = serdering.SerderACDC(raw=issuance.acdc[issuance.acdc.index(b"{"):])
        assert acdc.sad["rd"] == issuance.regid


async def test_the_chain_is_an_inception_and_a_blinded_update_and_never_an_upd(box):
    issuer, holder, schema = await _issuer_and_holder(box)
    issuance = await issuer.issue(schema=schema, attributes=ATTRS, issuee=holder.aid)
    assert [event.ilk for event in _events(issuance.chain)] == [Ilks.rip, Ilks.bup]


async def test_a_stock_keripy_verifier_accepts_the_chain_with_the_disclosed_blinder(box):
    """The point of 7vhf: keripy's own verifier for blinded chains, with nothing of heti's."""
    issuer, holder, schema = await _issuer_and_holder(box)
    issuance = await issuer.issue(schema=schema, attributes=ATTRS, issuee=holder.aid)
    rip, *updates = _events(issuance.chain)
    blinder = Blinder(clan=BlindState, qb64=issuance.blinder)
    record = regeventing.vetBinds(rip, updates, db=box._hby.db, blinders=[blinder],
                                  target=issuance.said, controller=issuer.aid)
    assert record.state == "issued"


async def test_the_issuee_alone_opens_the_salt_and_derives_the_same_blinder(box):
    """The designated-discloser handoff: the salt travels sealed to each of the issuee's current
    keys, and what the issuee derives from it is exactly the blinder the issuer committed to."""
    issuer, holder, schema = await _issuer_and_holder(box)
    issuance = await issuer.issue(schema=schema, attributes=ATTRS, issuee=holder.aid)
    hab = box._hby.habs[holder.aid]
    (sealed,) = issuance.sealed
    signer = hab.ks.pris.get(hab.kever.verfers[0].qb64, decrypter=hab.mgr.decrypter)
    salt = Decrypter(seed=signer.qb64b).decrypt(qb64=sealed).qb64
    derived = Blinder.blind(salt=salt, sn=1, acdc=issuance.said, state="issued")
    assert derived.qb64 == issuance.blinder
    assert salt not in repr(issuance), "the salt never appears in the clear"


async def test_the_issuer_keeps_the_salt_encrypted_and_can_derive_from_it(box):
    issuer, holder, schema = await _issuer_and_holder(box)
    issuance = await issuer.issue(schema=schema, attributes=ATTRS, issuee=holder.aid)
    from heti.anchored.produce import blinding

    stored = blinding.store(reger=box._reger).salts.get(keys=(issuance.regid,))
    salt = blinding.salt(lockbox=box, regid=issuance.regid)
    assert stored is not None and salt.encode() not in bytes(stored), "encrypted at rest"
    assert Blinder.blind(salt=salt, sn=1, acdc=issuance.said, state="issued").qb64 \
        == issuance.blinder


async def test_an_untargeted_credential_hands_no_salt_to_anybody(box):
    issuer, _, schema = await _issuer_and_holder(box)
    issuance = await issuer.issue(schema=schema, attributes=ATTRS)
    assert issuance.sealed == ()


# --- slice 2: revoking and churning a credential's registry ---


def _vetted(box, issuance, chain, salt):
    """keripy's own verdict on a chain, given every disclosure the salt derives."""
    from heti.anchored.produce import blinding

    rip, *updates = _events(chain)
    blinders = blinding.disclosed(salt=salt, said=issuance.said, updates=updates)
    return regeventing.vetBinds(rip, updates, db=box._hby.db, blinders=blinders,
                                target=issuance.said)


async def test_revoking_blinds_the_revoked_state_on_the_credentials_own_registry(box):
    from heti.anchored.produce import blinding

    issuer, holder, schema = await _issuer_and_holder(box)
    issuance = await issuer.issue(schema=schema, attributes=ATTRS, issuee=holder.aid)
    chain = await issuer.revoke(said=issuance.said)
    assert [event.ilk for event in _events(chain)] == [Ilks.rip, Ilks.bup, Ilks.bup]
    salt = blinding.salt(lockbox=box, regid=issuance.regid)
    assert _vetted(box, issuance, chain, salt).state == "revoked"


async def test_churn_adds_a_vacuous_update_and_the_state_reads_through_it(box):
    """A churned registry's head binds nothing, so a verifier needs every disclosure back to the
    last update that does — which the salt derives (keripy's vetBinds)."""
    from heti.anchored.produce import blinding

    issuer, holder, schema = await _issuer_and_holder(box)
    issuance = await issuer.issue(schema=schema, attributes=ATTRS, issuee=holder.aid)
    await issuer.churn(said=issuance.said)
    chain = await issuer.churn(said=issuance.said)
    assert [event.ilk for event in _events(chain)] == [Ilks.rip] + [Ilks.bup] * 3
    salt = blinding.salt(lockbox=box, regid=issuance.regid)
    assert _vetted(box, issuance, chain, salt).state == "issued"
    chain = await issuer.revoke(said=issuance.said)
    chain = await issuer.churn(said=issuance.said)
    assert _vetted(box, issuance, chain, salt).state == "revoked"


async def test_revoking_twice_is_refused_by_name(box, raises_code):
    from heti.anchored.produce import errors

    issuer, holder, schema = await _issuer_and_holder(box)
    issuance = await issuer.issue(schema=schema, attributes=ATTRS, issuee=holder.aid)
    await issuer.revoke(said=issuance.said)
    with raises_code(errors.ALREADY_REVOKED):
        await issuer.revoke(said=issuance.said)


async def test_revoking_or_churning_a_credential_this_facet_never_issued_is_refused(
        box, raises_code):
    from heti.anchored.produce import errors

    issuer, holder, schema = await _issuer_and_holder(box)
    issuance = await issuer.issue(schema=schema, attributes=ATTRS, issuee=holder.aid)
    for verb in ("revoke", "churn"):
        with raises_code(errors.NOT_ISSUED):
            await getattr(holder, verb)(said=issuance.said)
