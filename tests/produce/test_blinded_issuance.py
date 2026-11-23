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
from heti.anchored.produce import errors

from . import issuing
from .test_registries import ATTRS, SCHEMA_RAW

NONE = dict(witnesses=(), toad=0)


@pytest.fixture
def box(home, passcode, recovery):
    with produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery) as opened:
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


def _attributes(grant: bytes) -> dict:
    """The signed ``a`` section of a grant."""
    from heti.anchored.produce import ipex

    return ipex._exn(grant).serder.sad["a"]


async def test_the_issuee_alone_opens_the_salt_and_derives_the_same_blinder(box):
    """The designated-discloser handoff: the salt travels sealed to each of the issuee's current
    keys, and what the issuee derives from it is exactly the blinder the issuer committed to."""
    issuer, holder, schema = await _issuer_and_holder(box)
    issuance = await issuer.issue(schema=schema, attributes=ATTRS, issuee=holder.aid)
    hab = box._hby.habs[holder.aid]
    (sealed,) = _attributes(issuer.grant(recipient=holder.aid, issuance=issuance))["sealed"]
    signer = hab.ks.pris.get(hab.kever.verfers[0].qb64, decrypter=hab.mgr.decrypter)
    salt = Decrypter(seed=signer.qb64b).decrypt(qb64=sealed).qb64
    derived = Blinder.blind(salt=salt, sn=1, acdc=issuance.said, state="issued")
    assert derived.qb64 == issuance.blinder
    assert salt not in repr(issuance), "the salt never appears in the clear"
    stranger = await box.mint(alias="stranger", **NONE)
    assert "sealed" not in _attributes(issuer.grant(recipient=stranger.aid, issuance=issuance)), \
        "only the issuee is handed the salt"


async def test_the_issuer_keeps_the_salt_encrypted_and_can_derive_from_it(box):
    issuer, holder, schema = await _issuer_and_holder(box)
    issuance = await issuer.issue(schema=schema, attributes=ATTRS, issuee=holder.aid)
    from heti.anchored.produce import blinding

    stored = blinding.store(reger=box._reger).salts.get(keys=(issuer.aid, issuance.regid))
    salt = blinding.salt(lockbox=box, aid=issuer.aid, regid=issuance.regid)
    assert stored is not None and salt.encode() not in bytes(stored), "encrypted at rest"
    assert Blinder.blind(salt=salt, sn=1, acdc=issuance.said, state="issued").qb64 \
        == issuance.blinder


async def test_an_untargeted_credential_hands_no_salt_to_anybody(box):
    issuer, holder, schema = await _issuer_and_holder(box)
    issuance = await issuer.issue(schema=schema, attributes=ATTRS)
    assert "sealed" not in _attributes(issuer.grant(recipient=holder.aid, issuance=issuance))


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
    chain = (await issuer.revoke(said=issuance.said)).chain
    assert [event.ilk for event in _events(chain)] == [Ilks.rip, Ilks.bup, Ilks.bup]
    salt = blinding.salt(lockbox=box, aid=issuer.aid, regid=issuance.regid)
    assert _vetted(box, issuance, chain, salt).state == "revoked"


async def test_churn_adds_a_vacuous_update_and_the_state_reads_through_it(box):
    """A churned registry's head binds nothing, so a verifier needs every disclosure back to the
    last update that does — which the salt derives (keripy's vetBinds)."""
    from heti.anchored.produce import blinding

    issuer, holder, schema = await _issuer_and_holder(box)
    issuance = await issuer.issue(schema=schema, attributes=ATTRS, issuee=holder.aid)
    await issuer.churn(said=issuance.said)
    chain = (await issuer.churn(said=issuance.said)).chain
    assert [event.ilk for event in _events(chain)] == [Ilks.rip] + [Ilks.bup] * 3
    salt = blinding.salt(lockbox=box, aid=issuer.aid, regid=issuance.regid)
    assert _vetted(box, issuance, chain, salt).state == "issued"
    chain = (await issuer.revoke(said=issuance.said)).chain
    chain = (await issuer.churn(said=issuance.said)).chain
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
        with raises_code(errors.NOT_RETAINED):
            await getattr(holder, verb)(said=issuance.said)


# --- slice 3: the issuee opens the salt from the grant, and presents onward ---


async def test_the_issuee_admits_the_issuers_grant_and_keeps_the_salt_by_its_own_right(box):
    """The grant carries the sealed salt; the issuee opens it, reads the state with
    disclosures of its own, and holds the salt encrypted under its own facet."""
    from heti.anchored.produce import blinding

    issuer, holder, schema = await _issuer_and_holder(box)
    issuance = await issuer.issue(schema=schema, attributes=ATTRS, issuee=holder.aid)
    grant = issuer.grant(recipient=holder.aid, issuance=issuance)
    result = await holder.admit(grant=grant, recency=60)
    assert result.verdict.state == "issued"
    salt = blinding.salt(lockbox=box, aid=holder.aid, regid=issuance.regid)
    assert salt == blinding.salt(lockbox=box, aid=issuer.aid, regid=issuance.regid)


async def test_the_holder_reads_churn_and_revocation_without_asking_the_issuer(box):
    issuer, holder, schema = await _issuer_and_holder(box)
    issuance = await issuer.issue(schema=schema, attributes=ATTRS, issuee=holder.aid)
    await holder.admit(grant=issuer.grant(recipient=holder.aid, issuance=issuance), recency=60)
    churned = (await issuer.churn(said=issuance.said)).chain
    # The newer chain reaches the holder however it does; the disclosures are its own.
    rip, *updates = _events(churned)
    from heti.anchored.produce import blinding, credentials

    salt = blinding.salt(lockbox=box, aid=holder.aid, regid=issuance.regid)
    disclosures = blinding.needed(blinding.disclosed(salt=salt, said=issuance.said,
                                                     updates=updates))
    assert [bool(each.crew.td) for each in disclosures] == [True, False]
    verdict = await box.verify_acdc(acdc=issuance.acdc, tel=churned, recency=60,
                                    blinders=disclosures)
    assert verdict.state == "issued"
    revoked = (await issuer.revoke(said=issuance.said)).chain
    found = credentials.disclosures(lockbox=box, aid=holder.aid, acdc=issuance.acdc,
                                    tel=revoked)
    with pytest.raises(Exception, match="revoked"):
        await box.verify_acdc(acdc=issuance.acdc, tel=revoked, recency=60, blinders=found)


async def test_a_holder_presents_onward_and_the_verifier_needs_nothing_conveyed_separately(box):
    issuer, holder, schema = await _issuer_and_holder(box)
    verifier = await box.mint(alias="verifier", **NONE)
    issuance = await issuer.issue(schema=schema, attributes=ATTRS, issuee=holder.aid)
    await holder.admit(grant=issuer.grant(recipient=holder.aid, issuance=issuance), recency=60)
    churned = await issuer.churn(said=issuance.said)
    held = holder.credentials(role="held")[0]
    stale = holder.grant(recipient=verifier.aid, acdc=held.acdc, tel=held.tel)
    with pytest.raises(errors.BakoboError) as caught:
        await verifier.admit(grant=stale, recency=60)
    assert caught.value.code == errors.REGISTRY_WITHHELD.code, \
        "the held chain predates the churn, and the issuer's KEL says so (@3rgwvpsj)"
    onward = holder.grant(recipient=verifier.aid, acdc=held.acdc, tel=churned.chain)
    result = await verifier.admit(grant=onward, recency=60)
    assert result.verdict.state == "issued"
    assert result.presenter == holder.aid
    from heti.anchored.produce import blinding

    assert blinding.held(lockbox=box, aid=verifier.aid, regid=issuance.regid) is None, \
        "a verifier is shown disclosures, never the salt"


async def test_a_presentation_discloses_only_back_to_the_latest_binding_update(box):
    """Earlier history stays private: after a revocation and a churn, the presentation carries
    the revocation's disclosure and the churn's, not the issuance's."""
    import json

    issuer, holder, schema = await _issuer_and_holder(box)
    verifier = await box.mint(alias="verifier", **NONE)
    issuance = await issuer.issue(schema=schema, attributes=ATTRS, issuee=holder.aid)
    await issuer.revoke(said=issuance.said)
    chain = (await issuer.churn(said=issuance.said)).chain
    onward = issuer.grant(recipient=verifier.aid, acdc=issuance.acdc, tel=chain)
    body = onward[onward.index(b"{"):]
    attributes = json.loads(body[:json.JSONDecoder().raw_decode(body.decode(
        "utf-8", "ignore"))[1]])["a"]
    shown = [Blinder(clan=BlindState, qb64=each) for each in attributes["blinders"]]
    assert [each.crew.ts for each in shown] == ["revoked", ""]
    assert "sealed" not in attributes, "only an issuance grant hands over the salt"


async def test_a_stranger_granted_the_issuance_reads_disclosures_and_keeps_no_salt(box):
    """A grant to anybody but the issuee carries no salt, so the recipient reads the state
    only from the disclosures the grant carries — and keeps no salt."""
    from heti.anchored.produce import blinding

    issuer, holder, schema = await _issuer_and_holder(box)
    stranger = await box.mint(alias="stranger", **NONE)
    issuance = await issuer.issue(schema=schema, attributes=ATTRS, issuee=holder.aid)
    result = await stranger.admit(grant=issuer.grant(recipient=stranger.aid, issuance=issuance),
                                  recency=60)
    assert result.verdict.state == "issued"
    assert blinding.held(lockbox=box, aid=stranger.aid, regid=issuance.regid) is None


async def test_a_sealed_salt_that_does_not_reproduce_the_chain_is_neither_used_nor_kept(
        box, raises_code):
    """An issuer that seals the wrong salt cannot plant it in the holder's lockbox."""
    from heti.anchored.produce import blinding

    issuer, holder, schema = await _issuer_and_holder(box)
    issuance = await issuer.issue(schema=schema, attributes=ATTRS, issuee=holder.aid)
    keys = box.facet(aid=holder.aid).key_state.keys
    forged = list(blinding.sealed(keys=keys, salt=blinding.mint()))
    grant = await _grant_with(issuer, holder, issuance, sealed=forged)
    result = await holder.admit(grant=grant, recency=60)
    assert result.verdict.state == "issued", "read from the issuer's own disclosures"
    assert blinding.held(lockbox=box, aid=holder.aid, regid=issuance.regid) is None


async def test_acting_on_a_registry_whose_salt_this_lockbox_lost_is_refused_by_name(
        box, raises_code):
    from heti.anchored.produce import blinding, errors

    issuer, holder, schema = await _issuer_and_holder(box)
    issuance = await issuer.issue(schema=schema, attributes=ATTRS, issuee=holder.aid)
    blinding.store(reger=box._reger).salts.rem(keys=(issuer.aid, issuance.regid))
    with raises_code(errors.NO_REGISTRY_SALT):
        await issuer.revoke(said=issuance.said)


def test_an_issuee_key_with_no_x25519_form_is_refused_by_name(raises_code):
    from keri.core import MtrDex
    from keri.core.signing import Salter

    from heti.anchored.produce import blinding, errors

    key = Salter().signer(code=MtrDex.ECDSA_256r1_Seed, transferable=True).verfer.qb64
    with raises_code(errors.UNSEALABLE_ISSUEE):
        blinding.sealed(keys=(key,), salt=blinding.mint())


# --- the salt helpers, at their edges ---


def test_a_salt_reproduces_only_blinded_updates_it_committed():
    """A public update, or a blinded one from another salt, gets no disclosure — and with no
    disclosure nothing is standing and nothing is trimmed."""
    from types import SimpleNamespace

    from heti.anchored.produce import blinding

    salt = blinding.mint()
    public = SimpleNamespace(ilk=Ilks.upd, sad={})
    foreign = SimpleNamespace(ilk=Ilks.bup, sad={
        "n": "1", "b": blinding.blind(salt=blinding.mint(), sn=1).said})
    assert blinding.disclosed(salt=salt, said="E" * 44, updates=[public, foreign]) == []
    assert blinding.standing(salt=salt, said="E" * 44, updates=[foreign]) is None
    churn = [blinding.blind(salt=salt, sn=1), blinding.blind(salt=salt, sn=2)]
    assert blinding.needed(churn) == churn


async def test_a_cipher_sealed_to_somebody_else_does_not_open(box, monkeypatch):
    from heti.anchored.produce import blinding

    issuer, holder, _ = await _issuer_and_holder(box)
    keys = box.facet(aid=issuer.aid).key_state.keys
    theirs = blinding.sealed(keys=keys, salt=blinding.mint())
    assert blinding.opened(lockbox=box, aid=holder.aid, sealed=theirs) is None
    mine = blinding.sealed(keys=box.facet(aid=holder.aid).key_state.keys,
                           salt=blinding.mint())
    hab = box._hab(holder.aid)
    # A key this keystore holds no private half for, as a group's other members' keys are.
    monkeypatch.setattr(hab.ks.pris, "get", lambda *args, **kwargs: None)
    assert blinding.opened(lockbox=box, aid=holder.aid, sealed=mine) is None


async def test_disclosures_that_are_not_disclosures_are_refused(box, raises_code):
    from heti.anchored.produce import errors

    issuer, holder, schema = await _issuer_and_holder(box)
    issuance = await issuer.issue(schema=schema, attributes=ATTRS, issuee=holder.aid)
    with pytest.raises(TypeError, match="blinders are"):
        await box.verify_acdc(acdc=issuance.acdc, tel=issuance.chain, recency=60,
                              blinders=[object()])
    with raises_code(errors.UNVERIFIED_BLIND):
        await box.verify_acdc(acdc=issuance.acdc, tel=issuance.chain, recency=60,
                              blinders="not a disclosure")
    blinder = Blinder(clan=BlindState, qb64=issuance.blinder)
    verdict = await box.verify_acdc(acdc=issuance.acdc, tel=issuance.chain, recency=60,
                                    blinders=[blinder, ])
    assert verdict.state == "issued"


async def _grant_with(issuer, holder, issuance, **attributes):
    """The issuer's grant with ``a`` fields replaced, signed again so only they differ."""
    from keri.acdc import ipexing
    from keri.core import Diger, Noncer, exchange
    from keri.kering import Vrsn_2_0

    from heti.anchored.produce import ipex, verifying

    honest = issuer.grant(recipient=holder.aid, issuance=issuance)
    dom = ipex._exn(honest)
    hab = issuer._lockbox._hab(issuer.aid)
    rip, updates = verifying._chain(bytes(issuance.chain))
    exn = exchange(sender=hab.pre, receiver=holder.aid, xid=Diger(ser=Noncer().qb64b).qb64,
                   route="/ipex/grant", pvrsn=Vrsn_2_0, gvrsn=Vrsn_2_0,
                   kind=hab.kever.serder.kind, attributes=dict(dom.serder.sad["a"], **attributes))
    nests = [ipexing._normalizeNodeStream(bytes(verifying._acdc(issuance.acdc).raw))]
    nests += [ipexing._normalizeNestedStream(bytes(event.raw)) for event in [rip, *updates]]
    return ipex._GENUS + bytes(ipexing._sign(hab=hab, serder=exn, nests=nests))


async def test_hostile_disclosures_and_sealed_salts_refuse_by_name_or_open_to_nothing(
        box, raises_code):
    """DeepSeek on the slice: an empty disclosure must not crash retention after verifying, a
    sealed value that is not a salt must open to nothing, and the sealed list is bounded."""
    from keri.core import MtrDex
    from keri.core.signing import Encrypter

    from heti.anchored.produce import blinding, errors

    issuer, holder, schema = await _issuer_and_holder(box)
    issuance = await issuer.issue(schema=schema, attributes=ATTRS, issuee=holder.aid)
    with_empty = await _grant_with(issuer, holder, issuance, sealed=[],
                                   blinders=["", issuance.blinder])
    assert (await holder.admit(grant=with_empty, recency=60)).verdict.state == "issued"
    assert holder.credentials(role="held")[0].blinders == issuance.blinder.encode()

    key = box.facet(aid=holder.aid).key_state.keys[0]
    not_a_salt = Encrypter(verkey=key).encrypt(ser=issuer.aid,
                                               code=MtrDex.X25519_Cipher_L0).qb64
    odd = await _grant_with(issuer, holder, issuance, sealed=[not_a_salt])
    assert (await holder.admit(grant=odd, recency=60)).verdict.state == "issued"
    assert blinding.held(lockbox=box, aid=holder.aid, regid=issuance.regid) is None

    flood = await _grant_with(issuer, holder, issuance, sealed=["x"] * 65)
    with raises_code(errors.MALFORMED_GRANT):
        await holder.admit(grant=flood, recency=60)
    for field in ({"sealed": "x"}, {"blinders": "x"}):
        with raises_code(errors.MALFORMED_GRANT):
            await holder.admit(grant=await _grant_with(issuer, holder, issuance, **field),
                               recency=60)


# --- refusals before anything commits, and an interrupted act ---


async def test_issue_refuses_the_callers_mistakes_before_anything_anchors(box, raises_code):
    from heti.anchored.produce import errors

    issuer, holder, schema = await _issuer_and_holder(box)
    before = box._hab(issuer.aid).kever.sner.num
    for wrong in ({}, {"attributes": ATTRS, "aggregate": [ATTRS]}, {"attributes": [ATTRS]},
                  {"attributes": ATTRS, "nonce": 7}, {"attributes": ATTRS, "issuee": 42},
                  {"attributes": ATTRS, "issuee": [holder.aid]}, {"attributes": ATTRS, "issuee": ""},
                  {"attributes": ATTRS, "issuee": "not-an-aid"},
                  {"attributes": ATTRS, "issuee": holder.aid + "x"}):
        with pytest.raises(TypeError):
            await issuer.issue(schema=schema, **wrong)
    with raises_code(errors.SCHEMA_MISMATCH):
        await issuer.issue(schema=schema, attributes={"name": 314})
    assert box._hab(issuer.aid).kever.sner.num == before
    assert issuer.credentials(role="issued") == ()


async def test_an_interrupted_issue_is_settled_recorded_and_refused_on_retry(
        box, raises_code):
    """The retry finishes the first issue's anchor and records its chain, so the credential is
    findable and grantable, and refuses rather than incepting a second registry."""
    from heti.anchored.produce import errors

    from .test_registries import _witnessed
    from .witnesses import DROP, PASS, Pool

    pool = await Pool(count=2).start()
    try:
        issuer, witnesses = await _witnessed(box, pool)
        holder = await box.mint(alias="holder", **NONE)
        schema = box.learn_schema(raw=SCHEMA_RAW)
        # Retained neighbours the reconciliation must pass over untouched: one fully issued, one
        # direct (no chain at all), and a kept chain whose registry this lockbox never accepted.
        whole = await issuer.issue(schema=schema, attributes=ATTRS, timeout=8.0)
        await issuer.issue_direct(schema=box.learn_schema(raw=issuing.direct(SCHEMA_RAW)),
                                  attributes=ATTRS, timeout=8.0)
        from heti.anchored.produce import credentials

        stray = await (await box.mint(alias="stray", **NONE)).issue(schema=schema,
                                                                     attributes=ATTRS)
        box._reger.heads.rem(keys=stray.regid)
        credentials.keep(lockbox=box, aid=issuer.aid, role=credentials.ISSUED,
                         acdc=stray.acdc, tel=stray.chain)
        pool.set(witnesses[1], DROP)
        with pytest.raises(errors.BakoboError):
            await issuer.issue(schema=schema, attributes=ATTRS, issuee=holder.aid, timeout=4.0)
        pending = next(entry for entry in issuer.credentials(role="issued")
                       if entry.issuee == holder.aid)
        assert box._reger.heads.get(keys=_events(pending.tel)[0].said) is None, \
            "kept, but nothing accepted short of toad"
        pool.set(witnesses[1], PASS)
        with raises_code(errors.PRIOR_SETTLED):
            await issuer.issue(schema=schema, attributes=ATTRS, issuee=holder.aid, timeout=8.0)
        settled = next(entry for entry in issuer.credentials(role="issued")
                       if entry.issuee == holder.aid)
        kept = {entry.said: entry.tel for entry in issuer.credentials(role="issued")}
        assert kept[whole.said] == whole.chain and kept[stray.said] == stray.chain
        assert [event.ilk for event in _events(settled.tel)] == [Ilks.rip, Ilks.bup]
        grant = issuer.grant(recipient=holder.aid, acdc=settled.acdc, tel=settled.tel)
        assert (await holder.admit(grant=grant, recency=60)).verdict.state == "issued"

        pool.set(witnesses[1], DROP)
        with pytest.raises(errors.BakoboError):
            await issuer.churn(said=settled.said, timeout=4.0)
        pool.set(witnesses[1], PASS)
        with raises_code(errors.PRIOR_SETTLED):
            await issuer.revoke(said=settled.said, timeout=8.0)
    finally:
        await pool.stop()


async def test_an_issue_settled_by_another_act_is_still_recorded_and_refused(box, raises_code):
    """GLM on the slice: when some other act settles the interrupted issue's anchor first, the
    next issue still records it and refuses, rather than incepting a second registry; and a
    revoke reached first builds on the recorded update."""
    from heti.anchored.produce import blinding, errors

    from .test_registries import A_DIGEST, _witnessed
    from .witnesses import DROP, PASS, Pool

    pool = await Pool(count=2).start()
    try:
        issuer, witnesses = await _witnessed(box, pool)
        holder = await box.mint(alias="holder", **NONE)
        schema = box.learn_schema(raw=SCHEMA_RAW)
        for then in ("issue", "revoke"):
            pool.set(witnesses[1], DROP)
            with pytest.raises(errors.BakoboError):
                await issuer.issue(schema=schema, attributes=ATTRS, issuee=holder.aid,
                                   timeout=4.0)
            pool.set(witnesses[1], PASS)
            await issuer.anchor(seals=({"d": A_DIGEST},), timeout=8.0)  # settles it, then acts
            (said,) = blinding.in_flight(lockbox=box, aid=issuer.aid)  # settled, not yet recorded
            if then == "issue":
                with raises_code(errors.PRIOR_SETTLED):
                    await issuer.issue(schema=schema, attributes=ATTRS, issuee=holder.aid,
                                       timeout=8.0)
            else:
                revocation = await issuer.revoke(said=said, timeout=8.0)
                assert [event.ilk for event in _events(revocation.chain)] == \
                    [Ilks.rip, Ilks.bup, Ilks.bup]
            settled = {entry.said: entry for entry in issuer.credentials(role="issued")}
            assert len(_events(settled[said].tel)) >= 2
            assert blinding.in_flight(lockbox=box, aid=issuer.aid) == ()
    finally:
        await pool.stop()


async def test_an_in_flight_marker_never_binds_a_chain_to_the_wrong_credential(
        box, raises_code):
    """A kept chain that is not the marked credential's own registry is refused, never
    recorded; a marker whose registry was never accepted records nothing."""
    from heti.anchored.produce import blinding, credentials, errors, registries

    issuer, holder, schema = await _issuer_and_holder(box)
    one = await issuer.issue(schema=schema, attributes=ATTRS)
    two = await issuer.issue(schema=schema, attributes=ATTRS)
    blinding.begin(lockbox=box, aid=issuer.aid, said=one.said)
    box._kept.tels.pin(keys=(issuer.aid, credentials.ISSUED, one.said), val=two.chain)
    with raises_code(errors.MALFORMED_REGISTRY):
        registries._reconcile(box, issuer.aid)
    box._kept.tels.pin(keys=(issuer.aid, credentials.ISSUED, one.said), val=one.chain)
    box._reger.heads.rem(keys=one.regid)
    assert registries._reconcile(box, issuer.aid) is False


async def test_a_credential_crafted_to_name_this_issuer_releases_no_salt(box):
    """GLM on the slice: bytes that say this facet issued them to the recipient, over a registry
    whose salt it holds, are not an issuance it retains — so the grant seals nothing."""
    from keri.acdc import messaging

    issuer, holder, schema = await _issuer_and_holder(box)
    attacker = await box.mint(alias="attacker", **NONE)
    issuance = await issuer.issue(schema=schema, attributes=ATTRS, issuee=holder.aid)
    crafted = messaging.acdcmap(israid=issuer.aid, regid=issuance.regid, schema=schema,
                                attribute=dict(ATTRS, i=attacker.aid))
    from .test_registries import GENUS

    grant = issuer.grant(recipient=attacker.aid, acdc=GENUS + crafted.raw, tel=issuance.chain)
    assert "sealed" not in _attributes(grant)


# --- the hostile pass on #38 ---


async def test_a_revocation_settled_on_retry_is_recorded_before_the_refusal(box, raises_code):
    from heti.anchored.produce import errors

    from .test_registries import _witnessed
    from .witnesses import DROP, PASS, Pool

    pool = await Pool(count=2).start()
    try:
        issuer, witnesses = await _witnessed(box, pool)
        schema = box.learn_schema(raw=SCHEMA_RAW)
        issuance = await issuer.issue(schema=schema, attributes=ATTRS, timeout=8.0)
        pool.set(witnesses[1], DROP)
        with pytest.raises(errors.BakoboError):
            await issuer.revoke(said=issuance.said, timeout=4.0)
        pool.set(witnesses[1], PASS)
        with raises_code(errors.PRIOR_SETTLED):
            await issuer.revoke(said=issuance.said, timeout=8.0)
        (kept,) = issuer.credentials(role="issued")
        assert [event.ilk for event in _events(kept.tel)] == [Ilks.rip, Ilks.bup, Ilks.bup]
        with raises_code(errors.ALREADY_REVOKED):
            await issuer.revoke(said=issuance.said, timeout=8.0)
    finally:
        await pool.stop()


async def test_a_directly_issued_credential_has_no_registry_to_revoke_or_churn(box, raises_code):
    from heti.anchored.produce import errors

    issuer, _, _ = await _issuer_and_holder(box)
    schema = box.learn_schema(raw=issuing.direct(SCHEMA_RAW))
    direct = await issuer.issue_direct(schema=schema, attributes=ATTRS)
    for verb in ("revoke", "churn"):
        with raises_code(errors.NO_REGISTRY):
            await getattr(issuer, verb)(said=direct.said)


async def test_disclosures_are_bounded_while_drawn_and_empties_still_cost(box, raises_code):
    from heti.anchored.produce import errors

    drawn = []

    def endless():
        while True:
            drawn.append(1)
            yield ""

    with raises_code(errors.BLINDER_OVERSIZE):
        await box.verify_acdc(acdc=b"invalid", recency=60, blinders=endless())
    assert len(drawn) <= 65537
    with pytest.raises(TypeError, match="blinders are"):
        await box.verify_acdc(acdc=b"invalid", recency=60, blinders=7)


# --- Copilot on #38 ---


async def test_an_establishment_only_facet_is_refused_before_anything_is_kept(box, raises_code):
    from heti.anchored.produce import errors

    issuer = await box.mint(establishment_only=True, **NONE)
    schema = box.learn_schema(raw=SCHEMA_RAW)
    with raises_code(errors.TRAIT_FORBIDS):
        await issuer.issue(schema=schema, attributes=ATTRS)
    assert issuer.credentials(role="issued") == ()


async def test_an_anchor_that_resumed_instead_of_sealing_is_refused(box, monkeypatch,
                                                                    raises_code):
    """When anchor() finds another act pending it settles that and writes nothing of ours;
    neither the issue nor a churn may then report success."""
    from heti.anchored.produce import blinding, errors
    from heti.anchored.produce.facets import OwnFacet

    issuer, holder, schema = await _issuer_and_holder(box)
    issuance = await issuer.issue(schema=schema, attributes=ATTRS)

    async def resumed(self, seals, timeout):
        return self._lockbox._hab(self._aid).kever.sner.num  # the event that already stood

    monkeypatch.setattr(OwnFacet, "_anchor", resumed)
    with raises_code(errors.PRIOR_SETTLED):
        await issuer.issue(schema=schema, attributes=ATTRS, issuee=holder.aid)
    with raises_code(errors.PRIOR_SETTLED):
        await issuer.churn(said=issuance.said)
    assert blinding.in_flight(lockbox=box, aid=issuer.aid) != ()


async def test_a_revoke_that_settles_an_interrupted_issue_keeps_its_update(box, raises_code):
    from heti.anchored.produce import blinding, errors

    from .test_registries import _witnessed
    from .witnesses import DROP, PASS, Pool

    pool = await Pool(count=2).start()
    try:
        issuer, witnesses = await _witnessed(box, pool)
        schema = box.learn_schema(raw=SCHEMA_RAW)
        pool.set(witnesses[1], DROP)
        with pytest.raises(errors.BakoboError):
            await issuer.issue(schema=schema, attributes=ATTRS, timeout=4.0)
        (said,) = blinding.in_flight(lockbox=box, aid=issuer.aid)
        pool.set(witnesses[1], PASS)
        with raises_code(errors.PRIOR_SETTLED):
            await issuer.revoke(said=said, timeout=8.0)
        (kept,) = issuer.credentials(role="issued")
        assert [event.ilk for event in _events(kept.tel)] == [Ilks.rip, Ilks.bup]
        assert blinding.in_flight(lockbox=box, aid=issuer.aid) == ()
        revocation = await issuer.revoke(said=said, timeout=8.0)
        assert len(_events(revocation.chain)) == 3
    finally:
        await pool.stop()


async def test_an_issuee_this_lockbox_never_met_is_granted_the_disclosures_and_no_salt(box):
    """@24n8tv37. Conveying needs no address-book entry: a grant to an AID this lockbox has no
    facet or contact for carries the disclosures, and no salt, since no keys are known to seal
    it to — the same answer as a contact with no key history."""
    from keri.core.signing import Salter

    issuer, _, schema = await _issuer_and_holder(box)
    remote = Salter().signer(transferable=False).verfer.qb64
    issuance = await issuer.issue(schema=schema, attributes=ATTRS, issuee=remote)
    attributes = _attributes(issuer.grant(recipient=remote, issuance=issuance))
    assert "sealed" not in attributes
    assert attributes["blinders"] == [issuance.blinder]
    verdict = await box.verify_acdc(acdc=issuance.acdc, tel=issuance.chain, recency=60,
                                    blinders=attributes["blinders"])
    assert verdict.state == "issued"


async def test_a_transferable_issuee_in_another_lockbox_is_granted_without_being_remembered(
        box, tmp_path, passcode, recovery):
    """@24n8tv37, imbu's case: the issuee is a holder's transferable AID the issuer never
    resolved, so the issuer's lockbox holds neither a contact nor its key history."""
    issuer, _, schema = await _issuer_and_holder(box)
    with produce.Lockbox.create(path=str(tmp_path / "holding"), passcode=passcode,
                                recovery=recovery) as holding:
        citizen = (await holding.mint(**NONE)).aid
    assert citizen not in box._hby.kevers
    issuance = await issuer.issue(schema=schema, attributes=ATTRS, issuee=citizen)
    attributes = _attributes(issuer.grant(recipient=citizen, issuance=issuance))
    assert "sealed" not in attributes
    assert attributes["blinders"] == [issuance.blinder]


def test_an_anchor_that_seals_only_the_inception_is_not_an_issuance(box, raises_code):
    """codex on #38's fix: the inception's seal alone is not both seals."""
    from types import SimpleNamespace

    from heti.anchored.produce import errors, registries

    event = SimpleNamespace(sad={"a": [{"s": "0", "d": "Erip"}, "not a seal"]})
    events = {1: event}
    hab = SimpleNamespace(db=SimpleNamespace(
        getEvtLastPreIter=lambda pre, sn: iter([events[sn]] if sn in events else [])))
    lockbox = SimpleNamespace(_hab=lambda aid: hab)
    with raises_code(errors.PRIOR_SETTLED):
        registries._demand_sealed(lockbox, "Eaid", 1, "Erip", "Ebup")
    registries._demand_sealed(lockbox, "Eaid", 1, "Erip")
    with raises_code(errors.PRIOR_SETTLED):  # no event at that sn seals nothing
        registries._demand_sealed(lockbox, "Eaid", 2, "Erip")


async def test_an_issuer_holding_no_salt_hands_none_over(box):
    """The handoff seals the salt this facet holds and nothing else: a retained credential
    whose salt is gone — lost, or never held — is granted with the disclosures the caller
    supplies and no a.sealed, rather than with a salt heti would have had to invent."""
    from heti.anchored.produce import blinding

    issuer, holder, schema = await _issuer_and_holder(box)
    issuance = await issuer.issue(schema=schema, attributes=ATTRS, issuee=holder.aid)
    blinding.store(reger=box._reger).salts.rem(keys=(issuer.aid, issuance.regid))
    attributes = _attributes(issuer.grant(recipient=holder.aid, issuance=issuance,
                                          blinders=issuance.blinder))
    assert "sealed" not in attributes
    assert attributes["blinders"] == [issuance.blinder]


async def test_an_issuance_says_when_it_was_constructed_and_when_its_registry_was_updated(
        box, monkeypatch):
    """@3ec64md4: both moments precede the anchor, blinding falls between them, and updated is
    the blinded update's own dt rather than a second clock reading beside it."""
    from datetime import datetime

    from heti.anchored.produce import blinding

    issuer, holder, schema = await _issuer_and_holder(box)
    blinded, real_blind = [], blinding.blind

    def timed_blind(**kwargs):
        blinded.append(datetime.now().astimezone())
        return real_blind(**kwargs)

    monkeypatch.setattr(blinding, "blind", timed_blind)
    anchors = []
    box.on_anchor(callback=anchors.append)
    started = datetime.now().astimezone()
    issuance = await issuer.issue(schema=schema, attributes=ATTRS, issuee=holder.aid)
    constructed = datetime.fromisoformat(issuance.constructed)
    updated = datetime.fromisoformat(issuance.updated)
    assert constructed.utcoffset().total_seconds() == 0
    assert started <= constructed <= blinded[0] <= updated <= anchors[-1].at
    rip, bup = _events(issuance.chain)
    assert bup.sad["dt"] == issuance.updated


async def test_a_registry_incepted_ahead_reports_both_moments_too(box):
    issuer, holder, schema = await _issuer_and_holder(box)
    registry = await issuer.incept_registry()
    issuance = await issuer.issue(schema=schema, attributes=ATTRS, issuee=holder.aid,
                                  registry=registry.regid)
    assert issuance.constructed <= issuance.updated
    assert _events(issuance.chain)[-1].sad["dt"] == issuance.updated


def test_an_issuance_heti_did_not_build_in_this_call_reports_no_moments():
    issuance = produce.Issuance(acdc=b"a", chain=b"c", kel=b"k", said="E")
    assert (issuance.constructed, issuance.updated) == ("", "")


def test_the_moments_follow_every_earlier_field_so_positional_construction_is_unchanged():
    """hostile pass on heti#73: fields added before ``nonced`` would shift it."""
    issuance = produce.Issuance(b"a", b"c", b"k", "E", "R", "B", ("u", "a.u"))
    assert issuance.nonced == ("u", "a.u") and issuance.constructed == ""


def _counting_blinds(monkeypatch):
    """Count keripy's argon2 derivations, which @2tr6lhe0 exists to avoid repeating."""
    from heti.anchored.produce import blinding

    calls, real = [], blinding.blind

    def counted(**kwargs):
        calls.append(kwargs)
        return real(**kwargs)

    monkeypatch.setattr(blinding, "blind", counted)
    return calls


async def test_a_grant_of_a_fresh_issuance_reuses_its_blinder_rather_than_deriving_it(
        box, monkeypatch):
    """@2tr6lhe0: same disclosure, no second argon2 pass."""
    issuer, holder, schema = await _issuer_and_holder(box)
    issuance = await issuer.issue(schema=schema, attributes=ATTRS, issuee=holder.aid)
    calls = _counting_blinds(monkeypatch)
    grant = await issuer.grant_async(recipient=holder.aid, issuance=issuance)
    assert calls == []
    assert _attributes(grant)["blinders"] == [issuance.blinder]


def _disclosed(box, issuer, issuance, *, tel=None, held=None, kept=None):
    from heti.anchored.produce import credentials

    found = credentials.disclosures(lockbox=box, aid=issuer.aid, acdc=issuance.acdc,
                                    tel=issuance.chain if tel is None else tel, held=held,
                                    kept=kept)
    return found


async def test_a_held_blinder_whose_fields_do_not_match_its_said_is_ignored_and_derived(
        box, monkeypatch):
    """A blinder parsed without verification can claim the committed d over other fields; its SAID
    is recomputed, so it is never used, and the committed one is derived instead."""
    issuer, holder, schema = await _issuer_and_holder(box)
    issuance = await issuer.issue(schema=schema, attributes=ATTRS, issuee=holder.aid)
    real = Blinder(clan=BlindState, qb64=issuance.blinder)
    crew = real.crew._asdict()
    crew["ts"] = "revoked"
    forged = Blinder(crew=crew, clan=BlindState, makify=False, verify=False)
    assert forged.said == real.said
    calls = _counting_blinds(monkeypatch)
    found = _disclosed(box, issuer, issuance, held=forged.qb64b)
    assert len(calls) == 1 and found == real.qb64b


async def test_a_blinder_a_caller_conveys_never_spares_a_derivation(box, monkeypatch):
    """hostile pass on heti#74: only derivation proves the salt and the sequence number, so only
    heti's own values may stand in for it."""
    issuer, holder, schema = await _issuer_and_holder(box)
    issuance = await issuer.issue(schema=schema, attributes=ATTRS, issuee=holder.aid)
    issuer.forget(said=issuance.said)  # so nothing heti kept can stand in
    calls = _counting_blinds(monkeypatch)
    grant = issuer.grant(recipient=holder.aid, acdc=issuance.acdc, tel=issuance.chain,
                         blinders=[issuance.blinder])
    assert len(calls) == 1
    assert _attributes(grant)["blinders"] == [issuance.blinder]


async def test_a_held_blinder_naming_another_credential_is_not_used(box, monkeypatch):
    issuer, holder, schema = await _issuer_and_holder(box)
    issuance = await issuer.issue(schema=schema, attributes=ATTRS, issuee=holder.aid)
    other = await issuer.issue(schema=schema, attributes=ATTRS, issuee=holder.aid)
    calls = _counting_blinds(monkeypatch)
    found = _disclosed(box, issuer, issuance, held=other.blinder)
    assert len(calls) == 1 and found == issuance.blinder.encode()


@pytest.mark.parametrize("damaged", (b"X", b"\x00\xff", "not cesr"))
async def test_a_damaged_held_row_costs_a_derivation_and_never_the_disclosure(
        box, monkeypatch, damaged):
    """hostile pass on heti#74: parsing what is held must not stop the salt-backed path."""
    issuer, holder, schema = await _issuer_and_holder(box)
    issuance = await issuer.issue(schema=schema, attributes=ATTRS, issuee=holder.aid)
    calls = _counting_blinds(monkeypatch)
    assert _disclosed(box, issuer, issuance, held=damaged) == issuance.blinder.encode()
    assert len(calls) == 1


async def test_after_a_churn_only_the_update_no_held_blinder_answers_is_derived(
        box, monkeypatch):
    issuer, holder, schema = await _issuer_and_holder(box)
    issuance = await issuer.issue(schema=schema, attributes=ATTRS, issuee=holder.aid)
    churned = await issuer.churn(said=issuance.said)
    calls = _counting_blinds(monkeypatch)
    reused = _disclosed(box, issuer, issuance, tel=churned.chain, held=issuance.blinder)
    assert calls and all(call["sn"] == 2 for call in calls)
    monkeypatch.undo()
    assert reused == _disclosed(box, issuer, issuance, tel=churned.chain)


async def test_an_issuance_whose_salt_is_gone_still_conveys_no_unverified_blinder(box):
    """@2tr6lhe0: the issuance's blinder only spares a derivation; it is not a fallback."""
    from heti.anchored.produce import credentials

    issuer, holder, schema = await _issuer_and_holder(box)
    issuance = await issuer.issue(schema=schema, attributes=ATTRS, issuee=holder.aid)
    assert credentials.disclosures(lockbox=box, aid=holder.aid, acdc=issuance.acdc,
                                   tel=issuance.chain, held=issuance.blinder) is None


async def test_a_held_blinder_object_that_was_never_verified_is_checked_before_use(box,
                                                                                  monkeypatch):
    """Stored bytes are verified as they parse, but a Blinder object built with verify=False can
    reach disclosed() directly, so its SAID is recomputed there too (@2tr6lhe0)."""
    from heti.anchored.produce import blinding, verifying

    issuer, holder, schema = await _issuer_and_holder(box)
    issuance = await issuer.issue(schema=schema, attributes=ATTRS, issuee=holder.aid)
    real = Blinder(clan=BlindState, qb64=issuance.blinder)
    crew = real.crew._asdict()
    crew["ts"] = "revoked"
    forged = Blinder(crew=crew, clan=BlindState, makify=False, verify=False)
    _, updates = verifying._chain(issuance.chain)
    salt = blinding.salt(lockbox=box, aid=issuer.aid, regid=issuance.regid)
    calls = _counting_blinds(monkeypatch)
    found = blinding.disclosed(salt=salt, said=issuance.said, updates=updates, held=[forged])
    assert [one.qb64 for one in found] == [issuance.blinder] and len(calls) == 1


async def test_a_grant_reads_the_blinder_heti_kept_never_the_one_an_issuance_claims(
        box, monkeypatch):
    """Fix pass on heti#74: an Issuance is a plain value a caller can build, so its blinder field
    is not heti's; the blinder kept with the issued credential is what spares the derivation."""
    import dataclasses

    issuer, holder, schema = await _issuer_and_holder(box)
    issuance = await issuer.issue(schema=schema, attributes=ATTRS, issuee=holder.aid)
    other = await issuer.issue(schema=schema, attributes=ATTRS, issuee=holder.aid)
    claimed = dataclasses.replace(issuance, blinder=other.blinder)
    calls = _counting_blinds(monkeypatch)
    grant = await issuer.grant_async(recipient=holder.aid, issuance=claimed)
    assert calls == [] and _attributes(grant)["blinders"] == [issuance.blinder]


async def test_a_credential_heti_no_longer_keeps_is_derived_at_grant(box, monkeypatch):
    issuer, holder, schema = await _issuer_and_holder(box)
    issuance = await issuer.issue(schema=schema, attributes=ATTRS, issuee=holder.aid)
    issuer.forget(said=issuance.said)
    calls = _counting_blinds(monkeypatch)
    grant = await issuer.grant_async(recipient=holder.aid, issuance=issuance)
    assert len(calls) == 1 and _attributes(grant)["blinders"] == [issuance.blinder]


async def test_a_kept_blinder_never_stands_in_for_an_update_at_another_sequence_number(
        box, monkeypatch):
    """Fix pass on heti#74: heti keeps only the issued blinder, made at sn 1, so an update at any
    other sn whose b names it was not made with this salt there, and is derived (to nothing)."""
    from keri.acdc import messaging

    from heti.anchored.produce import blinding, verifying

    issuer, holder, schema = await _issuer_and_holder(box)
    issuance = await issuer.issue(schema=schema, attributes=ATTRS, issuee=holder.aid)
    rip, updates = verifying._chain(issuance.chain)
    kept = Blinder(clan=BlindState, qb64=issuance.blinder)
    replay = messaging.blindate(regid=issuance.regid, prior=updates[0].said, blid=kept.said, sn=2)
    salt = blinding.salt(lockbox=box, aid=issuer.aid, regid=issuance.regid)
    calls = _counting_blinds(monkeypatch)
    found = blinding.disclosed(salt=salt, said=issuance.said, updates=[replay], held=[kept])
    assert found == [] and len(calls) == 3


async def test_an_issue_derives_its_blinder_off_the_event_loop(box, monkeypatch):
    """@8nxxzgxj: argon2 releases the GIL, so a thread spares the loop a quarter second."""
    import threading

    from heti.anchored.produce import blinding

    issuer, holder, schema = await _issuer_and_holder(box)
    threads, real = [], blinding.blind

    def where(**kwargs):
        threads.append(threading.get_ident())
        return real(**kwargs)

    monkeypatch.setattr(blinding, "blind", where)
    await issuer.issue(schema=schema, attributes=ATTRS, issuee=holder.aid)
    assert threads and threading.get_ident() not in threads


async def test_the_loop_keeps_answering_while_an_issue_is_blinded(box, monkeypatch):
    import asyncio
    import threading

    from heti.anchored.produce import blinding

    issuer, holder, schema = await _issuer_and_holder(box)
    started, release, real = threading.Event(), threading.Event(), blinding.blind

    def slow(**kwargs):
        started.set()
        release.wait(5)
        return real(**kwargs)

    monkeypatch.setattr(blinding, "blind", slow)
    issuing = asyncio.ensure_future(
        issuer.issue(schema=schema, attributes=ATTRS, issuee=holder.aid))
    while not started.is_set():
        await asyncio.sleep(0.01)
    ticked = 0
    for _ in range(3):
        await asyncio.sleep(0)
        ticked += 1
    assert ticked == 3 and not issuing.done()
    release.set()
    assert (await issuing).blinder


def test_at_most_blind_workers_derivations_run_at_once():
    """@8nxxzgxj: argon2 holds 64 MiB a call, so the pool is bounded, and shared process-wide."""
    from heti.anchored.produce import blinding

    pool = blinding._pool()
    assert pool is blinding._pool()
    assert pool._max_workers == blinding.BLIND_WORKERS == 4


async def test_an_issue_cancelled_while_blinding_keeps_nothing(box, monkeypatch):
    import asyncio
    import threading

    from heti.anchored.produce import blinding

    issuer, holder, schema = await _issuer_and_holder(box)
    started, release, real = threading.Event(), threading.Event(), blinding.blind

    def slow(**kwargs):
        started.set()
        release.wait(5)
        return real(**kwargs)

    monkeypatch.setattr(blinding, "blind", slow)
    issuing = asyncio.ensure_future(
        issuer.issue(schema=schema, attributes=ATTRS, issuee=holder.aid))
    while not started.is_set():
        await asyncio.sleep(0.01)
    issuing.cancel()
    release.set()
    try:
        await issuing
    except asyncio.CancelledError:
        pass
    assert issuer.credentials(role="issued") == () and issuer.registries() == ()


async def test_an_issuer_abandoned_while_its_blinder_is_derived_keeps_nothing(
        box, monkeypatch, raises_code):
    """Hostile pass on heti#75: the await on the pool is a window, so liveness is checked again
    once the blinder is back, before anything is kept."""
    import asyncio
    import threading

    from heti.anchored.produce import blinding

    issuer, holder, schema = await _issuer_and_holder(box)
    started, release, real = threading.Event(), threading.Event(), blinding.blind

    def slow(**kwargs):
        started.set()
        release.wait(5)
        return real(**kwargs)

    monkeypatch.setattr(blinding, "blind", slow)
    issuing = asyncio.ensure_future(
        issuer.issue(schema=schema, attributes=ATTRS, issuee=holder.aid))
    while not started.is_set():
        await asyncio.sleep(0.01)
    monkeypatch.setattr(blinding, "blind", real)
    await issuer.abandon()
    release.set()
    with raises_code(errors.ABANDONED):
        await issuing
    assert issuer.credentials(role="issued") == () and issuer.registries() == ()


def test_a_forked_child_blinds_on_a_pool_of_its_own():
    """Hostile pass on heti#75: a child inherits the parent's pool object but none of its threads,
    so the pool is dropped in the child and made again on first use."""
    import os

    from heti.anchored.produce import blinding

    parent = blinding._pool()
    for future in [parent.submit(int) for _ in range(blinding.BLIND_WORKERS)]:
        future.result()
    pid = os.fork()
    if pid == 0:  # pragma: no cover - the child reports through its exit status
        try:
            ok = blinding._pool() is not parent and blinding._pool().submit(int).result(5) == 0
        except BaseException:
            ok = False
        os._exit(0 if ok else 1)
    _, status = os.waitpid(pid, 0)
    assert os.waitstatus_to_exitcode(status) == 0


def test_forgetting_the_pool_makes_the_next_use_build_a_fresh_one():
    """What the fork hook runs in the child, run here so the gate sees it."""
    from heti.anchored.produce import blinding

    before = blinding._pool()
    blinding._forget_pool()
    after = blinding._pool()
    assert after is not before and after.submit(int).result(5) == 0
    before.shutdown(wait=False)
