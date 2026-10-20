"""A presented TEL that stops short of what the issuer's KEL seals (@3rgwvpsj, tick 4plr).

Every registry update is blinded, so a chain cut before a revoking ``bup`` vets as cleanly as a
whole one, and under ``CURRENT`` its last event stood in for the registry's present state. The
issuer's own KEL is what exposes the cut: heti seals every registry event as ``{i, s, d}``, so a
standing seal naming the registry and no presented event is an update the verdict never saw.
kcs sedi-1 case ACDC-0132 presents exactly this and expects ``incomplete``; heti's refusal is an
``e.input.missing`` code, which is how the kcs heti adapter grades incomplete.
"""

import pytest

from heti.anchored import produce
from heti.anchored.produce import errors, verifying

from . import issuing
from .test_registries import ATTRS, SCHEMA_RAW
from .test_verify_chain import Sedi, _pair

NONE = dict(witnesses=(), toad=0)


@pytest.fixture
def box(home, passcode, recovery):
    with produce.Lockbox.create(path=home, passcode=passcode, timeout=8.0,
                                recovery=recovery) as opened:
        yield opened


@pytest.fixture
async def issuer(box):
    return await box.mint(**NONE)


@pytest.fixture
async def holder(box):
    return await box.mint(**NONE)


@pytest.fixture
def schema(box):
    return box.learn_schema(raw=SCHEMA_RAW)


async def test_a_chain_cut_before_its_revocation_is_refused_not_issued(
        box, issuer, holder, schema, raises_code):
    """ACDC-0132's shape: the holder kept the chain it was issued with, the issuer has since
    revoked, and the verifier is shown only the old head."""
    issuance = await issuer.issue(schema=schema, attributes=ATTRS, issuee=holder.aid)
    await issuer.revoke(said=issuance.said)

    with raises_code(errors.REGISTRY_WITHHELD) as caught:
        await box.verify_acdc(acdc=issuance.acdc, tel=issuance.chain, recency=60,
                              blinders=issuance.blinder)
    assert caught.value.code.startswith("e.input.missing."), "graded incomplete, never invalid"
    assert not caught.value.retryable, "the same evidence can never show more than it does"
    assert issuance.regid in caught.value.detail
    assert "1 event(s)" in caught.value.detail


async def test_the_whole_chain_still_says_revoked(box, issuer, holder, schema, raises_code):
    """The control: presenting what the KEL seals reaches the revocation itself."""
    issuance = await issuer.issue(schema=schema, attributes=ATTRS, issuee=holder.aid)
    revocation = await issuer.revoke(said=issuance.said)

    with raises_code(errors.ACDC_REVOKED):
        await box.verify_acdc(acdc=issuance.acdc, tel=revocation.chain, recency=60,
                              blinders=issuing.disclosures(issuer, issuance.said))


async def test_judging_at_a_recorded_position_does_not_need_what_came_after(
        box, issuer, holder, schema):
    """An ``as_of`` position asks how the credential stood at a recorded event, which later
    events do not change, so withholding them is not a defect there (@5lt7thzh)."""
    issuance = await issuer.issue(schema=schema, attributes=ATTRS, issuee=holder.aid)
    await issuer.revoke(said=issuance.said)

    verdict = await box.verify_acdc(acdc=issuance.acdc, tel=issuance.chain, recency=60,
                                    blinders=issuance.blinder, as_of={issuance.said: 1})

    assert verdict.state == "issued"


async def test_other_registries_and_direct_seals_are_not_withheld_updates(
        box, issuer, holder, schema):
    """The issuer's KEL seals every registry it runs and every credential it issued directly;
    only a seal naming THIS registry is an update the presenter owed. A bare-digest seal names
    no registry at all, and a seal for another registry is somebody else's history."""
    issuance = await issuer.issue(schema=schema, attributes=ATTRS, issuee=holder.aid)
    other = await issuer.issue(schema=schema, attributes=ATTRS, issuee=holder.aid)
    await issuer.revoke(said=other.said)
    await issuer.issue_direct(schema=box.learn_schema(raw=issuing.direct(SCHEMA_RAW)),
                              attributes=ATTRS, issuee=holder.aid)

    verdict = await box.verify_acdc(acdc=issuance.acdc, tel=issuance.chain, recency=60,
                                    blinders=issuance.blinder)

    assert verdict.state == "issued"


async def test_a_far_node_cut_before_its_revocation_is_refused(box, raises_code):
    """The same hole one edge away: Residence rests on Core, Core is revoked, and Core's chain
    is presented as it stood before."""
    sedi = await Sedi.issue(box)
    await sedi.sue.revoke(said=sedi.core.said)

    with raises_code(errors.REGISTRY_WITHHELD) as caught:
        await box.verify_acdc(acdc=sedi.residence.acdc, tel=sedi.residence.chain, recency=60,
                              blinders=sedi.residence.blinder,
                              far=[_pair(sedi.core), _pair(sedi.agent)])
    assert sedi.core.regid in caught.value.detail


def test_a_seal_naming_a_registry_with_no_string_digest_names_no_event():
    """KERI does not type a seal's ``d``; one that is not a string names no registry event, and
    the scan a refusal runs must not crash on it (as for ``_seals``, hostile pass on #44)."""
    from types import SimpleNamespace

    from .test_recheck_after_recovery import _Store

    head = SimpleNamespace(said="EHead", sad={"a": [{"i": "EReg", "d": []},
                                                    {"i": "EReg", "s": "1", "d": "EUpd"},
                                                    "EBare", {"i": "EOther", "d": "EOtherUpd"}]})
    store = _Store(kevers={"EIssuer": SimpleNamespace(sn=0)},
                   kels=[(("EIssuer",), 0, "EHead")],
                   evts=SimpleNamespace(get=lambda keys: head))
    assert verifying._registry_seals(store, "EIssuer", "EReg") == ["EUpd"]


async def test_a_registry_anchored_by_bare_seals_cannot_be_judged_complete(
        box, issuer, schema, raises_code):
    """The hostile pass on bakobo/heti#63. KERI accepts a seal that is only a digest, and one
    names no registry, so an issuer anchoring its registry that way could anchor a revocation
    that way too and leave the completeness check nothing to find. A chain whose own events are
    anchored without naming their registry therefore refuses at its head rather than passing."""
    from keri.acdc import messaging
    from keri.core import Blinder, Salter
    from keri.help import nowIso8601

    from .test_registries import GENUS

    rip = messaging.regcept(israid=issuer.aid, uuid=Salter().qb64, stamp=nowIso8601())
    await issuer.anchor(seals=({"d": rip.said},))
    acdc = messaging.acdcmap(israid=issuer.aid, regid=rip.said, schema=schema,
                             attribute=dict(ATTRS))
    blinder = Blinder.blind(salt=Salter().qb64, sn=1, acdc=acdc.said, state="issued")
    bup = messaging.blindate(regid=rip.said, prior=rip.said, blid=blinder.said, sn=1,
                             stamp=nowIso8601())
    await issuer.anchor(seals=({"d": bup.said},))

    with raises_code(errors.REGISTRY_SEALS_UNTIED) as caught:
        await box.verify_acdc(acdc=GENUS + acdc.raw, tel=GENUS + rip.raw + bup.raw,
                              recency=60, blinders=[blinder])
    assert rip.said in caught.value.detail
    assert caught.value.code.startswith("e.input.missing."), "graded incomplete, never invalid"
