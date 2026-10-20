"""Admit hands back the near credential's disclosures, as verified (@9zc89rwz).

A verifier is not retained as a holder of what it is shown, so the grant's ``a.blinders`` are the
only copy it has of what a blinded registry's state needs. ``AdmitResult.blinders`` returns them as
one CESR stream, the form the far tuples already carry, so a later ``verify_acdc`` can be handed
them as they came.
"""

import pytest

from heti.anchored import produce
from heti.anchored.produce import blinding, errors

from . import issuing
from .test_registries import ATTRS, SCHEMA_RAW

NONE = dict(witnesses=(), toad=0)


@pytest.fixture
def box(home, passcode, recovery):
    with produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery) as opened:
        yield opened


async def _parties(box):
    issuer, holder, verifier = [await box.mint(alias=alias, **NONE)
                                for alias in ("issuer", "holder", "verifier")]
    schema = box.learn_schema(raw=SCHEMA_RAW)
    issuance = await issuer.issue(schema=schema, attributes=ATTRS, issuee=holder.aid)
    await holder.admit(grant=issuer.grant(recipient=holder.aid, issuance=issuance), recency=60)
    return issuer, holder, verifier, schema, issuance


async def test_a_verifier_re_verifies_a_presented_credential_with_the_returned_disclosures(
        box, raises_code):
    issuer, holder, verifier, _, issuance = await _parties(box)
    churned = await issuer.churn(said=issuance.said)
    held = holder.credentials(role="held")[0]
    result = await verifier.admit(grant=holder.grant(recipient=verifier.aid, acdc=held.acdc,
                                                     tel=churned.chain), recency=60)
    assert isinstance(result.blinders, bytes)
    returned = [one.qb64 for one in blinding.parsed(result.blinders)]
    assert all(one.qb64 in returned for one in blinding.parsed(held.blinders)), \
        "what the holder kept is among what the presentation returns, beside the churn's"
    with raises_code(errors.MISSING_BLINDER):
        await box.verify_acdc(acdc=result.acdc, tel=result.tel, recency=60)
    verdict = await box.verify_acdc(acdc=result.acdc, tel=result.tel, recency=60,
                                    blinders=result.blinders)
    assert verdict.state == "issued"
    assert blinding.held(lockbox=box, aid=verifier.aid, regid=issuance.regid) is None


async def test_the_issuee_is_returned_the_disclosures_derived_from_its_own_salt(box):
    issuer, holder, _, schema, _ = await _parties(box)
    issuance = await issuer.issue(schema=schema, attributes=ATTRS, issuee=holder.aid)
    result = await holder.admit(grant=issuer.grant(recipient=holder.aid, issuance=issuance),
                                recency=60)
    assert result.blinders == issuance.blinder.encode()
    (kept,) = [held for held in holder.credentials(role="held") if held.said == issuance.said]
    assert result.blinders == kept.blinders


async def test_disclosures_the_caller_conveyed_separately_are_the_ones_returned(box):
    issuer, _, verifier, _, issuance = await _parties(box)
    grant = issuer.grant(recipient=verifier.aid, acdc=issuance.acdc, tel=issuance.chain)
    result = await verifier.admit(grant=grant, recency=60, blinders=issuance.blinder)
    assert result.blinders == issuance.blinder.encode()


async def test_a_direct_credential_returns_no_disclosures(box):
    issuer, holder, _, _, _ = await _parties(box)
    schema = box.learn_schema(raw=issuing.direct(SCHEMA_RAW))
    direct = await issuer.issue_direct(schema=schema, attributes=ATTRS, issuee=holder.aid)
    result = await holder.admit(grant=issuer.grant(recipient=holder.aid, acdc=direct.acdc,
                                                   tel=None), recency=60)
    assert result.tel is None and result.blinders is None


async def test_the_disclosures_are_a_snapshot_and_a_later_update_needs_new_ones(
        box, raises_code):
    """The tradeoff @9zc89rwz accepts: once the registry moves on, the returned disclosures do
    not reach the newer head, and re-verification refuses rather than answering stale."""
    issuer, _, verifier, _, issuance = await _parties(box)
    result = await verifier.admit(grant=issuer.grant(recipient=verifier.aid, issuance=issuance),
                                  recency=60)
    churned = (await issuer.churn(said=issuance.said)).chain
    with raises_code(errors.UNVERIFIED_BLIND):
        await box.verify_acdc(acdc=result.acdc, tel=churned, recency=60,
                              blinders=result.blinders)


async def test_a_disclosure_the_chain_never_committed_to_is_not_returned(box):
    """@00f7u87n. vetBinds ignores a disclosure it does not need, so one that rode along still
    verifies; admit returns only those an update on the credential's own chain commits to."""
    issuer, holder, verifier, schema, issuance = await _parties(box)
    unrelated = await issuer.issue(schema=schema, attributes=ATTRS, issuee=holder.aid)
    grant = issuer.grant(recipient=verifier.aid, acdc=issuance.acdc, tel=issuance.chain)
    result = await verifier.admit(grant=grant, recency=60,
                                  blinders=issuance.blinder + unrelated.blinder)
    assert result.verdict.state == "issued"
    assert result.blinders == issuance.blinder.encode()


async def test_a_far_node_returns_only_the_disclosures_its_own_chain_commits_to(box):
    from .test_verify_chain import Sedi, _pair

    sedi = await Sedi.issue(box)
    pair = _pair(sedi.agent)
    first = await sedi.guy.admit(grant=sedi.sue.grant(issuance=sedi.core, recipient=sedi.guy.aid,
                                                       far=[pair]), recency=60)
    padded = first.far[0][2] + sedi.core.blinder.encode()
    regranted = sedi.guy.grant(acdc=first.acdc, tel=first.tel, recipient=sedi.gal.aid,
                               far=[(pair[0], pair[1], padded)])
    presented = await sedi.gal.admit(grant=regranted, recency=60)
    assert presented.far == ((pair[0], pair[1], sedi.agent.blinder.encode()),)



async def test_the_holders_retained_copy_keeps_only_the_committed_disclosures(box):
    """@00f7u87n: the issuee regrants from what it retained, so the filter applies there too.
    The grant here carries no salt (the granter holds none), so the holder keeps what came."""
    issuer, holder, _, schema, _ = await _parties(box)
    issuance = await issuer.issue(schema=schema, attributes=ATTRS, issuee=holder.aid)
    unrelated = await issuer.issue(schema=schema, attributes=ATTRS, issuee=holder.aid)
    blinding.store(reger=box._reger).salts.rem(keys=(issuer.aid, issuance.regid))
    grant = issuer.grant(recipient=holder.aid, issuance=issuance,
                         blinders=issuance.blinder + unrelated.blinder)
    result = await holder.admit(grant=grant, recency=60)
    (kept,) = [held for held in holder.credentials(role="held") if held.said == issuance.said]
    assert result.blinders == kept.blinders == issuance.blinder.encode()


async def test_a_disclosure_on_a_direct_far_node_is_dropped_not_crashed_on(box):
    """@00f7u87n: a direct far node verifies through its issuer's KEL seal and reads no
    disclosure, so one supplied for it verified nothing and comes back as None."""
    from keri.acdc.messaging import acdcmap

    from .test_registries import GENUS
    from .test_verify_chain import AGENCY, Sedi

    sedi = await Sedi.issue(box)
    direct = acdcmap(israid=sedi.utah.aid, schema=sedi.direct_agency_schema,
                     attribute=dict(AGENCY, i=sedi.sue.aid))
    await sedi.utah.anchor(seals=({"d": direct.said},))
    core = await sedi.issue_core(sedi.guy.aid, agent=direct.said)
    wire = sedi.sue.grant(issuance=core, recipient=sedi.guy.aid,
                          far=[(GENUS + direct.raw, None, sedi.core.blinder)])
    admitted = await sedi.guy.admit(grant=wire, recency=60)
    assert admitted.far == ((GENUS + direct.raw, None, None),)
