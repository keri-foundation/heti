"""A blinded TEL head requires its disclosed state before heti can judge it."""

import pytest
from keri.acdc import messaging, regeventing
from keri.core import Blinder, Salter

from heti.anchored import produce
from heti.anchored.produce import errors

from .test_registries import ATTRS, GENUS, SCHEMA_RAW


SALT = Salter(raw=b"abcdefghijklmnop").qb64


@pytest.fixture
def box(home, passcode, recovery):
    with produce.Lockbox.create(path=home, passcode=passcode, timeout=8.0, recovery=recovery) as opened:
        yield opened


@pytest.fixture
async def blind_issue(box):
    issuer = await box.mint(witnesses=(), toad=0)
    recipient = await box.mint(witnesses=(), toad=0)
    schema = box.learn_schema(raw=SCHEMA_RAW)
    registry = await issuer.create_registry()
    acdc = messaging.acdcmap(israid=issuer.aid, regid=registry.regid,
                             schema=schema, attribute=dict(ATTRS, i=recipient.aid))
    blinder = Blinder.blind(acdc=acdc.said, state="issued", sn=1, salt=SALT)
    bup = messaging.blindate(regid=registry.regid, prior=registry.regid,
                             blid=blinder.said, sn=1)
    await issuer.anchor(seals=({"s": bup.sad["n"], "d": bup.said},))
    return issuer, recipient, GENUS + acdc.raw, registry.chain() + bup.raw, blinder


async def test_disclosed_blind_verifies_and_missing_or_wrong_blind_refuses(
        box, blind_issue, raises_code):
    _, _, acdc, tel, blinder = blind_issue
    with raises_code(errors.MISSING_BLINDER):
        await box.verify_acdc(acdc=acdc, tel=tel, recency=60)
    wrong = Blinder.blind(acdc=blinder.crew.td, state="revoked", sn=1,
                          salt=SALT)
    with raises_code(errors.UNVERIFIED_BLIND):
        await box.verify_acdc(acdc=acdc, tel=tel, recency=60, blinders=wrong)
    verdict = await box.verify_acdc(acdc=acdc, tel=tel, recency=60,
                                    blinders=blinder.qb64)
    assert verdict.state == "issued"
    as_bytes = await box.verify_acdc(acdc=acdc, tel=tel, recency=60,
                                     blinders=blinder.qb64.encode())
    assert as_bytes.said == verdict.said


async def test_admit_uses_presented_blinder_and_does_not_receipt_bad_state(
        box, blind_issue, raises_code):
    issuer, recipient, acdc, tel, blinder = blind_issue
    grant = issuer.grant(recipient=recipient.aid, acdc=acdc, tel=tel)
    with raises_code(errors.MISSING_BLINDER):
        await recipient.admit(grant=grant, recency=60)
    result = await recipient.admit(grant=grant, recency=60, blinders=blinder.qb64)
    assert result.verdict.state == "issued"


async def test_holder_regrants_retained_blind_with_separate_disclosure(
        box, blind_issue, raises_code):
    issuer, holder, acdc, tel, blinder = blind_issue
    verifier = await box.mint(witnesses=(), toad=0)
    first = issuer.grant(recipient=holder.aid, acdc=acdc, tel=tel)
    await holder.admit(grant=first, recency=60, blinders=blinder.qb64b)
    retained = holder.credentials(role="held")[0]

    onward = holder.grant(recipient=verifier.aid, acdc=retained.acdc,
                          tel=retained.tel)
    with raises_code(errors.MISSING_BLINDER):
        await verifier.admit(grant=onward, recency=60)
    result = await verifier.admit(grant=onward, recency=60,
                                  blinders=retained.blinders)
    assert result.verdict.state == "issued"
    assert result.presenter == holder.aid


@pytest.mark.parametrize("form", ("object", "text", "bytes"))
async def test_admitted_blind_rechecks_from_retained_evidence_after_reopening(
        box, blind_issue, home, passcode, form):
    issuer, recipient, acdc, tel, blinder = blind_issue
    grant = issuer.grant(recipient=recipient.aid, acdc=acdc, tel=tel)
    disclosed = {"object": blinder, "text": blinder.qb64,
                 "bytes": blinder.qb64b}[form]
    result = await recipient.admit(grant=grant, recency=60, blinders=disclosed)
    assert result.verdict.state == "issued"
    said = result.verdict.said
    assert recipient.credentials(role="held")[0].blinders == blinder.qb64b
    assert (await recipient.recheck(said=said, recency=60)).state == "issued"

    box.close()
    with produce.Lockbox.open(path=home, passcode=passcode) as reopened:
        holder = reopened.facet(aid=recipient.aid)
        assert holder.credentials(role="held")[0].blinders == blinder.qb64b
        assert (await holder.recheck(said=said, recency=60)).state == "issued"
        holder.forget(said=said)
        assert reopened._kept.blinders.get(keys=(recipient.aid, "held", said)) is None


async def test_disclosed_blind_is_bounded_before_any_credential_is_parsed(box, raises_code):
    with pytest.raises(TypeError, match="blinders are"):
        await box.verify_acdc(acdc=b"invalid", recency=60, blinders=object())
    with raises_code(errors.BLINDER_OVERSIZE):
        await box.verify_acdc(acdc=b"invalid", recency=60, blinders="x" * 65537)
    with raises_code(errors.BLINDER_OVERSIZE):
        await box.verify_acdc(acdc=b"invalid", recency=60, blinders="é" * 40000)


async def test_a_blinder_with_no_blinded_registry_head_is_refused(box, blind_issue,
                                                                  raises_code):
    issuer, _, acdc, _, blinder = blind_issue
    with raises_code(errors.UNVERIFIED_BLIND):
        await box.verify_acdc(acdc=acdc, recency=60, blinders=blinder)
    schema = box.learn_schema(raw=SCHEMA_RAW)
    registry = await issuer.create_registry()
    issued = await registry.issue(schema=schema, attributes=ATTRS)
    with raises_code(errors.UNVERIFIED_BLIND):
        await box.verify_acdc(acdc=issued.acdc, tel=issued.chain,
                              recency=60, blinders=blinder)


async def test_a_fork_record_without_disclosed_blinded_state_is_refused(
        box, blind_issue, monkeypatch, raises_code):
    """No caller may receive an issued verdict when the fork returns no state."""
    _, _, acdc, tel, blinder = blind_issue
    original = regeventing.vetBinds

    def no_state(*args, **kwargs):
        return original(*args, **kwargs)._replace(state=None)

    monkeypatch.setattr(regeventing, "vetBinds", no_state)
    with raises_code(errors.UNVERIFIED_BLIND):
        await box.verify_acdc(acdc=acdc, tel=tel, recency=60, blinders=blinder)


async def test_a_fork_blinded_record_without_state_or_blinder_is_missing_evidence(
        box, blind_issue, monkeypatch, raises_code):
    _, _, acdc, tel, blinder = blind_issue
    original = regeventing.vet

    def no_state(*args, **kwargs):
        return original(*args, **dict(kwargs, blinder=blinder))._replace(state=None)

    monkeypatch.setattr(regeventing, "vet", no_state)
    with raises_code(errors.MISSING_BLINDER):
        await box.verify_acdc(acdc=acdc, tel=tel, recency=60)


async def test_a_public_registry_record_without_state_is_not_a_blind_error(
        box, monkeypatch, raises_code):
    issuer = await box.mint(witnesses=(), toad=0)
    schema = box.learn_schema(raw=SCHEMA_RAW)
    registry = await issuer.create_registry()
    issued = await registry.issue(schema=schema, attributes=ATTRS)
    original = regeventing.vet

    def no_state(*args, **kwargs):
        return original(*args, **kwargs)._replace(state=None)

    monkeypatch.setattr(regeventing, "vet", no_state)
    with raises_code(errors.MALFORMED_REGISTRY):
        await box.verify_acdc(acdc=issued.acdc, tel=issued.chain, recency=60)
