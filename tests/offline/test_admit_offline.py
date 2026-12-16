"""OwnFacet.admit_offline's refusals, one row each (@8wvrnmd3, @4y3slxc2).

The acceptance rows in ``test_presentation.py`` run three lockboxes behind real witnesses with the
network switched off. These rows pin the verb's own checks, so they use one witnessless lockbox and
the stub Observer: every party's KEL is already local, and nothing here would reach a network if it
tried. Each row names the refusal it expects, so a check that silently stopped running shows up.
"""

import pytest

from heti.anchored import produce
from heti.anchored.produce import errors
from heti.anchored.produce import offline as offline_admit
from heti.offline import Engagement

from produce import issuing
from produce.test_registries import ATTRS, SCHEMA_RAW
from produce.test_verify_current import _serve, _source, observer  # noqa: F401 — a fixture

NONE = dict(witnesses=(), toad=0)


@pytest.fixture
async def party(home, passcode, recovery, observer):  # noqa: F811
    with produce.Lockbox.create(path=home, passcode=passcode, timeout=8.0, recovery=recovery) as box:
        issuer, holder, verifier = [await box.mint(**NONE) for _ in range(3)]
        schema = box.learn_schema(raw=SCHEMA_RAW)
        issuance = await issuer.issue(schema=schema, attributes=ATTRS, issuee=holder.aid)
        _serve(issuance.regid, issuance.chain)
        engagement = Engagement.create(verifier=verifier.aid)
        yield _Party(box, issuer, holder, verifier, schema, issuance, engagement,
                     _source(observer))


class _Party:
    def __init__(self, box, issuer, holder, verifier, schema, issuance, engagement, source):
        self.box, self.issuer, self.holder, self.verifier = box, issuer, holder, verifier
        self.schema, self.issuance = schema, issuance
        self.engagement, self.source = engagement, source

    def grant(self, presenter=None, **overrides):
        """The holder's presentation. The credential's state is blinded, and a holder that never
        admitted the issuer's grant holds no salt, so the disclosure is conveyed as ``blinders=``
        and rides in the grant's ``a.blinders`` (tick 7vhf)."""
        presenter = presenter or self.holder
        arguments = dict(acdc=self.issuance.acdc, tel=self.issuance.chain,
                         recipient=self.verifier.aid, challenge=self.engagement.challenge,
                         blinders=self.issuance.blinder)
        arguments.update(overrides)
        return presenter.grant(**arguments)

    async def admit(self, grant=None, **overrides):
        arguments = dict(grant=self.grant() if grant is None else grant, kel=self.holder.kel(),
                         challenge=self.engagement.challenge, source=self.source, freshness=30,
                         recency=60)
        arguments.update(overrides)
        return await self.verifier.admit_offline(**arguments)


async def test_the_verb_admits_a_sound_grant(party):
    result = await party.admit()
    assert result.verdict.state == "issued"
    assert result.presenter == party.holder.aid
    assert result.presenter_key_state == offline_admit.PRESENTED
    assert result.recipient == party.verifier.aid and result.issuer == party.issuer.aid
    assert result.admit.startswith(party.issuance.acdc[:8])  # genus-pinned, as every artifact


@pytest.mark.parametrize("overrides, match", [
    ({"grant": "not bytes"}, "grant and kel"),
    ({"kel": None}, "grant and kel"),
    ({"challenge": ""}, "challenge"),
    ({"challenge": 7}, "challenge"),
    ({"message": 7}, "message"),
    ({"freshness": 0}, "freshness"),
    ({"freshness": True}, "freshness"),
    ({"freshness": float("inf")}, "freshness"),
])
async def test_a_call_with_the_wrong_types_is_a_type_error(party, overrides, match):
    with pytest.raises(TypeError, match=match):
        await party.admit(**overrides)


@pytest.mark.parametrize("challenge", ["", 7, "x" * 129])
async def test_a_grant_refuses_a_challenge_that_is_not_a_short_nonce(party, challenge):
    with pytest.raises(TypeError, match="challenge"):
        party.grant(challenge=challenge)


async def test_a_grant_addressed_to_another_verifier_is_refused(party, raises_code):
    with raises_code(errors.GRANT_MISADDRESSED):
        await party.admit(party.grant(recipient=party.issuer.aid))


async def test_a_grant_answering_no_challenge_is_refused(party, raises_code):
    with raises_code(errors.GRANT_CHALLENGE_MISMATCH):
        await party.admit(party.grant(challenge=None))


async def test_a_grant_signed_before_a_rotation_its_kel_shows_is_refused(party, raises_code):
    """The presented KEL is newer than the grant's keys: the superseded-key window, closed."""
    stale = party.grant()
    await party.holder.rotate()
    with raises_code(errors.GRANT_SIG_MISMATCH):
        await party.admit(stale)


async def test_a_grant_short_of_its_senders_threshold_is_refused_not_held(party, raises_code,
                                                                         monkeypatch):
    # A group holder's partial endorsement; the threshold arithmetic itself is the consume
    # half's and is tested there, so this row pins only that offline refuses rather than holds.
    monkeypatch.setattr(offline_admit, "meets_threshold", lambda state, satisfied: False)
    with raises_code(errors.GRANT_SHORT_OFFLINE):
        await party.admit()


async def test_a_direct_credential_has_no_registry_state_to_read_offline(party, raises_code):
    schema = party.box.learn_schema(raw=issuing.direct(SCHEMA_RAW))
    direct = await party.issuer.issue_direct(schema=schema, attributes=ATTRS,
                                             issuee=party.holder.aid)
    with raises_code(errors.NO_REGISTRY):
        await party.admit(party.grant(acdc=direct.acdc, tel=None, blinders=None))


async def test_an_observer_in_a_gap_is_refused(party, raises_code):
    _serve(party.issuance.regid, party.issuance.chain, gap=True)
    with raises_code(errors.OBSERVER_GAP):
        await party.admit()


async def test_a_credential_presented_by_a_stranger_is_refused(party, raises_code):
    stranger = await party.box.mint(**NONE)
    with raises_code(errors.STRANGER_PRESENTER):
        await party.admit(party.grant(presenter=stranger), kel=stranger.kel())


async def test_an_issuance_the_observer_does_not_show_issued_is_refused(party, raises_code):
    """The issuer handing its own credential to its issuee face to face is an issuance, and an
    admit of one needs the registry to show it issued, offline as online (@2m3mrq04)."""
    from keri.acdc.messaging import acdcmap
    from keri.core import Noncer

    from produce.test_registries import GENUS
    from produce.test_verify_acdc import _manual_issue

    rip = await issuing.raw_registry(party.issuer)
    acdc = acdcmap(israid=party.issuer.aid, uuid=Noncer().qb64, regid=rip.said,
                   schema=party.schema, iseaid=party.verifier.aid, attribute=dict(ATTRS))
    bup, blinder = await _manual_issue(party.issuer, rip, acdc, state="suspended")
    tel = GENUS + rip.raw + bup.raw
    _serve(rip.said, tel)
    grant = party.grant(presenter=party.issuer, acdc=GENUS + acdc.raw, tel=tel,
                        blinders=blinder.qb64)
    with raises_code(errors.ISSUANCE_NOT_ISSUED):
        await party.admit(grant, kel=party.issuer.kel())


async def test_a_credential_whose_issuee_is_concealed_is_refused(party, raises_code):
    """@2zj4n54h offline: a compacted attribute section hides whether the credential names an
    issuee, and the face-to-face path binds a presenter exactly as the online one does."""
    from produce.test_compaction import BODY, _raw

    schema = party.box.learn_schema(raw=_raw())
    issuance = await party.issuer.issue(schema=schema, attributes=dict(BODY),
                                        issuee=party.holder.aid)
    _serve(issuance.regid, issuance.chain)
    compacted = produce.disclose(acdc=issuance.acdc, conceal=("a",))
    stranger = await party.box.mint(**NONE)
    with raises_code(errors.ISSUEE_UNDISCLOSED):
        await party.admit(party.grant(presenter=stranger, acdc=compacted, tel=issuance.chain,
                                      blinders=issuance.blinder), kel=stranger.kel())


async def test_a_kel_over_the_bound_is_refused_before_it_is_parsed(party, raises_code,
                                                                  monkeypatch):
    monkeypatch.setattr(offline_admit, "_KEL_LIMIT", 16)
    with raises_code(errors.PRESENTER_KEL_UNVERIFIED) as caught:
        await party.admit()
    assert "bound" in caught.value.detail


async def test_a_kel_that_is_not_key_events_is_refused(party, raises_code):
    with raises_code(errors.PRESENTER_KEL_UNVERIFIED) as caught:
        await party.admit(kel=b"")
    assert "parse" in caught.value.detail


async def test_a_kel_naming_another_identifier_is_refused_before_it_is_replayed(party,
                                                                               raises_code):
    with raises_code(errors.PRESENTER_KEL_UNVERIFIED) as caught:
        await party.admit(kel=party.issuer.kel())
    assert party.issuer.aid in caught.value.detail


async def test_a_delegated_kel_is_refused_by_name(party, raises_code):
    delegatee = await party.box.mint(**NONE, delegator=party.issuer.aid)
    with raises_code(errors.PRESENTER_KEL_UNVERIFIED) as caught:
        await party.admit(kel=delegatee.kel())
    assert "delegated" in caught.value.detail


async def test_a_kel_whose_events_do_not_verify_is_refused(party, raises_code, monkeypatch):
    """A KEL that parses and names the sender but establishes nothing: here the lockbox reports it
    holds no key state for the sender after the replay, as for a forged inception."""
    def nothing(aid):
        raise errors.MISSING_KEL(aid=aid)

    monkeypatch.setattr(party.box, "_established", nothing)
    with raises_code(errors.PRESENTER_KEL_UNVERIFIED) as caught:
        await party.admit()
    assert "verified" in caught.value.detail


async def test_duplicity_in_the_presenters_kel_surfaces_unchanged(party, raises_code,
                                                                 monkeypatch):
    def forked(aid):
        raise errors.DUPLICITY(aid=aid, sn=0)

    monkeypatch.setattr(party.box, "_established", forked)
    with raises_code(errors.DUPLICITY):
        await party.admit()


@pytest.mark.parametrize("arrived", [float("nan"), float("inf"), 10 ** 1000])
async def test_an_observer_instant_that_is_not_finite_is_refused(party, raises_code, arrived):
    """A NaN age compares false with every bound, so it would pass as fresh (hostile pass, #40)."""
    _serve(party.issuance.regid, party.issuance.chain, arrived=arrived)
    with raises_code(errors.OBSERVER_UNAVAILABLE):
        await party.admit()


async def test_an_observer_batch_stamped_in_the_future_is_refused_not_taken_as_fresh(
        party, raises_code):
    import time

    _serve(party.issuance.regid, party.issuance.chain, arrived=time.time() + 3600)
    with raises_code(errors.OBSERVER_UNAVAILABLE) as caught:
        await party.admit()
    assert "future" in caught.value.detail
    with raises_code(errors.OBSERVER_UNAVAILABLE):  # the online verb shares the comparison
        await party.box.verify_current_acdc(acdc=party.issuance.acdc, source=party.source,
                                            freshness=30, recency=60,
                                            blinders=party.issuance.blinder)


async def test_the_verb_returns_the_disclosures_it_verified_for_a_later_check(party, raises_code):
    """@9zc89rwz: nothing is retained offline, so the disclosures come back on the result, and
    they are what ``verify_current_acdc`` needs to re-read the Observer's state."""
    result = await party.admit()
    assert result.blinders == party.issuance.blinder.encode()
    verdict = await party.box.verify_current_acdc(acdc=result.acdc, source=party.source,
                                                  freshness=30, recency=60,
                                                  blinders=result.blinders)
    assert verdict.state == "issued"
    with raises_code(errors.MISSING_BLINDER):
        await party.box.verify_current_acdc(acdc=result.acdc, source=party.source,
                                            freshness=30, recency=60)


async def test_the_verb_returns_only_disclosures_the_observed_chain_commits_to(party):
    """@00f7u87n, offline: a disclosure that rode along verified nothing and is not returned."""
    other = await party.issuer.issue(schema=party.schema, attributes=ATTRS,
                                     issuee=party.holder.aid)
    result = await party.admit(grant=party.grant(blinders=party.issuance.blinder + other.blinder))
    assert result.verdict.state == "issued"
    assert result.blinders == party.issuance.blinder.encode()
