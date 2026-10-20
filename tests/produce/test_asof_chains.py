"""A chain judged as it stood when an act was accepted, not as it stands now (@5lt7thzh).

The acceptance case is guardianship (why-acdc G15, tick 5knv): a guardian acts for a ward, the
ward later comes of age and the State revokes the guardianship. The act still stands as of its
recorded positions; a new act by the same guardian does not. Positions decide; the issuers'
asserted ``dt`` values are reported, never used to decide.
"""

import pytest
from keri.acdc import messaging

from heti.anchored import produce
from heti.anchored.produce import errors, verifying

from . import issuing
from .test_guardianship import (AGENCY_RAW, NONE, RULES, _graph, _guardian_attrs,  # noqa: F401
                                _pair, box)
from .test_verify_acdc import ATTRS, GENUS, _manual_issue, facet, schema  # noqa: F401


def _replace(far, raw, chain, blinders):
    """The same far nodes with one credential's registry evidence, and the disclosures that read
    it, replaced."""
    return tuple((acdc, chain, blinders) if acdc == raw else (acdc, tel, shown)
                 for acdc, tel, shown in far)


def _guardian_shown(graph):
    """What a holder shows for the guardianship once it is revoked: the issuance's disclosure,
    for a judgment as of an earlier act, and what covers the revoked head now."""
    return [graph.guardian.blinder, issuing.disclosures(graph.sue, graph.guardian.said)]


def _shown_after(graph):
    """What a holder shows for the authorization once it is revoked: the issuance's disclosure,
    for a judgment as of the act, and what covers the head now."""
    return [graph.authz.blinder, issuing.disclosures(graph.gal, graph.authz.said)]


def _events(chain):
    """The presented registry events, inception first, as ``(sn, said, dt)``."""
    rip, updates = verifying._chain(chain)
    return [(int(event.sad["n"], 16), event.said, event.sad["dt"])
            for event in (rip, *updates)]


async def _accepted(box, graph):
    """The guardian's act as a verifier accepted it while the guardianship stood."""
    return await box.verify_acdc(acdc=graph.authz.acdc, tel=graph.authz.chain,
                                 far=graph.far, recency=60, blinders=graph.authz.blinder)


async def _new_act(graph):
    """A second authorization by the same guardian, issued after whatever came before it."""
    return await graph.gal.issue(
        schema=graph.ward_authz_schema, issuee=graph.wyn.aid,
        attributes={"authz": {"rc": [{"route": "health/records", "caps": ["read"]}]},
                    "issuedAt": "2026-09-24T12:00:00+00:00"},
        edge={"authority": {"n": graph.guardian.said, "s": graph.guardian_schema, "o": "I2I"},
              "subject": {"n": graph.ward_core.said, "s": graph.ward_core_schema, "o": "E1E"}},
        rules=RULES["d"])


# --- what every verdict records, so a later caller can re-judge it ---

async def test_a_verdict_records_the_position_of_every_registry_backed_link(box):
    graph = await _graph(box)
    verdict = await _accepted(box, graph)

    linked = {link.acdc for link in verdict.links}
    assert linked == {graph.authz.said, graph.ward_core.said, graph.guardian.said,
                      graph.agent.said}
    near, = (link for link in verdict.links if link.acdc == graph.authz.said)
    assert (near.registry, near.sn, near.said) == (verdict.registry, verdict.head_sn,
                                                   verdict.head_said)
    chains = dict(_saids(graph))
    for link in verdict.links:
        assert link.state == produce.ISSUED
        assert link.subsequent == ()
        # The judged event's dt is the issuer's own claim, reported exactly as written.
        assert (link.sn, link.said, link.dt) in _events(chains[link.acdc])
    assert dict(verdict.as_of) == {link.acdc: link.said for link in verdict.links}


def _saids(graph):
    """Each credential's SAID beside its registry evidence."""
    issuances = (graph.authz, graph.ward_core, graph.guardian, graph.agent)
    return [(issuance.said, issuance.chain) for issuance in issuances]


async def test_a_direct_link_has_no_position_and_the_rule_leaves_it_alone(box):
    graph = await _graph(box)
    gal = graph.gal
    schema = box.learn_schema(raw=issuing.direct(AGENCY_RAW))
    direct = await gal.issue_direct(schema=schema, attributes={"agency": "Note"},
                                    issuee=graph.wyn.aid)
    verdict = await box.verify_acdc(acdc=direct.acdc, recency=60)
    assert verdict.links == ()
    assert dict(verdict.as_of) == {}
    again = await box.verify_acdc(acdc=direct.acdc, recency=60, as_of={})
    assert again.state == "anchored"


# --- the acceptance case: guardianship ends after the act ---

async def test_a_guardians_act_stands_as_of_its_positions_after_the_guardianship_ends(
        box, raises_code):
    graph = await _graph(box)
    accepted = await _accepted(box, graph)
    revoked = await graph.sue.revoke(said=graph.guardian.said)
    far = _replace(graph.far, graph.guardian.acdc, revoked.chain,
                   _guardian_shown(graph))

    with raises_code(errors.FAR_NODE_REVOKED):
        await box.verify_acdc(acdc=graph.authz.acdc, tel=graph.authz.chain,
                              blinders=graph.authz.blinder, far=far,
                              recency=60)

    verdict = await box.verify_acdc(acdc=graph.authz.acdc, tel=graph.authz.chain,
                                    blinders=graph.authz.blinder, far=far,
                                    recency=60, as_of=accepted.as_of)
    assert verdict.state == produce.ISSUED
    assert verdict.ward_authorization == accepted.ward_authorization
    guardian, = (link for link in verdict.links if link.acdc == graph.guardian.said)
    assert guardian.state == produce.ISSUED
    assert guardian.said == accepted.as_of[graph.guardian.said]
    # The revocation is reported, by position and its issuer's own dt, but it did not decide;
    # what it commits to is blinded, so the report claims neither its target nor its state.
    (sn, said, dt), = [event for event in _events(revoked.chain)
                       if event[0] > guardian.sn]
    assert guardian.subsequent == ((sn, said, None, None, dt),)
    assert dict(verdict.as_of) == dict(accepted.as_of)


async def test_a_new_act_by_the_guardian_after_the_guardianship_ends_refuses(
        box, raises_code):
    graph = await _graph(box)
    revoked = await graph.sue.revoke(said=graph.guardian.said)
    act = await _new_act(graph)
    far = _replace(graph.far, graph.guardian.acdc, revoked.chain,
                   _guardian_shown(graph))

    with raises_code(errors.FAR_NODE_REVOKED):
        await box.verify_acdc(acdc=act.acdc, tel=act.chain,
                              blinders=act.blinder, far=far, recency=60)

    # Judged as of the act, the guardianship's position is its revocation: nothing the act
    # could record would be earlier than the state the guardian acted under.
    _, head, _ = _events(revoked.chain)[-1]
    as_of = {act.said: _events(act.chain)[-1][1], graph.guardian.said: head,
             **{said: _events(chain)[-1][1] for said, chain in _saids(graph)
                if said not in (graph.authz.said, graph.guardian.said)}}
    with raises_code(errors.FAR_NODE_REVOKED):
        await box.verify_acdc(acdc=act.acdc, tel=act.chain,
                              blinders=act.blinder, far=far, recency=60,
                              as_of=as_of)


@pytest.mark.parametrize("address", ("sn", "said"))
async def test_a_link_revoked_before_the_act_refuses_as_of_the_act(box, raises_code, address):
    graph = await _graph(box)
    accepted = await _accepted(box, graph)
    revoked = await graph.sue.revoke(said=graph.guardian.said)
    far = _replace(graph.far, graph.guardian.acdc, revoked.chain,
                   _guardian_shown(graph))
    sn, said, _ = _events(revoked.chain)[-1]
    as_of = {**accepted.as_of, graph.guardian.said: sn if address == "sn" else said}
    with raises_code(errors.FAR_NODE_REVOKED):
        await box.verify_acdc(acdc=graph.authz.acdc, tel=graph.authz.chain,
                              blinders=graph.authz.blinder, far=far,
                              recency=60, as_of=as_of)


async def test_the_act_itself_revoked_later_still_stands_as_of_its_acceptance(
        box, raises_code):
    graph = await _graph(box)
    accepted = await _accepted(box, graph)
    revoked = await graph.gal.revoke(said=graph.authz.said)
    with raises_code(errors.ACDC_REVOKED):
        await box.verify_acdc(acdc=graph.authz.acdc, tel=revoked.chain,
                              blinders=_shown_after(graph), far=graph.far,
                              recency=60)
    verdict = await box.verify_acdc(acdc=graph.authz.acdc, tel=revoked.chain,
                                    blinders=_shown_after(graph), far=graph.far,
                                    recency=60, as_of=accepted.as_of)
    assert verdict.state == produce.ISSUED
    assert (verdict.head_sn, verdict.head_said) == (accepted.head_sn, accepted.head_said)


async def test_issuer_rotations_after_the_act_do_not_disturb_it(box):
    """SEDI-KMS-04 and Utah 63A-12-117(2)(b): an archived act stays authentic across rotation."""
    graph = await _graph(box)
    accepted = await _accepted(box, graph)
    for facet in (graph.gal, graph.utah, graph.sue):
        await facet.rotate()
    for as_of in (None, accepted.as_of):
        verdict = await box.verify_acdc(acdc=graph.authz.acdc, tel=graph.authz.chain,
                                        blinders=graph.authz.blinder,
                                        far=graph.far, recency=60, as_of=as_of)
        assert verdict.state == produce.ISSUED
        assert dict(verdict.as_of) == dict(accepted.as_of)


# --- the rule is the caller's, because the spec makes it the EGF's ---

async def test_the_current_rule_judges_every_link_at_its_head_whatever_was_recorded(
        box, raises_code):
    graph = await _graph(box)
    accepted = await _accepted(box, graph)
    revoked = await graph.sue.revoke(said=graph.guardian.said)
    far = _replace(graph.far, graph.guardian.acdc, revoked.chain,
                   _guardian_shown(graph))
    with raises_code(errors.FAR_NODE_REVOKED):
        await box.verify_acdc(acdc=graph.authz.acdc, tel=graph.authz.chain,
                              blinders=graph.authz.blinder, far=far,
                              recency=60, as_of=accepted.as_of, rule=produce.CURRENT)


async def test_the_default_rule_follows_whether_as_of_was_given(box):
    graph = await _graph(box)
    verdict = await _accepted(box, graph)
    assert verdict.rule is produce.CURRENT
    again = await box.verify_acdc(acdc=graph.authz.acdc, tel=graph.authz.chain,
                                  blinders=graph.authz.blinder,
                                  far=graph.far, recency=60, as_of=verdict.as_of)
    assert again.rule is produce.AT_ACT


async def test_an_egf_may_supply_its_own_rule(box, raises_code):
    """Near node as of the act, everything it rests on as it stands now."""
    graph = await _graph(box)
    accepted = await _accepted(box, graph)
    asked = []

    def near_then_far_now(*, said, near, entry):
        asked.append((said, near, entry))
        return entry if near else produce.HEAD

    revoked_authz = await graph.gal.revoke(said=graph.authz.said)
    verdict = await box.verify_acdc(acdc=graph.authz.acdc, tel=revoked_authz.chain,
                                    blinders=_shown_after(graph),
                                    far=graph.far, recency=60, as_of=accepted.as_of,
                                    rule=near_then_far_now)
    assert verdict.state == produce.ISSUED
    assert verdict.rule is near_then_far_now
    assert (graph.authz.said, True, accepted.as_of[graph.authz.said]) in asked
    assert {said for said, near, _ in asked if not near} == \
        {said for said in accepted.as_of if said != graph.authz.said}

    revoked = await graph.sue.revoke(said=graph.guardian.said)
    with raises_code(errors.FAR_NODE_REVOKED):
        await box.verify_acdc(acdc=graph.authz.acdc, tel=revoked_authz.chain,
                              blinders=_shown_after(graph),
                              far=_replace(graph.far, graph.guardian.acdc, revoked.chain,
                                           _guardian_shown(graph)),
                              recency=60, as_of=accepted.as_of, rule=near_then_far_now)


async def test_a_rule_that_names_no_position_refuses_rather_than_judging_the_head(
        box, raises_code):
    graph = await _graph(box)
    with raises_code(errors.AS_OF_MISSING):
        await box.verify_acdc(acdc=graph.authz.acdc, tel=graph.authz.chain,
                              blinders=graph.authz.blinder, far=graph.far,
                              recency=60, rule=lambda *, said, near, entry: None)


@pytest.mark.parametrize("rule", ("AT_ACT", 7))
async def test_a_rule_must_be_callable(box, rule):
    graph = await _graph(box)
    with pytest.raises(TypeError):
        await box.verify_acdc(acdc=graph.authz.acdc, tel=graph.authz.chain,
                              blinders=graph.authz.blinder, far=graph.far,
                              recency=60, rule=rule)


# --- the presenter does not choose how much history exists (Q-FH8E) ---

async def test_every_registry_backed_link_needs_a_position_under_at_act(box, raises_code):
    graph = await _graph(box)
    accepted = await _accepted(box, graph)
    as_of = {said: position for said, position in accepted.as_of.items()
             if said != graph.guardian.said}
    with raises_code(errors.AS_OF_MISSING):
        await box.verify_acdc(acdc=graph.authz.acdc, tel=graph.authz.chain,
                              blinders=graph.authz.blinder, far=graph.far,
                              recency=60, as_of=as_of)


async def test_a_position_for_a_credential_the_walk_never_reached_refuses(box, raises_code):
    """Refused before anything is gathered, so the record beside the stray need not be one a
    verifier accepted: a position for every link the walk reaches, and one it never does."""
    graph = await _graph(box)
    stray = await _new_act(graph)
    recorded = {said: 1 for said, _ in _saids(graph)}
    with raises_code(errors.AS_OF_UNNEEDED):
        await box.verify_acdc(acdc=graph.authz.acdc, tel=graph.authz.chain,
                              blinders=graph.authz.blinder, far=graph.far,
                              recency=60, as_of={**recorded, stray.said: 1})


@pytest.mark.parametrize("address", ("sn", "said"))
async def test_a_position_past_the_presented_evidence_refuses(box, raises_code, address):
    """A TEL cut short before its revocation cannot stand in for one that reaches it."""
    graph = await _graph(box)
    accepted = await _accepted(box, graph)
    revoked = await graph.sue.revoke(said=graph.guardian.said)
    sn, said, _ = _events(revoked.chain)[-1]
    as_of = {**accepted.as_of, graph.guardian.said: sn if address == "sn" else said}
    with raises_code(errors.AS_OF_BEYOND_EVIDENCE):
        await box.verify_acdc(acdc=graph.authz.acdc, tel=graph.authz.chain,
                              blinders=graph.authz.blinder, far=graph.far,
                              recency=60, as_of=as_of)


@pytest.mark.parametrize("position", (
    "2026-09-23T12:00:00+00:00", "2026-09-23", -1, True, 1.5, b"EAbc", None))
async def test_a_position_is_a_sequence_number_or_an_event_said(box, raises_code, position):
    """Every position is checked before any artifact is parsed, so the rest of the record is
    a position per link that need not have been accepted first."""
    graph = await _graph(box)
    as_of = {**{said: 1 for said, _ in _saids(graph)}, graph.guardian.said: position}
    if isinstance(position, str):
        with raises_code(errors.UNSUPPORTED_TIME_ADDRESSING):
            await box.verify_acdc(acdc=graph.authz.acdc, tel=graph.authz.chain,
                                  blinders=graph.authz.blinder,
                                  far=graph.far, recency=60, as_of=as_of)
    elif position == -1 and not isinstance(position, bool):
        with pytest.raises(ValueError):
            await box.verify_acdc(acdc=graph.authz.acdc, tel=graph.authz.chain,
                                  blinders=graph.authz.blinder,
                                  far=graph.far, recency=60, as_of=as_of)
    else:
        with pytest.raises(TypeError):
            await box.verify_acdc(acdc=graph.authz.acdc, tel=graph.authz.chain,
                                  blinders=graph.authz.blinder,
                                  far=graph.far, recency=60, as_of=as_of)


@pytest.mark.parametrize("as_of", ([("a", 1)], "EAbc", 3))
async def test_as_of_is_a_mapping(box, as_of):
    graph = await _graph(box)
    with pytest.raises(TypeError):
        await box.verify_acdc(acdc=graph.authz.acdc, tel=graph.authz.chain,
                              blinders=graph.authz.blinder, far=graph.far,
                              recency=60, as_of=as_of)


async def test_as_of_is_bounded_before_it_is_read(box, raises_code):
    graph = await _graph(box)
    # One position per link: the near node and at most FAR_LIMIT far nodes.
    as_of = {f"E{index:043d}": 1 for index in range(verifying.FAR_LIMIT + 2)}
    with raises_code(errors.TOO_MANY_AS_OF):
        await box.verify_acdc(acdc=graph.authz.acdc, tel=graph.authz.chain,
                              blinders=graph.authz.blinder, far=graph.far,
                              recency=60, as_of=as_of)


async def test_a_verdicts_record_cannot_be_altered_by_its_caller(box, facet, schema):
    issuance = await facet.issue(schema=schema, attributes=ATTRS)
    verdict = await box.verify_acdc(acdc=issuance.acdc, tel=issuance.chain, recency=60,
                                    blinders=issuance.blinder)
    with pytest.raises(TypeError):
        verdict.as_of[issuance.said] = 0
    with pytest.raises(AttributeError):
        verdict.links[0].sn = 0


async def test_a_tail_past_the_position_is_reported_only_once_it_vets(box, raises_code):
    """A presenter cannot append, past the judged position, an event the issuer never anchored."""
    graph = await _graph(box)
    accepted = await _accepted(box, graph)
    elsewhere = await graph.sue.issue(
        schema=graph.guardian_schema, attributes=_guardian_attrs(graph.gal.aid, graph.wyn.aid),
        issuee=graph.gal.aid,
        edge={"utahAgent": {"n": graph.agent.said, "s": graph.agency_schema, "o": "DI2I"}},
        rules=RULES["d"])
    _, updates = verifying._chain((await graph.sue.revoke(said=elsewhere.said)).chain)
    appended = graph.guardian.chain + updates[-1].raw
    far = _replace(graph.far, graph.guardian.acdc, appended, graph.guardian.blinder)
    with raises_code(errors.MALFORMED_REGISTRY):
        await box.verify_acdc(acdc=graph.authz.acdc, tel=graph.authz.chain,
                              blinders=graph.authz.blinder, far=far,
                              recency=60, as_of=accepted.as_of)


# --- events past the judged position, in a credential's own blinded registry ---


async def test_a_siblings_later_events_neither_overturn_nor_impersonate_the_judged_link(
        box, facet, schema, raises_code):
    """Later events neither overturn the judged link nor speak for it. The name is kept from the
    shared-registry form of this row, which the gaps paper cites for G15; a registry now carries
    one credential (@7dcltme4), so the later events are this credential's own rather than a
    sibling's, and the property that survives is the same one. The credential is issued, churned
    and revoked. Judged as of its issuance it stands, though the head says revoked, and the two
    later events are reported by position and the issuer's own ``dt`` alone: what they commit to
    is blinded, so no later event is read as stating anything about the judged credential."""
    issuance = await facet.issue(schema=schema, attributes=ATTRS)
    await facet.churn(said=issuance.said)
    chain = (await facet.revoke(said=issuance.said)).chain
    _, issued, churned, revoked = _events(chain)
    with raises_code(errors.UNVERIFIED_BLIND):
        await box.verify_acdc(acdc=issuance.acdc, tel=chain, recency=60,
                              blinders=issuance.blinder)

    verdict = await box.verify_acdc(acdc=issuance.acdc, tel=chain, recency=60,
                                    blinders=issuance.blinder,
                                    as_of={issuance.said: issued[1]})
    assert verdict.state == produce.ISSUED
    link, = verdict.links
    assert (link.sn, link.said, link.dt) == issued
    assert link.subsequent == ((churned[0], churned[1], None, None, churned[2]),
                               (revoked[0], revoked[1], None, None, revoked[2]))


async def test_a_sequence_number_cannot_position_a_credential_that_names_no_registry(
        box, facet, schema, raises_code):
    """An rd-less credential binds only one way, so a sequence number would let the presenter
    choose which registry it names; only an event SAID, which belongs to one registry, may
    position it."""
    rip = await issuing.raw_registry(facet)
    a = messaging.acdcmap(israid=facet.aid, schema=schema, attribute=dict(ATTRS))
    assert "rd" not in a.sad
    bup, blinder = await _manual_issue(facet, rip, a)
    tel = GENUS + rip.raw + bup.raw
    with raises_code(errors.AS_OF_UNBOUND):
        await box.verify_acdc(acdc=GENUS + a.raw, tel=tel, recency=60, blinders=blinder,
                              as_of={a.said: 1})
    verdict = await box.verify_acdc(acdc=GENUS + a.raw, tel=tel, recency=60, blinders=blinder,
                                    as_of={a.said: bup.said})
    assert verdict.state == produce.ISSUED and verdict.binding == "oneway"
