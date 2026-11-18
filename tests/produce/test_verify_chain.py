"""verify_acdc walks the chain when far nodes are presented (`this.i` @7x58x34w, tick 673b).

Sam Smith's SEDI vectors (keripy tests/sedi/test_sedi.py) put an edge on every credential a
citizen holds: Core carries a ``utahAgent`` edge with operator ``I2I`` to the agency credential
that authorizes its issuer, and Residence a ``coreIdentity`` edge with ``o: ["E1E", "NI2I"]`` to
the citizen's Core. heti refused both by design until it could walk them (@7glgxqpp). These rows
issue that graph for real — Utah root to Sue, Sue to Guy twice — and verify it with the far
nodes presented alongside, then take it apart one way at a time.

Sam's own Core points at ``Diger(b"PretendUtahAgentAcdc")``, a digest of a byte string rather
than a credential, so these rows issue a real Utah agent credential to stand behind the edge,
and the demo will need one too.

The operator algebra is the fork's (``keri.acdc.edging``) and has its own suite there; these
rows test heti's wrap: which far nodes it verifies and how, which KELs it gathers, and how the
section's verdict becomes a named refusal.
"""

import pytest
from keri.acdc import messaging
from keri.core import Blinder, scheming, serdering
from keri.core.signing import Salter
from keri.kering import Kinds

from heti.anchored import produce
from heti.anchored.produce import errors

from . import issuing
from .test_registries import ATTRS, GENUS, SCHEMA_RAW, _acdc_raw
from .test_verify_acdc import _issuing_party, _manual_issue, _witness_oobi
from .witnesses import Pool

NONE = dict(witnesses=(), toad=0)

E = "EBelQskn5B8W5CF6NeuDnyETFUCPcB4pHCL31SChQh9Z"
"""A well-formed SAID that names nobody this suite knows."""


def _agency_schema_raw() -> bytes:
    """A second schema, for the Utah agent credential: it requires an ``agency``."""
    sed = {
        "$id": "",
        "title": "Utah agent authorization",
        "type": "object",
        "properties": {
            "a": {"type": "object", "properties": {"agency": {"type": "string"}},
                  "required": ["agency"]},
        },
        "required": ["a"],
    }
    return scheming.Schemer(sed=sed).raw


AGENCY_RAW = _agency_schema_raw()
AGENCY = {"agency": "Department of Government Operations"}


@pytest.fixture
async def pool():
    running = await Pool(count=1).start()
    try:
        yield running
    finally:
        await running.stop()


@pytest.fixture
def box(home, passcode, recovery):
    with produce.Lockbox.create(path=home, passcode=passcode, timeout=8.0, recovery=recovery) as opened:
        yield opened


@pytest.fixture
def verifier(tmp_path, passcode, recovery):
    with produce.Lockbox.create(path=str(tmp_path / "verifier"), passcode=passcode,
                                timeout=8.0, recovery=recovery) as opened:
        yield opened


def _said(issuance) -> str:
    """The credential's SAID, from an Issuance or passed through when already a SAID."""
    if isinstance(issuance, str):
        return issuance
    return serdering.SerderACDC(raw=_acdc_raw(issuance)).said


def _pair(issuance, chain=None, blinders=None):
    """One far node as verify_acdc takes it: the credential, its registry evidence, and the
    disclosures that read its blinded state (@2esspycr) — the issuance's own unless ``chain``
    has grown past it, when the caller passes what covers the new head."""
    if chain is None:
        return issuance.acdc, issuance.chain, getattr(issuance, "blinder", None) or None
    return issuance.acdc, chain, blinders


def _saidified_edge(edge):
    """Keep hand-built edge fixtures honest while testing later graph refusals."""
    from keri.core.mapping import Compactor

    derived = Compactor(mad=edge, makify=True, kind=Kinds.json)
    derived.compact()
    filled = dict(edge)
    for name, value in edge.items():
        if isinstance(value, dict) and "d" in value:
            filled[name] = dict(value, d=derived.leaves[f".{name}"].said)
    filled["d"] = derived.said
    return filled


class Sedi:
    """Utah root -> Sue (agency), Sue -> Guy (Core), Sue -> Guy (Residence), as Sam shapes them.

    Every credential sits in a registry of its own, its state blinded, so any one of them can be
    revoked.
    """

    @classmethod
    async def issue(cls, box):
        self = cls()
        self.box = box
        self.schema = box.learn_schema(raw=SCHEMA_RAW)
        self.agency_schema = box.learn_schema(raw=AGENCY_RAW)
        self.utah = await box.mint(**NONE)
        self.sue = await box.mint(**NONE)
        self.guy = await box.mint(**NONE)
        self.gal = await box.mint(**NONE)
        self.agent = await self.utah.issue(schema=self.agency_schema, attributes=AGENCY,
                                           issuee=self.sue.aid)
        self.core = await self.issue_core(self.guy.aid)
        self.residence = await self.issue_residence(self.guy.aid, self.core)
        return self

    async def issue_core(self, issuee, agent=None, op="I2I"):
        agent = agent or self.agent
        return await self.sue.issue(
            schema=self.schema, attributes=ATTRS, issuee=issuee,
            edge={"utahAgent": {"n": _said(agent), "s": self.agency_schema, "o": op}})

    async def issue_residence(self, issuee, core, op=("E1E", "NI2I")):
        return await self.sue.issue(
            schema=self.schema, attributes=ATTRS, issuee=issuee,
            edge={"coreIdentity": {"n": _said(core), "s": self.schema, "o": list(op)}})


def _revoked(issuer, issuance, revocation):
    """A far node after its revocation: the grown chain, with what its issuer discloses now."""
    return _pair(issuance, revocation.chain, issuing.disclosures(issuer, issuance.said))


@pytest.fixture
async def sedi(box):
    return await Sedi.issue(box)


# --- Sam's credentials verify with their far nodes presented ---


async def test_sams_core_verifies_with_its_utah_agent_presented(box, sedi):
    verdict = await box.verify_acdc(acdc=sedi.core.acdc, tel=sedi.core.chain, recency=60,
                                    blinders=sedi.core.blinder,
                                    far=[_pair(sedi.agent)])

    assert verdict.said == _said(sedi.core)
    assert verdict.state == "issued"
    assert verdict.walked == (_said(sedi.agent),)
    assert verdict.unwalked_edges is None, "a walked chain is not an unwalked one"
    assert [observation.aid for observation in verdict.observed] == [sedi.sue.aid,
                                                                      sedi.utah.aid]


async def test_sams_residence_verifies_with_core_and_utah_agent_presented(box, sedi):
    """The chain is walked to its end: Residence rests on Core, and Core on the agency
    credential. Presentation order is the presenter's and does not matter."""
    verdict = await box.verify_acdc(acdc=sedi.residence.acdc, tel=sedi.residence.chain,
                                    recency=60, far=[_pair(sedi.agent), _pair(sedi.core)],
                                    blinders=sedi.residence.blinder)

    assert verdict.walked == (_said(sedi.core), _said(sedi.agent))
    assert verdict.state == "issued"
    assert [observation.aid for observation in verdict.observed] == [sedi.sue.aid,
                                                                      sedi.utah.aid]


async def test_a_credential_with_no_edges_walks_nothing(box, sedi):
    verdict = await box.verify_acdc(acdc=sedi.agent.acdc, tel=sedi.agent.chain, recency=60,
                                    blinders=sedi.agent.blinder,
                                    far=[])
    assert verdict.walked == () and verdict.unwalked_edges is None


async def test_omitting_far_keeps_the_unwalked_behaviour(box, sedi, raises_code):
    """@7glgxqpp is untouched: without `far`, an I2I edge still refuses rather than being
    walked, and a caller who never passes far nodes sees exactly what it saw before."""
    with raises_code(errors.EDGE_BEARING):
        await box.verify_acdc(acdc=sedi.core.acdc, tel=sedi.core.chain, recency=60,
                              blinders=sedi.core.blinder)
    verdict = await box.verify_acdc(acdc=sedi.agent.acdc, tel=sedi.agent.chain, recency=60,
                                    blinders=sedi.agent.blinder)
    assert verdict.walked is None, "None, not (): nothing was walked, not an empty walk"


# --- and refuse when a far node is missing, revoked, issued to someone else, or fails ---


async def test_a_withheld_far_node_refuses_by_name(box, sedi, raises_code):
    with raises_code(errors.FAR_NODE_MISSING) as caught:
        await box.verify_acdc(acdc=sedi.residence.acdc, tel=sedi.residence.chain,
                              recency=60, far=[], blinders=sedi.residence.blinder)
    assert _said(sedi.core) in caught.value.detail
    assert caught.value.retryable is False, "the same call cannot succeed; a fuller one can"


async def test_a_far_node_withheld_one_level_down_refuses_by_name(box, sedi, raises_code):
    with raises_code(errors.FAR_NODE_MISSING) as caught:
        await box.verify_acdc(acdc=sedi.residence.acdc, tel=sedi.residence.chain,
                              recency=60, far=[_pair(sedi.core)],
                              blinders=sedi.residence.blinder)
    assert _said(sedi.agent) in caught.value.detail


async def test_withholding_core_is_missing_rather_than_the_agent_being_unneeded(
        box, sedi, raises_code):
    """With Core withheld the agency credential is reached by nothing, but the remedy that
    matters is presenting Core, so that is the refusal."""
    with raises_code(errors.FAR_NODE_MISSING):
        await box.verify_acdc(acdc=sedi.residence.acdc, tel=sedi.residence.chain,
                              recency=60, far=[_pair(sedi.agent)],
                              blinders=sedi.residence.blinder)


async def test_a_revoked_core_refuses_the_residence_resting_on_it(box, sedi, raises_code):
    revocation = await sedi.sue.revoke(said=sedi.core.said)
    with raises_code(errors.FAR_NODE_REVOKED) as caught:
        await box.verify_acdc(acdc=sedi.residence.acdc, tel=sedi.residence.chain,
                              recency=60, blinders=sedi.residence.blinder,
                              far=[_revoked(sedi.sue, sedi.core, revocation), _pair(sedi.agent)])
    assert _said(sedi.core) in caught.value.detail
    assert sedi.core.regid in caught.value.detail


async def test_a_revoked_utah_agent_refuses_core(box, sedi, raises_code):
    revocation = await sedi.utah.revoke(said=sedi.agent.said)
    with raises_code(errors.FAR_NODE_REVOKED):
        await box.verify_acdc(acdc=sedi.core.acdc, tel=sedi.core.chain, recency=60,
                              blinders=sedi.core.blinder,
                              far=[_revoked(sedi.utah, sedi.agent, revocation)])


async def test_gals_residence_cannot_rest_on_guys_core(box, sedi, raises_code):
    """E1E: the Residence and the Core it names must have the same issuee."""
    stolen = await sedi.issue_residence(sedi.gal.aid, sedi.core)
    with raises_code(errors.EDGE_UNSATISFIED) as caught:
        await box.verify_acdc(acdc=stolen.acdc, tel=stolen.chain, recency=60,
                              far=[_pair(sedi.core), _pair(sedi.agent)],
                              blinders=stolen.blinder)
    assert "E1E" in caught.value.detail


async def test_a_utah_agent_credential_issued_to_someone_else_does_not_authorize_sue(
        box, sedi, raises_code):
    """I2I: Core's issuer must be the agency credential's issuee."""
    pats = await sedi.utah.issue(schema=sedi.agency_schema, attributes=AGENCY,
                                 issuee=sedi.gal.aid)
    core = await sedi.issue_core(sedi.guy.aid, agent=pats)
    with raises_code(errors.EDGE_UNSATISFIED) as caught:
        await box.verify_acdc(acdc=core.acdc, tel=core.chain, recency=60, far=[_pair(pats)],
                              blinders=core.blinder)
    assert "I2I" in caught.value.detail


async def test_a_pin_the_far_node_does_not_satisfy_refuses(box, sedi, raises_code):
    """The edge pins the Core schema, and the agency credential is not a Core."""
    wrong = await sedi.sue.issue(
        schema=sedi.schema, attributes=ATTRS, issuee=sedi.guy.aid,
        edge={"coreIdentity": {"n": _said(sedi.agent), "s": sedi.schema, "o": "NI2I"}})
    with raises_code(errors.EDGE_UNSATISFIED):
        await box.verify_acdc(acdc=wrong.acdc, tel=wrong.chain, recency=60,
                              far=[_pair(sedi.agent)], blinders=wrong.blinder)


async def test_a_pin_naming_a_schema_heti_does_not_hold_refuses_by_name(
        box, sedi, raises_code):
    pinned = await sedi.sue.issue(
        schema=sedi.schema, attributes=ATTRS, issuee=sedi.guy.aid,
        edge={"link": {"n": _said(sedi.agent), "s": E, "o": "NI2I"}})
    with raises_code(errors.UNKNOWN_SCHEMA):
        await box.verify_acdc(acdc=pinned.acdc, tel=pinned.chain, recency=60,
                              far=[_pair(sedi.agent)], blinders=pinned.blinder)


async def test_an_operator_heti_cannot_evaluate_refuses_by_name(box, sedi, raises_code):
    odd = await sedi.sue.issue(
        schema=sedi.schema, attributes=ATTRS, issuee=sedi.guy.aid,
        edge={"link": {"n": _said(sedi.agent), "o": "XYZ"}})
    with raises_code(errors.EDGE_UNDECIDABLE) as caught:
        await box.verify_acdc(acdc=odd.acdc, tel=odd.chain, recency=60,
                              far=[_pair(sedi.agent)], blinders=odd.blinder)
    assert "XYZ" in caught.value.detail


async def _hand_issued(sedi, issuer, acdc_for):
    """A near node heti's own issue verb will not build, in a registry of its own: ``acdc_for``
    builds the credential naming the registry, and the blinded update commits to it."""
    rip = await issuing.raw_registry(issuer)
    acdc = acdc_for(rip.said)
    bup, blinder = await _manual_issue(issuer, rip, acdc)
    return acdc, GENUS + rip.raw + bup.raw, blinder


async def test_a_malformed_edge_section_refuses_by_name(box, sedi, raises_code):
    """A reserved member holding an edge-shaped map is the shape the adversarial panel found
    for the unwalked path; the walked path refuses it too, as malformed."""
    acdc, tel, blinder = await _hand_issued(sedi, sedi.sue, lambda regid: messaging.acdcmap(
        israid=sedi.sue.aid, regid=regid, schema=sedi.schema, attribute=dict(ATTRS),
        edge=_saidified_edge({"d": "", "u": {"d": "", "n": _said(sedi.agent), "o": "I2I"}})))
    with raises_code(errors.EDGE_MALFORMED):
        await box.verify_acdc(acdc=GENUS + acdc.raw, tel=tel, recency=60,
                              far=[_pair(sedi.agent)], blinders=blinder)

    # An operator that is neither a token nor a list is found by the fork's evaluator rather
    # than by the walk that finds the far nodes, and refuses the same way.
    acdc, tel, blinder = await _hand_issued(sedi, sedi.sue, lambda regid: messaging.acdcmap(
        israid=sedi.sue.aid, regid=regid, schema=sedi.schema, attribute=dict(ATTRS),
        edge=_saidified_edge({"d": "", "link": {"n": _said(sedi.agent), "o": 7}})))
    with raises_code(errors.EDGE_MALFORMED):
        await box.verify_acdc(acdc=GENUS + acdc.raw, tel=tel, recency=60,
                              far=[_pair(sedi.agent)], blinders=blinder)


# --- the operators Sam does not use, end to end ---


async def test_not_is_satisfied_by_a_revoked_far_node_and_refused_by_a_standing_one(
        box, sedi, raises_code):
    """An emancipation-shaped credential: it holds only while the credential it names does
    NOT stand."""
    freed = await sedi.sue.issue(
        schema=sedi.schema, attributes=ATTRS, issuee=sedi.guy.aid,
        edge={"former": {"n": _said(sedi.agent), "o": ["NOT", "NI2I"]}})
    with raises_code(errors.EDGE_UNSATISFIED):
        await box.verify_acdc(acdc=freed.acdc, tel=freed.chain, recency=60,
                              far=[_pair(sedi.agent)], blinders=freed.blinder)
    revocation = await sedi.utah.revoke(said=sedi.agent.said)
    verdict = await box.verify_acdc(acdc=freed.acdc, tel=freed.chain, recency=60,
                                    blinders=freed.blinder,
                                    far=[_revoked(sedi.utah, sedi.agent, revocation)])
    assert verdict.walked == (_said(sedi.agent),)


async def test_di2i_consults_the_delegation_heti_holds(box, sedi, raises_code):
    """Sue is the agency credential's issuee, so DI2I holds for her; Guy is neither Sue nor
    delegated from her, which heti learns from his own key state."""
    held = await sedi.sue.issue(
        schema=sedi.schema, attributes=ATTRS, issuee=sedi.guy.aid,
        edge={"link": {"n": _said(sedi.agent), "o": "DI2I"}})
    verdict = await box.verify_acdc(acdc=held.acdc, tel=held.chain, recency=60,
                                    far=[_pair(sedi.agent)], blinders=held.blinder)
    assert verdict.walked == (_said(sedi.agent),)

    stranger = await sedi.guy.issue(
        schema=sedi.schema, attributes=ATTRS, issuee=sedi.gal.aid,
        edge={"link": {"n": _said(sedi.agent), "o": "DI2I"}})
    with raises_code(errors.EDGE_UNSATISFIED):
        await box.verify_acdc(acdc=stranger.acdc, tel=stranger.chain, recency=60,
                              far=[_pair(sedi.agent)], blinders=stranger.blinder)


async def _approved(delegator, delegate):
    """The delegator seals the delegate's inception and the delegate takes that up. Both live in
    one lockbox here, where ``approve`` finds nothing awaiting approval, because keripy already
    accepted the locally owned inception; the seal it would write is written directly."""
    await delegator.anchor(seals=({"i": delegate.aid, "s": "0", "d": delegate.aid},))
    await delegate.accept(approval=delegator.kel())
    assert delegate.approved
    return delegate


async def test_di2i_holds_for_a_delegate_its_delegator_approved(box, sedi):
    """DI2I's delegation arm, end to end (@9l888c39): Pat is delegated by Sue, the agency
    credential's issuee, and Sue sealed Pat's inception, so a credential Pat issues stands on
    Sue's agency. So does one issued by Pat's own approved delegate, at any depth."""
    pat = await _approved(sedi.sue, await box.mint(delegator=sedi.sue.aid, **NONE))
    eve = await _approved(pat, await box.mint(delegator=pat.aid, **NONE))
    for issuer in (pat, eve):
        near = await issuer.issue(
            schema=sedi.schema, attributes=ATTRS, issuee=sedi.guy.aid,
            edge={"link": {"n": _said(sedi.agent), "o": "DI2I"}})
        verdict = await box.verify_acdc(acdc=near.acdc, tel=near.chain, recency=60,
                                        far=[_pair(sedi.agent)], blinders=near.blinder)
        assert verdict.walked == (_said(sedi.agent),)


async def test_di2i_reads_the_delegators_seal_not_the_delegates_claim(box, sedi, raises_code,
                                                                      monkeypatch):
    """Pat's inception names Sue as delegator and Sue never sealed it. keripy accepts Pat's own
    inception locally anyway, so ``delpre`` says Sue; only Sue's anchor says she agreed, and
    without it DI2I waits on that anchor rather than holding (@9l888c39). heti's issue verb
    refuses an unapproved facet (Y10), so the credential is forged past that guard: what a
    verifier is handed is bytes, from anybody."""
    pat = await box.mint(delegator=sedi.sue.aid, **NONE)
    assert box._hab(pat.aid).kever.delpre == sedi.sue.aid and not pat.approved
    monkeypatch.setattr(type(pat), "_demand_approved", lambda self: None)
    near = await pat.issue(
        schema=sedi.schema, attributes=ATTRS, issuee=sedi.guy.aid,
        edge={"link": {"n": _said(sedi.agent), "o": "DI2I"}})
    monkeypatch.undo()
    with raises_code(errors.DELEGATION_PENDING):
        await box.verify_acdc(acdc=near.acdc, tel=near.chain, recency=60,
                              far=[_pair(sedi.agent)], blinders=near.blinder)


def test_a_pending_delegation_beside_an_unsupported_operator_is_not_retryable(sedi,
                                                                             raises_code):
    """Under AND, a DI2I awaiting its delegator's seal and an operator nobody evaluates are an
    unknown no arrival settles, so the refusal must not say a retry could help (heti#72 hostile
    pass)."""
    from keri.acdc import chaining, edging

    from heti.anchored.produce import verifying

    pending = chaining.unknown("awaiting the seal", retryable=True,
                               cause=edging.DelegationPending("EPat", "ESue"))
    unsupported = chaining.unknown("XYZ is not an operator", retryable=False)
    serder = serdering.SerderACDC(raw=_acdc_raw(sedi.core))
    with raises_code(errors.EDGE_UNDECIDABLE):
        verifying._judged(serder, chaining.reduceAnd([pending, unsupported]))
    with raises_code(errors.DELEGATION_PENDING):
        verifying._judged(serder, chaining.reduceAnd([pending]))


async def test_or_is_carried_by_the_member_that_stands(box, sedi):
    """An Edge-group heti's issue verb does not build, so the fork's builder makes it: under
    OR, a revoked member does not refuse a group another member carries."""
    second = await sedi.utah.issue(schema=sedi.agency_schema, attributes=AGENCY,
                                   issuee=sedi.sue.aid)
    revocation = await sedi.utah.revoke(said=sedi.agent.said)
    acdc, tel, blinder = await _either(sedi, _said(sedi.agent), _said(second))
    verdict = await box.verify_acdc(acdc=acdc, tel=tel, recency=60, blinders=blinder,
                                    far=[_revoked(sedi.utah, sedi.agent, revocation),
                                         _pair(second)])
    assert set(verdict.walked) == {_said(sedi.agent), _said(second)}


# --- a far node verifies outright, as a credential in its own right ---


async def test_a_direct_far_node_is_accepted_when_its_issuer_seals_it(box, sedi, raises_code):
    """A registry-less far node, presented with no TEL, stands on its issuer's direct seal —
    and without one refuses as unanchored, the same as it would presented alone."""
    direct = messaging.acdcmap(israid=sedi.utah.aid, schema=sedi.agency_schema,
                               attribute=dict(AGENCY, i=sedi.sue.aid))
    core = await sedi.issue_core(sedi.guy.aid, agent=direct.said)
    with raises_code(errors.UNANCHORED):
        await box.verify_acdc(acdc=core.acdc, tel=core.chain, recency=60,
                              far=[(GENUS + direct.raw, None)], blinders=core.blinder)
    await sedi.utah.anchor(seals=({"d": direct.said},))
    verdict = await box.verify_acdc(acdc=core.acdc, tel=core.chain, recency=60,
                                    far=[(GENUS + direct.raw, None)], blinders=core.blinder)
    assert verdict.walked == (direct.said,)


async def test_a_far_node_with_both_a_seal_and_a_registry_is_a_conflict(
        box, sedi, raises_code):
    await sedi.utah.anchor(seals=({"d": _said(sedi.agent)},))
    with raises_code(errors.DIRECT_REGISTRY_CONFLICT):
        await box.verify_acdc(acdc=sedi.core.acdc, tel=sedi.core.chain, recency=60,
                              far=[_pair(sedi.agent)], blinders=sedi.core.blinder)


async def test_far_node_registry_evidence_for_another_credential_is_refused(
        box, sedi, raises_code):
    """The agency credential presented with Core's genuine registry evidence and Core's own
    disclosure: the fork refuses the binding, and heti names it exactly as it would for the
    near credential."""
    with raises_code(errors.MISBOUND):
        await box.verify_acdc(acdc=sedi.core.acdc, tel=sedi.core.chain, recency=60,
                              far=[_pair(sedi.agent, sedi.core.chain, sedi.core.blinder)],
                              blinders=sedi.core.blinder)


async def test_far_node_registry_evidence_that_does_not_verify_is_refused(
        box, sedi, raises_code):
    with raises_code(errors.MALFORMED_REGISTRY):
        await box.verify_acdc(acdc=sedi.core.acdc, tel=sedi.core.chain, recency=60,
                              blinders=sedi.core.blinder,
                              far=[_pair(sedi.agent, b"garbage")])


async def test_a_far_node_that_is_not_an_acdc_or_misfits_is_refused(box, sedi, raises_code):
    with raises_code(errors.NOT_AN_ACDC):
        await box.verify_acdc(acdc=sedi.core.acdc, tel=sedi.core.chain, recency=60,
                              blinders=sedi.core.blinder,
                              far=[(b"not an acdc", None)])
    misfit = messaging.acdcmap(israid=sedi.utah.aid, schema=sedi.agency_schema,
                               attribute={"agency": 7})
    with raises_code(errors.MISFIT_ACDC):
        await box.verify_acdc(acdc=sedi.core.acdc, tel=sedi.core.chain, recency=60,
                              blinders=sedi.core.blinder,
                              far=[(GENUS + misfit.raw, None)])


# --- what the far argument must be ---


async def test_far_nodes_no_edge_reaches_or_presented_twice_are_refused(
        box, sedi, raises_code):
    with raises_code(errors.FAR_NODE_UNNEEDED) as caught:
        await box.verify_acdc(acdc=sedi.core.acdc, tel=sedi.core.chain, recency=60,
                              blinders=sedi.core.blinder,
                              far=[_pair(sedi.agent), _pair(sedi.residence)])
    assert _said(sedi.residence) in caught.value.detail
    with raises_code(errors.FAR_NODE_UNNEEDED):
        await box.verify_acdc(acdc=sedi.core.acdc, tel=sedi.core.chain, recency=60,
                              blinders=sedi.core.blinder,
                              far=[_pair(sedi.agent), _pair(sedi.agent)])


async def test_more_far_nodes_than_the_bound_are_refused_before_anything_is_read(
        box, sedi, raises_code):
    from heti.anchored.produce import verifying

    flood = [(b"never parsed", None)] * (verifying.FAR_LIMIT + 1)
    with raises_code(errors.TOO_MANY_FAR_NODES):
        await box.verify_acdc(acdc=sedi.core.acdc, tel=sedi.core.chain, recency=60,
                              blinders=sedi.core.blinder,
                              far=flood)


async def test_an_oversized_far_node_is_refused_before_anything_is_read(box, sedi, raises_code):
    from heti.anchored.produce import verifying

    cases = ((b"x" * (verifying.FAR_BYTES_LIMIT + 1), None, verifying.FAR_BYTES_LIMIT),
             (b"never parsed", b"x" * (verifying.TEL_BYTES_LIMIT + 1),
              verifying.TEL_BYTES_LIMIT))
    for raw, evidence, limit in cases:
        with raises_code(errors.FAR_NODE_OVERSIZE) as caught:
            await box.verify_acdc(acdc=sedi.core.acdc, tel=sedi.core.chain, recency=60,
                                  blinders=sedi.core.blinder,
                                  far=[_pair(sedi.agent), (raw, evidence)])
        assert str(limit) in caught.value.detail


async def test_far_registry_evidence_takes_the_near_registry_bound(box, sedi, raises_code):
    """Tick 44qa: a far credential's registry evidence is a whole registry chain, like the near
    one's, so a far node from a busy registry is not refused at the credential's 256 KiB."""
    from heti.anchored.produce import verifying

    busy = b"x" * (verifying.FAR_BYTES_LIMIT + 1)
    with raises_code(errors.NOT_AN_ACDC):
        await box.verify_acdc(acdc=sedi.core.acdc, tel=sedi.core.chain, recency=60,
                              blinders=sedi.core.blinder,
                              far=[(b"never parsed", busy)])
    exact = b"x" * verifying.TEL_BYTES_LIMIT
    with raises_code(errors.NOT_AN_ACDC):
        await box.verify_acdc(acdc=sedi.core.acdc, tel=sedi.core.chain, recency=60,
                              blinders=sedi.core.blinder,
                              far=[(b"never parsed", exact)])


async def test_a_far_node_at_the_byte_bound_is_not_refused_for_its_size(box, sedi, raises_code):
    from heti.anchored.produce import verifying

    exact = b"x" * verifying.FAR_BYTES_LIMIT
    with raises_code(errors.NOT_AN_ACDC):
        await box.verify_acdc(acdc=sedi.core.acdc, tel=sedi.core.chain, recency=60,
                              blinders=sedi.core.blinder,
                              far=[(exact, None)])


async def test_far_is_a_sequence_of_byte_pairs_or_triples(box, sedi):
    """Each far node is ``(acdc, tel)`` or ``(acdc, tel, blinders)``, nothing longer."""
    for wrong in (b"bytes", [b"bytes"], [(b"a",)], [("text", None)], [(b"a", "text")],
                  {(b"a", None)}, [(b"a", None, None, None)]):
        with pytest.raises(TypeError):
            await box.verify_acdc(acdc=sedi.core.acdc, tel=sedi.core.chain, recency=60,
                                  blinders=sedi.core.blinder,
                                  far=wrong)


# --- a second party gathers every far issuer's KEL itself ---


async def test_a_second_party_gathers_the_far_issuers_kel_within_recency(
        box, verifier, pool, raises_code):
    """The Utah root's key history is gathered like Sue's, under the same recency bound;
    a verifier that has no way to reach it refuses by the gather's own name."""
    utah, witnesses = await _issuing_party(box, pool)
    sue, _ = await _issuing_party(box, pool)
    agency_schema = box.learn_schema(raw=AGENCY_RAW)
    schema = box.learn_schema(raw=SCHEMA_RAW)
    agent = await utah.issue(schema=agency_schema, attributes=AGENCY, issuee=sue.aid,
                             timeout=8.0)
    core = await sue.issue(
        schema=schema, attributes=ATTRS, issuee=E, timeout=8.0,
        edge={"utahAgent": {"n": _said(agent), "s": agency_schema, "o": "I2I"}})

    verifier.learn_schema(raw=AGENCY_RAW)
    verifier.learn_schema(raw=SCHEMA_RAW)
    await verifier.add_other(oobi=_witness_oobi(pool, sue.aid, witnesses[0]))
    with raises_code(errors.MISSING_KEL):
        await verifier.verify_acdc(acdc=core.acdc, tel=core.chain, recency=60,
                                   far=[_pair(agent)], blinders=core.blinder)

    await verifier.add_other(oobi=_witness_oobi(pool, utah.aid, witnesses[0]))
    verdict = await verifier.verify_acdc(acdc=core.acdc, tel=core.chain, recency=60,
                                         far=[_pair(agent)], blinders=core.blinder)
    assert [observation.aid for observation in verdict.observed] == [sue.aid, utah.aid]


# --- the guardianship and ward-authorization shape (the demo's Tier C) ---


async def test_a_ward_presentation_verifies_over_the_whole_authorization_graph(
        box, sedi, raises_code):
    """keripy tests/acdc/test_ward_authz_presentation.py, issued for real: the State
    recognizes Bob as a citizen and as Cara's guardian (E1E between them), Cara's citizen
    credential declares the encumbrance (NI2I to the guardianship), Bob authorizes Cara
    (I2I authority to the guardianship, E1E subject to her citizen credential), and Cara
    presents through a bespoke origin (I2I to the authorization). Then the guardianship is
    revoked and the same presentation refuses."""
    state, bob, cara = sedi.utah, sedi.sue, sedi.guy
    social = sedi.gal.aid
    schema = sedi.schema

    async def issued(issuer, issuee, edge=None):
        return await issuer.issue(schema=schema, attributes=ATTRS, issuee=issuee, edge=edge)

    bob_citizen = await issued(state, bob.aid)
    guardian = await issued(
        state, bob.aid, {"citizen": {"n": _said(bob_citizen), "s": schema, "o": "E1E"}})
    cara_citizen = await issued(
        state, cara.aid, {"guardian": {"n": _said(guardian), "s": schema, "o": "NI2I"}})
    authz = await issued(
        bob, cara.aid, {"authority": {"n": _said(guardian), "s": schema, "o": "I2I"},
                        "subject": {"n": _said(cara_citizen), "s": schema, "o": "E1E"}})
    presentation = await issued(
        cara, social, {"authz": {"n": _said(authz), "s": schema, "o": "I2I"}})

    graph = [_pair(authz), _pair(guardian), _pair(cara_citizen), _pair(bob_citizen)]
    verdict = await box.verify_acdc(acdc=presentation.acdc, tel=presentation.chain,
                                    recency=60, far=graph, blinders=presentation.blinder)
    assert set(verdict.walked) == {_said(authz), _said(guardian), _said(cara_citizen),
                                   _said(bob_citizen)}

    revocation = await state.revoke(said=guardian.said)
    graph[1] = _revoked(state, guardian, revocation)
    with raises_code(errors.FAR_NODE_REVOKED):
        await box.verify_acdc(acdc=presentation.acdc, tel=presentation.chain, recency=60,
                              far=graph, blinders=presentation.blinder)



# --- a far node whose registry establishes no standing refuses before the lattice ---
#
# Copilot on bakobo/heti#12: the fork answers `unknown` for a verified head that states
# nothing, or states something neither issued nor revoked, and that verdict reached the
# lattice, where an OR whose other member stood carried the group past it. Every presented far
# node must verify outright (@7x58x34w), so these refuse by name before any operator is read.


async def _far_in_state(sedi, state, *, anchored=True):
    """An agency credential in a registry of its own whose blinded head says ``state``: its
    bytes and its registry evidence, as far= takes them."""
    from keri.help import nowIso8601

    rip = await issuing.raw_registry(sedi.utah)
    far = messaging.acdcmap(israid=sedi.utah.aid, regid=rip.said,
                            schema=sedi.agency_schema, attribute=dict(AGENCY, i=sedi.sue.aid))
    if anchored:
        bup, blinder = await _manual_issue(sedi.utah, rip, far, state=state)
    else:
        blinder = Blinder.blind(salt=Salter().qb64, sn=1, acdc=far.said, state=state)
        bup = messaging.blindate(regid=rip.said, prior=rip.said, blid=blinder.said, sn=1,
                                 stamp=nowIso8601())
    return far, (GENUS + far.raw, GENUS + rip.raw + bup.raw, blinder)


async def _either(sedi, first, second):
    """Sue -> Guy, resting on either of two agency credentials (an OR group), as bytes: the
    credential, its registry evidence and the disclosure that reads it."""
    acdc, tel, blinder = await _hand_issued(sedi, sedi.sue, lambda regid: messaging.acdcmap(
        israid=sedi.sue.aid, regid=regid, schema=sedi.schema,
        attribute=dict(ATTRS, i=sedi.guy.aid),
        edge=_saidified_edge({"d": "", "o": "OR",
                             "first": {"n": first, "o": "I2I"},
                             "second": {"n": second, "o": "I2I"}})))
    return GENUS + acdc.raw, tel, blinder


@pytest.mark.parametrize("state", ["suspended", ""])
async def test_a_far_node_whose_registry_establishes_no_standing_refuses_even_under_or(
        box, sedi, raises_code, state):
    far, pair = await _far_in_state(sedi, state)
    acdc, tel, blinder = await _either(sedi, far.said, _said(sedi.agent))
    with raises_code(errors.FAR_NODE_INDETERMINATE) as caught:
        await box.verify_acdc(acdc=acdc, tel=tel, recency=60, blinders=blinder,
                              far=[pair, _pair(sedi.agent)])
    assert far.said in caught.value.detail
    assert caught.value.retryable is False

    lone = await sedi.issue_core(sedi.guy.aid, agent=far.said)
    with raises_code(errors.FAR_NODE_INDETERMINATE):
        await box.verify_acdc(acdc=lone.acdc, tel=lone.chain, recency=60, far=[pair],
                              blinders=lone.blinder)


async def test_a_far_registry_update_not_yet_anchored_refuses_retryably_even_under_or(
        box, sedi, raises_code):
    far, pair = await _far_in_state(sedi, "issued", anchored=False)
    acdc, tel, blinder = await _either(sedi, far.said, _said(sedi.agent))
    with raises_code(errors.UNANCHORED) as caught:
        await box.verify_acdc(acdc=acdc, tel=tel, recency=60, blinders=blinder,
                              far=[pair, _pair(sedi.agent)])
    assert far.said in caught.value.detail
    assert caught.value.retryable is True


# --- a schema pin judges a far node's fields, whatever kind carried them (@2ce9tr0y) ---


@pytest.mark.parametrize("kind", ["CBOR", "MGPK"])
async def test_a_pin_is_satisfied_by_a_far_node_in_a_non_json_kind(box, sedi, raises_code, kind):
    """Schemer.verify reads JSON only, so a pin handed a CBOR or MGPK far node's wire bytes
    failed as undecodable. The pin is judged on the fields the SAID committed to."""
    rip = await issuing.raw_registry(sedi.utah)
    far = messaging.acdcmap(israid=sedi.utah.aid, regid=rip.said, schema=sedi.agency_schema,
                            attribute=dict(AGENCY, i=sedi.sue.aid), kind=kind)
    bup, blinder = await _manual_issue(sedi.utah, rip, far)
    pair = (GENUS + far.raw, GENUS + rip.raw + bup.raw, blinder)

    core = await sedi.issue_core(sedi.guy.aid, agent=far.said)  # pins the agency schema
    verdict = await box.verify_acdc(acdc=core.acdc, tel=core.chain, recency=60, far=[pair],
                                    blinders=core.blinder)
    assert verdict.walked == (far.said,)

    # A pin the fields really do not satisfy still refuses, now for the right reason.
    wrong = await sedi.sue.issue(
        schema=sedi.schema, attributes=ATTRS, issuee=sedi.guy.aid,
        edge={"link": {"n": far.said, "s": sedi.schema, "o": "NI2I"}})
    with raises_code(errors.EDGE_UNSATISFIED) as caught:
        await box.verify_acdc(acdc=wrong.acdc, tel=wrong.chain, recency=60, far=[pair],
                              blinders=wrong.blinder)
    assert "utf-8" not in caught.value.detail


@pytest.mark.parametrize("kind", ["CBOR", "MGPK"])
async def test_an_inline_schema_pin_accepts_a_non_json_far_node(box, sedi, kind):
    rip = await issuing.raw_registry(sedi.utah)
    far = messaging.acdcmap(israid=sedi.utah.aid, regid=rip.said, schema=sedi.agency_schema,
                            attribute=dict(AGENCY, i=sedi.sue.aid), kind=kind)
    bup, blinder = await _manual_issue(sedi.utah, rip, far)
    pair = (GENUS + far.raw, GENUS + rip.raw + bup.raw, blinder)
    core = await sedi.sue.issue(
        schema=sedi.schema, attributes=ATTRS, issuee=sedi.guy.aid,
        edge={"utahAgent": {"n": far.said, "s": sedi.box._schema(sedi.agency_schema).sed,
                            "o": "I2I"}})

    verdict = await box.verify_acdc(acdc=core.acdc, tel=core.chain, recency=60, far=[pair],
                                    blinders=core.blinder)
    assert verdict.walked == (far.said,)
