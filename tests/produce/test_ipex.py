"""IPEX grant, admit and spurn (plan group `I`, tick `4a22`, `this.i` @8ht325vx, @8sgnrd8g).

Two disciplines shape every row. Admitting IS verifying: `admit` runs the same registry judgment
and gathering as `verify_acdc` — through the T4 wrap, never beside it — and then the check that
path cannot make: the grant's signature against the **current** key state of its sender, gathered
under the same recency. The pinned keripy `Exchanger` verifies an exn against whatever
establishment event the signer *names* (peer/exchanging.py:107-108), which admits keys the issuee
has rotated away — the superseded-key window recorded upstream as upstream-ledger `5lnt`; heti closes it
by ignoring the named event entirely (I3). And heti carries no transport: every artifact below is
genus-pinned bytes the test itself conveys, the delegation ceremony's shape with credentials in
the envelope.

One wire-shape note, and the property it protects (@9su7b26h, @2ezf0mns). heti's grant is the
fork's grant shape — `a.o` naming the origin as a one-item list, one nested substream per artifact
— widened by exactly one field: `a.tel`, the registry chain's SAIDs in order, one nested substream
each. Upstream #1643 made the fork's own `ipexing.grant` refuse anything but ACDC nodes as
artifacts, so heti builds the same message from the parts that builder is made of. `a.tel` is not
decoration. `_sign` covers the exn body and nothing else, and #1643's closed-DAG walk binds node
nests through their edge SAIDs but never sees a chain event, so a chain conveyed without `a.tel`
would ride with an unsigned tail an intermediary can truncate. heti therefore still **requires**
`a.tel` and matches every nest against it (I9), and a stock-shaped grant carrying no chain refuses
by name. `I11` pins what that costs: a stock `IpexHandler.verify` refuses what heti emits.
"""

import asyncio
import dataclasses

import pytest
from bakobo.errors import BakoboError
from keri import Vrsn_2_0
from keri.acdc import ipexing
from keri.acdc.messaging import acdcagg, acdcmap
from keri.core import Noncer, Parser, exchange, messagize, serdering
from keri.core import scheming
from keri.core.mapping import Aggor
from keri.kering import Kinds

from heti.anchored import produce
from heti.anchored.produce import errors, ipex

from .test_registries import ATTRS, GENUS, SCHEMA_RAW, _acdc_raw, _events, _witnessed, pool
from .test_verify_acdc import _aggregate_schema, _ael, _manual_issue
from .test_verify_chain import AGENCY, Sedi, _pair
from . import issuing
from .witnesses import Pool

NONE = dict(witnesses=(), toad=0)


@pytest.fixture
def box(home, passcode, recovery):
    with produce.Lockbox.create(path=home, passcode=passcode, timeout=8.0, recovery=recovery) as opened:
        yield opened


@pytest.fixture
async def issuer(box):
    return await box.mint(**NONE)


@pytest.fixture
async def holder(box):
    return await box.mint(**NONE)


@pytest.fixture
async def verifier(box):
    return await box.mint(**NONE)


@pytest.fixture
def schema(box):
    return box.learn_schema(raw=SCHEMA_RAW)


@pytest.fixture
def direct_schema(box):
    """The suite's schema closed for direct issuance: its top level forbids rd (@8k0xerwm)."""
    return box.learn_schema(raw=issuing.direct(SCHEMA_RAW))


@pytest.fixture
async def issuance(box, issuer, holder, schema):
    """A credential targeted at the holder: the presenter-binding rows all start here."""
    return await issuer.issue(schema=schema, attributes=ATTRS, issuee=holder.aid)


def _said(issuance) -> str:
    return serdering.SerderACDC(raw=_acdc_raw(issuance)).said


def _parsed(wire: bytes):
    """One parsed message out of a conveyed stream, with its nests and signature groups."""
    body = wire[len(GENUS):] if wire.startswith(GENUS) else wire
    doms = Parser(version=Vrsn_2_0).parse(ims=bytearray(body), framed=True, processive=False)
    assert doms is not None and len(doms) == 1
    return doms[0]


@pytest.mark.asyncio
async def test_direct_issue_grant_admit_and_regrant(box, issuer, holder, verifier):
    schema = box.learn_schema(raw=scheming.Schemer(sed={
        "$id": "", "type": "object", "additionalProperties": False,
        "properties": {name: {} for name in ("v", "t", "d", "i", "s", "a")},
        "required": ["v", "t", "d", "i", "s", "a"],
    }).raw)
    direct = await issuer.issue_direct(schema=schema, attributes=ATTRS, issuee=holder.aid)
    assert direct.said == serdering.SerderACDC(raw=_acdc_raw(direct)).said
    assert "rd" not in serdering.SerderACDC(raw=_acdc_raw(direct)).sad
    assert direct.chain is None
    assert direct.kel.startswith(GENUS)
    assert issuer.credentials(role="issued")[0].tel is None
    wire = issuer.grant(issuance=direct, recipient=holder.aid)
    assert "tel" not in _parsed(wire).serder.sad["a"]
    held = await holder.admit(grant=wire, recency=60)
    assert held.verdict.state == "anchored"
    assert held.tel is None
    assert holder.credentials(role="held")[0].tel is None
    second = holder.grant(acdc=held.acdc, tel=held.tel, recipient=verifier.aid)
    assert (await verifier.admit(grant=second, recency=60)).verdict.said == direct.said


async def test_grant_refuses_direct_credential_with_a_tel_before_signing(
        issuer, holder, direct_schema, issuance, monkeypatch):
    direct = await issuer.issue_direct(schema=direct_schema, attributes=ATTRS)

    def must_not_sign(**kwargs):
        raise AssertionError("a direct credential with a TEL reached the signer")

    monkeypatch.setattr(ipexing, "_sign", must_not_sign)
    with pytest.raises(TypeError, match="direct credential.*without a tel"):
        issuer.grant(acdc=direct.acdc, tel=issuance.chain, recipient=holder.aid)


@pytest.mark.asyncio
async def test_direct_issue_refuses_a_schema_that_admits_rd_before_sealing(box, issuer, schema,
                                                                          raises_code):
    """heti will not issue directly what its own verifier refuses: under a schema whose top level
    admits rd, the credential could have named a registry (@8k0xerwm, kcs 92zkyy59)."""
    before = box._hab(issuer.aid).kever.sner.num
    with raises_code(errors.DIRECT_REGISTRY_ADMITTED) as caught:
        await issuer.issue_direct(schema=schema, attributes=ATTRS)
    assert schema in str(caught.value)
    assert box._hab(issuer.aid).kever.sner.num == before
    assert issuer.credentials(role="issued") == ()


@pytest.mark.asyncio
async def test_direct_issue_under_an_open_schema_when_the_caller_loosens_the_rule(
        box, issuer, schema):
    """``strict_direct=False`` issues as ACDC v1.0 allows, under a schema that admits rd, and the
    credential verifies under the same loosened rule (@8k0xerwm, Q-VKDE)."""
    direct = await issuer.issue_direct(schema=schema, attributes=ATTRS, strict_direct=False)
    verdict = await box.verify_acdc(acdc=direct.acdc, recency=60, strict_direct=False)
    assert verdict.said == direct.said and verdict.state == "anchored"


@pytest.mark.asyncio
async def test_direct_issue_takes_strict_direct_as_a_bool_only(box, issuer, direct_schema):
    before = box._hab(issuer.aid).kever.sner.num
    with pytest.raises(TypeError, match="strict_direct must be a bool"):
        await issuer.issue_direct(schema=direct_schema, attributes=ATTRS, strict_direct="no")
    assert box._hab(issuer.aid).kever.sner.num == before


@pytest.mark.asyncio
async def test_direct_issue_refuses_schema_mismatch_before_sealing(
        box, issuer, direct_schema, raises_code):
    before = box._hab(issuer.aid).kever.sner.num
    with raises_code(errors.SCHEMA_MISMATCH):
        await issuer.issue_direct(schema=direct_schema, attributes={"name": 42})
    assert box._hab(issuer.aid).kever.sner.num == before
    assert issuer.credentials(role="issued") == ()


@pytest.mark.asyncio
async def test_direct_grant_refuses_unsealed_credential(box, issuer, holder, direct_schema,
                                                        raises_code):
    acdc = acdcmap(israid=issuer.aid, schema=direct_schema, attribute=ATTRS)
    wire = issuer.grant(acdc=GENUS + acdc.raw, tel=None, recipient=holder.aid)
    with raises_code(errors.UNANCHORED):
        await holder.admit(grant=wire, recency=60)


@pytest.mark.asyncio
async def test_direct_issue_checks_inputs_before_sealing(box, issuer, direct_schema):
    before = box._hab(issuer.aid).kever.sner.num
    for options in (
        {"attributes": None},
        {"attributes": ATTRS, "compact_rules": "yes"},
        {"attributes": ATTRS, "nonce": True},
        {"attributes": ATTRS, "edge": {}},
    ):
        with pytest.raises(TypeError):
            await issuer.issue_direct(schema=direct_schema, **options)
    assert box._hab(issuer.aid).kever.sner.num == before


@pytest.mark.asyncio
async def test_direct_issue_stops_after_settling_prior_act(
        box, issuer, direct_schema, monkeypatch, raises_code):
    async def settled(_timeout):
        return True

    monkeypatch.setattr(issuer, "_settle_prior", settled)
    with raises_code(errors.PRIOR_SETTLED):
        await issuer.issue_direct(schema=direct_schema, attributes=ATTRS)
    assert issuer.credentials(role="issued") == ()


@pytest.mark.asyncio
async def test_direct_issue_pending_witness_keeps_and_resumes_same_credential(box, pool,
                                                                             raises_code):
    issuer, witnesses = await _witnessed(box, pool)
    schema = box.learn_schema(raw=issuing.direct(scheming.Schemer(sed={
        "$id": "", "type": "object", "properties": {
            "u": {"type": "string"},
            "a": {"type": "object", "properties": {
                "name": {"type": "string"}, "u": {"type": "string"}},
                  "required": ["name"]},
        }, "required": ["a"],
    }).raw))
    pool.set(witnesses[1], "drop")
    with raises_code(errors.PENDING_WITNESS):
        await issuer.issue_direct(schema=schema, attributes=ATTRS, timeout=4.0)
    written = box._hab(issuer.aid).kever.sner.num
    kept = issuer.credentials(role="issued")
    assert len(kept) == 1 and kept[0].tel is None
    assert box._hab(issuer.aid).kever.serder.sad["a"] == [{"d": kept[0].said}]

    pool.set(witnesses[1], "pass")
    resumed = await issuer.issue_direct(schema=schema, attributes=ATTRS, timeout=8.0)
    assert resumed.said == kept[0].said and resumed.acdc == kept[0].acdc
    assert resumed.nonced == ("u", "a.u")
    assert box._hab(issuer.aid).kever.sner.num == written
    assert (await box.verify_acdc(acdc=resumed.acdc, tel=None, recency=60)).said == resumed.said


@pytest.mark.asyncio
async def test_direct_issue_retry_refuses_changed_content(
        box, issuer, direct_schema, monkeypatch, raises_code):
    direct = await issuer.issue_direct(schema=direct_schema, attributes=ATTRS)
    before = box._hab(issuer.aid).kever.sner.num

    async def settled(_timeout):
        return True

    monkeypatch.setattr(issuer, "_settle_prior", settled)
    with raises_code(errors.PRIOR_SETTLED):
        await issuer.issue_direct(schema=direct_schema, attributes={"name": "Else"})
    assert box._hab(issuer.aid).kever.sner.num == before
    assert issuer.credentials(role="issued")[0].said == direct.said


@pytest.mark.asyncio
async def test_direct_issue_does_not_keep_when_anchor_writes_nothing(
        box, issuer, monkeypatch, raises_code, direct_schema):
    async def blocked(*, seals, timeout):
        raise errors.TRAIT_FORBIDS(aid=issuer.aid, trait="EO")

    monkeypatch.setattr(issuer, "anchor", blocked)
    with raises_code(errors.TRAIT_FORBIDS):
        await issuer.issue_direct(schema=direct_schema, attributes=ATTRS)
    assert issuer.credentials(role="issued") == ()


@pytest.mark.asyncio
async def test_direct_issue_refuses_success_without_a_seal(
        box, issuer, direct_schema, monkeypatch, raises_code):
    async def no_op(*, seals, timeout):
        return issuer.key_state

    monkeypatch.setattr(issuer, "anchor", no_op)
    with raises_code(errors.UNANCHORED):
        await issuer.issue_direct(schema=direct_schema, attributes=ATTRS)
    assert issuer.credentials(role="issued") == ()


@pytest.mark.asyncio
async def test_direct_issue_keeps_its_seal_when_another_anchor_advances_the_kel(
        box, issuer, direct_schema, monkeypatch):
    """Another anchor can advance the same KEL between the issue's anchor and its return.

    Once a witness await, which was the window; witnessed anchors now coalesce and an unwitnessed
    one has no await at all, so the interleaving is made directly: the issue's anchor returns only
    after a second anchor has been written on top of it.
    """
    original = issuer._anchor
    calls = 0

    async def then_another(seals, timeout):
        nonlocal calls
        calls += 1
        sn = await original(seals, timeout)
        if calls == 1:
            await original(({"nd": Noncer().qb64},), None)
        return sn

    monkeypatch.setattr(issuer, "_anchor", then_another)
    issued = await issuer.issue_direct(schema=direct_schema, attributes=ATTRS)
    assert box._hab(issuer.aid).kever.serder.sad["a"] != [{"d": issued.said}], "nothing advanced"
    assert issuer.credentials(role="issued")[0].said == issued.said
    assert any(event.get("a") == [{"d": issued.said}]
               for event in (serdering.SerderKERI(raw=bytes(message)).sad
                             for message in box._hby.db.clonePreIter(pre=issuer.aid)))


@pytest.mark.asyncio
async def test_direct_grant_refuses_null_tel_field(box, issuer, holder, direct_schema, raises_code):
    direct = await issuer.issue_direct(schema=direct_schema, attributes=ATTRS)
    wire = _crafted(box._hab(issuer.aid), recipient=holder.aid,
                    attrs={"m": "", "o": [direct.said], "tel": None},
                    artifacts=[_acdc_raw(direct)])
    with raises_code(errors.MALFORMED_GRANT):
        await holder.admit(grant=wire, recency=60)


def _crafted(hab, *, recipient, attrs, artifacts=()):
    """A grant-shaped exn assembled directly with the fork's machinery, for adversarial shapes."""
    exn = exchange(sender=hab.pre, receiver=recipient, route="/ipex/grant", attributes=attrs,
                   pvrsn=Vrsn_2_0, gvrsn=Vrsn_2_0, kind=hab.kever.serder.kind)
    nests = [ipexing._normalizeNestedStream(raw) for raw in artifacts]
    return GENUS + bytes(ipexing._sign(hab=hab, serder=exn, nests=nests or None))


# --- I1: issuer grants, issuee admits, and the admit verifies end to end ---


async def test_a_core_grant_carries_and_verifies_its_far_evidence(box):
    """The far node is blinded like every registry heti issues, so it travels with its own
    disclosure in ``a.far`` (@2esspycr), and the holder regrants from what admit handed back."""
    sedi = await Sedi.issue(box)
    pair = _pair(sedi.agent)
    wire = sedi.sue.grant(issuance=sedi.core, recipient=sedi.guy.aid, far=[pair])
    dom = _parsed(wire)
    far_said = serdering.SerderACDC(raw=_acdc_raw(sedi.agent)).said
    far_chain = [serdering.SerderACDC(raw=event).said for event in _events(pair[1])]
    assert dom.serder.ked["a"]["far"] == [{"acdc": far_said, "tel": far_chain,
                                           "blinders": [sedi.agent.blinder]}]
    assert [nest.serder.said for nest in dom.nests][-1 - len(far_chain):] == [far_said] + far_chain

    admitted = await sedi.guy.admit(grant=wire, recency=60)
    assert admitted.verdict.walked == (far_said,)
    assert admitted.far == ((pair[0], pair[1], sedi.agent.blinder.encode()),)
    regranted = sedi.guy.grant(acdc=admitted.acdc, tel=admitted.tel,
                               far=admitted.far, recipient=sedi.gal.aid)
    presented = await sedi.gal.admit(grant=regranted, recency=60)
    assert presented.verdict.walked == (far_said,)


async def test_a_blinded_far_node_without_its_disclosure_is_refused_on_admit(box, raises_code):
    """A grant whose far node carries no disclosure, from a granter holding no salt for it,
    leaves the recipient nothing to read the far registry's state with, so admit refuses."""
    sedi = await Sedi.issue(box)
    wire = sedi.sue.grant(issuance=sedi.core, recipient=sedi.guy.aid,
                          far=[_pair(sedi.agent)[:2]])
    assert "blinders" not in _parsed(wire).serder.ked["a"]["far"][0]
    with raises_code(errors.MISSING_BLINDER):
        await sedi.guy.admit(grant=wire, recency=60)


async def test_far_nests_are_bound_before_receipt_or_gather(box, raises_code):
    sedi = await Sedi.issue(box)
    wire = sedi.sue.grant(issuance=sedi.core, recipient=sedi.guy.aid,
                          far=[_pair(sedi.agent)])
    dom = _parsed(wire)
    nests = [ipexing._normalizeNestedStream(bytes(nest.serder.raw)) for nest in dom.nests]
    variants = (nests[:-1], nests[:-2] + [nests[-1], nests[-2]], nests + nests[-1:])
    for variant in variants:
        tampered = GENUS + bytes(messagize(serder=dom.serder, tsgs=dom.tsgs,
                                          nests=variant, framed=False, gvrsn=Vrsn_2_0))
        with raises_code(errors.MALFORMED_GRANT):
            await sedi.guy.admit(grant=tampered, recency=60)
    assert sedi.guy.credentials(role="held") == ()


async def test_a_direct_far_credential_rides_without_a_tel(box):
    sedi = await Sedi.issue(box)
    direct = acdcmap(israid=sedi.utah.aid, schema=sedi.direct_agency_schema,
                     attribute=dict(AGENCY, i=sedi.sue.aid))
    await sedi.utah.anchor(seals=({"d": direct.said},))
    core = await sedi.issue_core(sedi.guy.aid, agent=direct.said)
    pair = (GENUS + direct.raw, None)
    wire = sedi.sue.grant(issuance=core, recipient=sedi.guy.aid, far=[pair])
    assert _parsed(wire).serder.ked["a"]["far"] == [{"acdc": direct.said, "tel": None}]
    admitted = await sedi.guy.admit(grant=wire, recency=60)
    assert admitted.verdict.walked == (direct.said,)
    assert admitted.far == ((*pair, None),)


async def test_grant_refuses_far_credential_without_its_required_tel_before_signing(
        box, monkeypatch):
    sedi = await Sedi.issue(box)

    def must_not_sign(**kwargs):
        raise AssertionError("a registered far credential without a TEL reached the signer")

    monkeypatch.setattr(ipexing, "_sign", must_not_sign)
    with pytest.raises(TypeError, match="registered far credential.*tel"):
        sedi.sue.grant(issuance=sedi.core, recipient=sedi.guy.aid,
                       far=[(sedi.agent.acdc, None)])


async def test_grant_refuses_direct_far_credential_with_a_tel_before_signing(
        box, monkeypatch):
    sedi = await Sedi.issue(box)
    direct = await sedi.utah.issue_direct(schema=sedi.direct_agency_schema,
                                          attributes=dict(AGENCY, i=sedi.sue.aid))

    def must_not_sign(**kwargs):
        raise AssertionError("a direct far credential with a TEL reached the signer")

    monkeypatch.setattr(ipexing, "_sign", must_not_sign)
    with pytest.raises(TypeError, match="direct far credential.*without a tel"):
        sedi.sue.grant(issuance=sedi.core, recipient=sedi.guy.aid,
                       far=[(direct.acdc, sedi.agent.chain)])


async def test_malformed_far_manifest_refuses_before_gather(box, issuance, issuer, holder,
                                                             raises_code):
    said = _said(issuance)
    chain = [serdering.SerderACDC(raw=raw).said for raw in _events(issuance.chain)]
    for far in ("bad", [{}], [{"acdc": said, "tel": []}]):
        wire = _crafted(box._hab(issuer.aid), recipient=holder.aid,
                        attrs={"o": [said], "tel": chain, "far": far})
        with raises_code(errors.MALFORMED_GRANT):
            await holder.admit(grant=wire, recency=60)
    oversized_manifest = _crafted(
        box._hab(issuer.aid), recipient=holder.aid,
        attrs={"o": [said], "tel": chain,
               "far": [{"acdc": said, "tel": None}] * 17})
    with raises_code(errors.TOO_MANY_FAR_NODES):
        await holder.admit(grant=oversized_manifest, recency=60)


async def test_an_explicit_empty_far_manifest_is_a_complete_empty_walk(
        issuer, holder, issuance):
    wire = issuer.grant(issuance=issuance, recipient=holder.aid, far=[])
    assert _parsed(wire).serder.ked["a"]["far"] == []
    admitted = await holder.admit(grant=wire, recency=60)
    assert admitted.verdict.walked == ()
    assert admitted.far == ()


async def test_far_grant_inputs_are_bounded_before_parsing(box, raises_code):
    sedi = await Sedi.issue(box)
    with raises_code(errors.TOO_MANY_FAR_NODES):
        sedi.sue.grant(issuance=sedi.core, recipient=sedi.guy.aid,
                        far=[(b"bad", None)] * 17)
    with raises_code(errors.FAR_NODE_OVERSIZE):
        sedi.sue.grant(issuance=sedi.core, recipient=sedi.guy.aid,
                        far=[(b"x" * (256 * 1024 + 1), None)])
    with pytest.raises(TypeError, match="far must be"):
        sedi.sue.grant(issuance=sedi.core, recipient=sedi.guy.aid, far="bad")
    with raises_code(errors.GRANT_OVERSIZE):
        await sedi.guy.admit(grant=b"x" * (32 * 1024 * 1024 + 1), recency=60)


def test_the_grant_ceiling_is_the_largest_answer_a_fetch_door_accepts():
    """Tick 44qa: the envelope is bounded by what heti could actually have received, not by a
    sum of per-part bounds no fetch could deliver."""
    from heti.anchored.consume import witnesses
    from heti.anchored.produce import ipex, lockbox

    assert ipex._GRANT_BYTES_LIMIT == lockbox.FETCH_CAP == witnesses.ANSWER_CAP


async def test_grant_accepts_a_message_past_the_old_nine_mib_ceiling(
        issuer, holder, issuance):
    """Tick 44qa: the ceiling moved from nine MiB, so a message the old bound refused builds and
    admits. It must still fit one KERI message body, which is the next row's bound."""
    wire = issuer.grant(issuance=issuance, recipient=holder.aid, message="x" * (10 * 1024 * 1024))
    assert len(wire) > 9 * 1024 * 1024
    admitted = await holder.admit(grant=wire, recency=60)
    assert admitted.verdict.state == "issued"


async def test_grant_refuses_by_name_an_exchange_body_one_keri_message_cannot_carry(
        issuer, holder, issuance, monkeypatch, raises_code):
    """A v2 version string spends four base64 characters on the size, so one message body tops
    out at 64**4 - 1 bytes. Past that keripy fails with an uncoded ValidationError; heti refuses
    first, by name, and before signing."""
    def must_not_sign(**kwargs):
        raise AssertionError("an oversized body reached the signer")

    monkeypatch.setattr(ipexing, "_sign", must_not_sign)
    with raises_code(errors.GRANT_BODY_OVERSIZE) as caught:
        issuer.grant(issuance=issuance, recipient=holder.aid, message="x" * (64 ** 4))
    assert str(64 ** 4 - 1) in caught.value.detail
    with pytest.raises(TypeError, match=r"^recipient is an AID.*\.\.\.'"):  # no AID (@7hhr06c9)
        issuer.grant(issuance=issuance, recipient="E" * (64 ** 4), message="")


async def test_grant_refuses_an_oversized_utf8_message_before_signing(
        issuer, holder, issuance, monkeypatch, raises_code):
    def must_not_sign(**kwargs):
        raise AssertionError("an oversized message reached the signer")

    monkeypatch.setattr(ipexing, "_sign", must_not_sign)
    for message in ("x" * (32 * 1024 * 1024 + 1),
                    "\U0001f642" * (32 * 1024 * 1024 // 4 + 1)):
        with raises_code(errors.GRANT_OVERSIZE):
            issuer.grant(issuance=issuance, recipient=holder.aid, message=message)


async def test_grant_refuses_the_complete_wire_if_far_evidence_pushes_it_over(
        issuer, holder, issuance, monkeypatch, raises_code):
    """The ceiling is checked again over the signed wire, so attachments that each pass their own
    bound cannot add up past it. Lowered here, since reaching 32 MiB for real takes a busy
    registry's worth of evidence; the comparison is the same one."""
    from heti.anchored.produce import ipex

    base = issuer.grant(issuance=issuance, recipient=holder.aid)
    monkeypatch.setattr(ipex, "_GRANT_BYTES_LIMIT", len(base) + 100)
    with raises_code(errors.GRANT_OVERSIZE):
        issuer.grant(issuance=issuance, recipient=holder.aid,
                     far=[(issuance.acdc, issuance.chain)])


async def test_i1_issuer_grants_and_the_issuee_admits_end_to_end(box, issuer, holder, issuance):
    """I1. Grant and admit are both genus-pinned bytes; the admit verifies end to end —
    registry judgment plus the grant signature — before it signs (@8ht325vx)."""
    wire = issuer.grant(issuance=issuance, recipient=holder.aid, message="here you go")
    assert isinstance(wire, bytes) and wire.startswith(GENUS)

    dom = _parsed(wire)
    assert dom.serder.ked["r"] == "/ipex/grant"
    assert dom.serder.ked["i"] == issuer.aid
    assert dom.serder.ked["ri"] == holder.aid, "the recipient is the exn's own receiver field"
    assert dom.serder.ked["x"], "a flow-opening grant carries a transaction id"
    assert dom.serder.ked["p"] == "", "this grant opens the flow"
    assert dom.serder.ked["a"]["m"] == "here you go"
    assert dom.serder.ked["a"]["o"] == [_said(issuance)], "#1643's single-DAG list"
    assert "acdc" not in dom.serder.ked["a"] and "i" not in dom.serder.ked["a"], \
        "one name per fact: the credential is a.o and the recipient is ri (@9su7b26h)"
    chain = [serdering.SerderACDC(raw=raw).said for raw in _events(issuance.chain)]
    assert dom.serder.ked["a"]["tel"] == chain
    assert [nest.serder.said for nest in dom.nests] == [_said(issuance)] + chain
    assert dom.tsgs and dom.tsgs[0][0].qb64 == issuer.aid

    result = await holder.admit(grant=wire, recency=60, message="thanks")

    assert dataclasses.is_dataclass(result) and result.__dataclass_params__.frozen
    assert result.verdict.state == "issued"
    assert result.verdict.said == _said(issuance)
    assert result.verdict.binding == "mutual"
    assert result.presenter == issuer.aid, "the issuer conveyed it, proven against current keys"
    assert result.acdc == issuance.acdc, "the holder walks away holding the credential"
    assert result.tel == issuance.chain

    admitted = _parsed(result.admit)
    assert result.admit.startswith(GENUS)
    assert admitted.serder.ked["r"] == "/ipex/admit"
    assert admitted.serder.ked["p"] == dom.serder.said, "the receipt chains to this grant"
    assert admitted.serder.ked["ri"] == issuer.aid
    assert admitted.serder.ked["a"]["m"] == "thanks"
    assert admitted.tsgs and admitted.tsgs[0][0].qb64 == holder.aid

    observation, = result.verdict.observed
    assert observation.aid == issuer.aid, "the sender is the issuer, so one KEL answers both"


# --- I2, I3: presenter-binding against the current key state of a.i ---


async def test_i2_the_holder_regrants_and_presenter_binding_holds_against_current_keys(
        box, issuer, holder, verifier, issuance):
    """I2. The issuee re-grants to a third party; the grant's signature verifies against the
    current key state of `a.i`, and the verdict reports that KEL's own as-of (@8sgnrd8g)."""
    wire = holder.grant(acdc=issuance.acdc, tel=issuance.chain, recipient=verifier.aid,
                        blinders=issuance.blinder)

    result = await verifier.admit(grant=wire, recency=60)

    assert result.verdict.state == "issued"
    assert result.presenter == holder.aid
    assert [observation.aid for observation in result.verdict.observed] == \
        [issuer.aid, holder.aid], "the issuee's KEL is consulted alongside the issuer's"
    assert result.verdict.observed[1].age == 0.0


async def test_i3_a_grant_signed_before_rotation_is_refused_against_current_keys(
        box, issuer, holder, verifier, issuance, raises_code):
    """I3. The holder rotates, then presents the grant signed with the old keys: refused by
    name — the superseded-key window (upstream-ledger `5lnt`) closed. keripy's Exchanger verifies
    against the establishment event the signer *names*, which would have passed this."""
    wire = holder.grant(acdc=issuance.acdc, tel=issuance.chain, recipient=verifier.aid,
                        blinders=issuance.blinder)
    first = await verifier.admit(grant=wire, recency=60)
    assert first.presenter == holder.aid, "the same grant was admittable before the rotation"

    await holder.rotate()

    named = _parsed(wire).tsgs[0][1].num
    assert named == 0, "the wire still names the pre-rotation establishment event"
    with raises_code(errors.GRANT_SIG_MISMATCH) as caught:
        await verifier.admit(grant=wire, recency=60)
    assert holder.aid in caught.value.detail
    assert caught.value.retryable is False


# --- I4: a revoked credential refuses, and nothing is signed ---


async def test_i4_a_grant_of_a_revoked_credential_refuses_and_signs_nothing(
        box, issuer, holder, schema, monkeypatch, raises_code):
    """I4. The judgment is verify_acdc's own — revoked is a refusal, never a warning — and it
    lands before any admit exists to sign. The revoked chain is three events, which is the
    length the fork's three-slot grant builder cannot carry (the wire-shape note above)."""
    from heti.anchored.produce import ipex

    issuance = await issuer.issue(schema=schema, attributes=ATTRS, issuee=holder.aid)
    revocation = await issuer.revoke(said=_said(issuance))
    assert len(_events(revocation.chain)) == 3
    wire = issuer.grant(acdc=issuance.acdc, tel=revocation.chain, recipient=holder.aid)

    def unsigned(*args, **kwargs):
        raise AssertionError("nothing may be signed for a refused grant")

    monkeypatch.setattr(ipex, "admit_body", unsigned)
    with raises_code(errors.ACDC_REVOKED):
        await holder.admit(grant=wire, recency=60)


async def test_an_issuance_whose_registry_does_not_show_it_issued_is_not_admitted(
        box, issuer, holder, verifier, schema, monkeypatch, raises_code):
    """Upstream's admit refuses to acknowledge an issuance, the issuer granting to its own
    issuee, unless the registry shows the credential issued. heti builds its admit itself now, so
    it makes that check itself (@2m3mrq04): nothing is signed and nothing is kept. A presentation
    of the same credential is not an issuance, so its state is surfaced as before (@3pszqp)."""
    from heti.anchored.produce import ipex

    rip = await issuing.raw_registry(issuer)
    acdc = acdcmap(israid=issuer.aid, uuid=Noncer().qb64, regid=rip.said, schema=schema,
                   iseaid=holder.aid, attribute=dict(ATTRS))
    bup, blinder = await _manual_issue(issuer, rip, acdc, state="suspended")
    tel = GENUS + rip.raw + bup.raw
    wire = issuer.grant(acdc=GENUS + acdc.raw, tel=tel, recipient=holder.aid,
                        blinders=blinder.qb64)

    with monkeypatch.context() as patched:
        def unsigned(*args, **kwargs):
            raise AssertionError("nothing may be signed for a refused issuance")

        patched.setattr(ipex, "admit_body", unsigned)
        with raises_code(errors.ISSUANCE_NOT_ISSUED) as caught:
            await holder.admit(grant=wire, recency=60)
    assert acdc.said in caught.value.detail and "suspended" in caught.value.detail
    assert holder.credentials(role="held") == ()

    shown = holder.grant(acdc=GENUS + acdc.raw, tel=tel, recipient=verifier.aid,
                         blinders=blinder.qb64)
    assert (await verifier.admit(grant=shown, recency=60)).verdict.state == "suspended"


# --- I5, I6: who may present what ---


async def test_i5_a_stranger_presenting_a_targeted_acdc_is_refused(
        box, issuer, holder, verifier, issuance, raises_code):
    """I5. A targeted credential confers on its issuee; a grant signed by a party that is
    neither the issuee nor the issuer is the substitution presenter case, refused by name."""
    stranger = await box.mint(**NONE)
    wire = stranger.grant(acdc=issuance.acdc, tel=issuance.chain, recipient=verifier.aid,
                        blinders=issuance.blinder)

    with raises_code(errors.STRANGER_PRESENTER) as caught:
        await verifier.admit(grant=wire, recency=60)
    assert stranger.aid in caught.value.detail
    assert holder.aid in caught.value.detail, "the refusal names who could have presented"


async def test_i6_an_untargeted_grant_admits_with_no_presenter_claim(
        box, issuer, holder, schema):
    """I6. An untargeted ACDC is an affidavit: it binds to no presenter, and the result says
    so by its shape — `presenter` is None and the verdict carries no presenter field at all
    (@8wgrc4ld through the ceremony). The bare, unpinned wire is accepted too, because the
    presenter chooses the wire form."""
    issuance = await issuer.issue(schema=schema, attributes=ATTRS)
    assert "i" not in serdering.SerderACDC(raw=_acdc_raw(issuance)).sad["a"]
    wire = issuer.grant(issuance=issuance, recipient=holder.aid)

    result = await holder.admit(grant=wire[len(GENUS):], recency=60)

    assert result.presenter is None
    fields = {field.name for field in dataclasses.fields(result.verdict)}
    assert not any("presenter" in name or "issuee" in name for name in fields)
    assert [observation.aid for observation in result.verdict.observed] == [issuer.aid]
    assert _parsed(result.admit).serder.ked["r"] == "/ipex/admit"


# --- I12: the same three rows over an aggregate, whose issuee is not in the `a` section ---


@pytest.fixture
def aggregate_schema(box):
    return box.learn_schema(raw=_aggregate_schema())


async def _aggregate_issuance(box, facet, schema, *, elements):
    """A registry-issued `acg` built from a caller's aggregate element list.

    Deliberately still hand-built after `OwnFacet.issue` grew an aggregate path (@4trv8p9d),
    because that verb issues an `acm` carrying an `A` section and this covers the `acg` form
    heti verifies and does not mint. Built with keripy's own `acdcagg` + `Aggor` on a registry
    of its own and anchored through the same blinded update `test_verify_acdc` uses for every
    credential the public verb cannot build; `tests/produce/test_aggregates.py` covers the form
    it can. Returns the two artifacts a grant conveys, in the shape it conveys them, and the
    disclosure that reads the blinded state — nobody holds a salt for a hand-built registry, so
    every grant of it conveys the disclosure as ``blinders=``.
    """
    rip = await issuing.raw_registry(facet)
    aggor = Aggor(ael=elements, makify=True, kind=Kinds.json)
    acdc = acdcagg(israid=facet.aid, regid=rip.said, schema=schema,
                   aggregate=aggor.ael, kind=Kinds.json)
    bup, blinder = await _manual_issue(facet, rip, acdc)
    return GENUS + acdc.raw, GENUS + rip.raw + bup.raw, blinder.qb64


async def test_i12_a_stranger_presenting_a_targeted_aggregate_is_refused(
        box, issuer, holder, verifier, aggregate_schema, raises_code):
    """I12. I5's row over an `acg`. An aggregate ACDC has no `a` section at all — `a` and `A`
    are an alternate pair in the fork's field domain (core/serdering.py:501) and `acdcmap`
    refuses both — so its issuee lives in a blinded block inside `A`, which is where the spec
    says to look for it: targeting turns on "the presence of the Issuee field in the Attribute
    or Attribute aggregate sections" (spec-body.md:126), and of the worked example's element 1
    it says "the value of the `i` field is the Issuee of the ACDC" (:930).

    A binding check that reads only `a.i` therefore judges every aggregate untargeted and lets
    a stranger present somebody else's credential. `SerderACDC.iseaid` resolves both forms and
    is what heti asks.
    """
    acdc, tel, blinder = await _aggregate_issuance(box, issuer, aggregate_schema,
                                                   elements=_ael(holder.aid))
    stranger = await box.mint(**NONE)
    wire = stranger.grant(acdc=acdc, tel=tel, recipient=verifier.aid, blinders=blinder)

    with raises_code(errors.STRANGER_PRESENTER) as caught:
        await verifier.admit(grant=wire, recency=60)
    assert stranger.aid in caught.value.detail
    assert holder.aid in caught.value.detail, "the refusal names who could have presented"


async def test_i12_the_issuee_of_an_aggregate_is_bound_as_presenter_and_retains_it(
        box, issuer, holder, aggregate_schema):
    """I12. The other half: reading the issuee correctly is what lets the issuee's own facet
    be bound as presenter and keep what it holds. Retention is for what a facet holds, and
    holding is being the issuee (@368skmjs) — so a blind check costs the holder its own
    credential as surely as it admits a stranger's presentation.
    """
    acdc, tel, blinder = await _aggregate_issuance(box, issuer, aggregate_schema,
                                                   elements=_ael(holder.aid))
    said = serdering.SerderACDC(raw=acdc[len(GENUS):]).said
    wire = issuer.grant(acdc=acdc, tel=tel, recipient=holder.aid, blinders=blinder)

    result = await holder.admit(grant=wire, recency=60, message="thanks")

    assert result.verdict.state == "issued"
    assert result.presenter == issuer.aid, "the issuer conveyed it, and may"
    assert [entry.said for entry in holder.credentials(role="held")] == [said]

    # Nobody holds a salt for this hand-built registry, so the holder re-presents with the
    # disclosures it kept when it admitted — the ones the issuer's grant carried and admit verified.
    (held,) = holder.credentials(role="held")
    regranted = holder.grant(acdc=result.acdc, tel=result.tel, recipient=issuer.aid,
                             blinders=held.blinders)
    presented = await issuer.admit(grant=regranted, recency=60)
    assert presented.presenter == holder.aid, "the issuee presents its own aggregate"


async def test_i12_an_aggregate_naming_no_issuee_is_still_an_affidavit(
        box, issuer, holder, verifier, aggregate_schema):
    """I12. And the reading stays honest in the other direction: an aggregate whose blocks
    name no issuee is untargeted, exactly as an `a` section without `i` is, so any party may
    convey it and `presenter` is None (@8wgrc4ld). Without this row, a fix could satisfy the
    two above by binding every aggregate to somebody.
    """
    unnamed = ["", dict(d="", u=Noncer().qb64, over21=True),
               dict(d="", u=Noncer().qb64, over18=True)]
    acdc, tel, blinder = await _aggregate_issuance(box, issuer, aggregate_schema,
                                                   elements=unnamed)
    stranger = await box.mint(**NONE)
    wire = stranger.grant(acdc=acdc, tel=tel, recipient=verifier.aid, blinders=blinder)

    result = await verifier.admit(grant=wire, recency=60)

    assert result.verdict.state == "issued"
    assert result.presenter is None
    assert verifier.credentials(role="held") == ()



# --- I13: a credential whose issuee position is concealed (@2zj4n54h) ---


def _concealed(acdc: bytes, **section) -> bytes:
    """The same credential with one section replaced by a reduction of it; the SAID is unchanged,
    because a most-compact SAID commits to every reduction of a section at once."""
    full = serdering.SerderACDC(raw=acdc[len(GENUS):])
    reduced = serdering.SerderACDC(sad=dict(full.sad, **section), makify=True)
    assert reduced.said == full.said, "the control: a reduction, not a different credential"
    return GENUS + reduced.raw


def _withheld_issuee(acdc: bytes) -> bytes:
    """An aggregate disclosure that keeps every block but element 1, which travels as its SAID:
    the form sedi-1 case ACDC-0129 presents (tick 5tzo)."""
    full = serdering.SerderACDC(raw=acdc[len(GENUS):])
    aggor = Aggor(ael=[full.sad["A"][0], *full.sad["A"][1:]], kind=Kinds.json)
    shown = [index for index in range(2, len(full.sad["A"]))]
    stripped, _ = aggor.disclose(indices=shown)
    assert isinstance(stripped[1], str) and all(isinstance(b, dict) for b in stripped[2:])
    return _concealed(acdc, A=stripped)


async def test_i13_a_stranger_cannot_present_an_aggregate_whose_issuee_is_withheld(
        box, issuer, holder, verifier, aggregate_schema, monkeypatch, raises_code):
    """I13, tick 5tzo (kcs sedi-1 ACDC-0129). ``iseaid`` reads None for a withheld element 1
    exactly as for an aggregate that names nobody, so a binding that only fires on a readable
    issuee let a stranger present a targeted aggregate by withholding the block that targets it.
    Refused as missing input, which sedi-1 grades incomplete, and nothing is signed for it."""
    acdc, tel, blinder = await _aggregate_issuance(box, issuer, aggregate_schema,
                                                   elements=_ael(holder.aid))
    stranger = await box.mint(**NONE)
    wire = stranger.grant(acdc=_withheld_issuee(acdc), tel=tel, recipient=verifier.aid,
                          blinders=blinder)

    from heti.anchored.produce import ipex

    def unsigned(*args, **kwargs):
        raise AssertionError("nothing may be signed for a refused grant")

    monkeypatch.setattr(ipex, "admit_body", unsigned)
    with raises_code(errors.ISSUEE_UNDISCLOSED) as caught:
        await verifier.admit(grant=wire, recency=60)
    assert caught.value.code.startswith("e.input.missing."), "graded incomplete, never invalid"
    assert not caught.value.retryable, "the same grant can never disclose more than it does"


async def test_i13_even_the_issuee_cannot_present_its_aggregate_with_the_issuee_withheld(
        box, issuer, holder, verifier, aggregate_schema, raises_code):
    """I13. The rule is about what the bytes let a verifier decide, and a sender cannot make a
    withheld block decidable by being the right party: the holder's own grant refuses too."""
    acdc, tel, blinder = await _aggregate_issuance(box, issuer, aggregate_schema,
                                                   elements=_ael(holder.aid))
    wire = holder.grant(acdc=_withheld_issuee(acdc), tel=tel, recipient=verifier.aid,
                        blinders=blinder)

    with raises_code(errors.ISSUEE_UNDISCLOSED):
        await verifier.admit(grant=wire, recency=60)


async def test_i13_a_wholly_compacted_aggregate_section_refuses_the_same_way(
        box, issuer, holder, verifier, raises_code):
    """I13. Compacting the whole ``A`` to its AGID hides element 1 along with everything else.
    The schema admits the compact form, as one written in the spec's ``oneOf`` style does; a
    schema that demands the array refuses it earlier, which no verifier may count on."""
    compactable = box.learn_schema(raw=scheming.Schemer(sed={
        "$id": "", "title": "An aggregate that may travel compact", "type": "object",
        "properties": {"A": {"type": ["array", "string"]},
                       "e": {"type": ["object", "string"]},
                       "r": {"type": ["object", "string"]}},
        "required": ["A"]}).raw)
    acdc, tel, blinder = await _aggregate_issuance(box, issuer, compactable,
                                                   elements=_ael(holder.aid))
    agid = serdering.SerderACDC(raw=acdc[len(GENUS):]).sad["A"][0]
    stranger = await box.mint(**NONE)
    wire = stranger.grant(acdc=_concealed(acdc, A=agid), tel=tel, recipient=verifier.aid,
                          blinders=blinder)

    with raises_code(errors.ISSUEE_UNDISCLOSED):
        await verifier.admit(grant=wire, recency=60)


async def test_i13_a_stranger_cannot_present_a_credential_whose_attributes_are_compacted(
        box, issuer, holder, verifier, raises_code):
    """I13, tick 6m4b (Q-KQ4D). The attribute form of the same hole: heti's own ``disclose``
    compacts ``a`` to its SAID on request, ``iseaid`` then reads None, and the stranger who
    holds the bytes was admitted as though the credential were an affidavit."""
    from .test_compaction import BODY, _raw

    schema = box.learn_schema(raw=_raw())
    issuance = await issuer.issue(schema=schema, attributes=dict(BODY), issuee=holder.aid)
    compacted = produce.disclose(acdc=issuance.acdc, conceal=("a",))
    assert serdering.SerderACDC(raw=compacted[len(GENUS):]).iseaid is None
    stranger = await box.mint(**NONE)
    wire = stranger.grant(acdc=compacted, tel=issuance.chain, recipient=verifier.aid,
                          blinders=issuance.blinder)

    with raises_code(errors.ISSUEE_UNDISCLOSED):
        await verifier.admit(grant=wire, recency=60)


async def test_i13_an_aggregate_naming_nobody_stays_an_affidavit_with_a_block_withheld(
        box, issuer, holder, verifier, aggregate_schema):
    """I13's control. Withholding a block that is not element 1 hides no issuee, so an
    aggregate whose element 1 is disclosed and names nobody is still an affidavit any party may
    convey; without this row the fix could pass by refusing every partial disclosure."""
    unnamed = ["", dict(d="", u=Noncer().qb64, over21=True),
               dict(d="", u=Noncer().qb64, over18=True)]
    acdc, tel, blinder = await _aggregate_issuance(box, issuer, aggregate_schema,
                                                   elements=unnamed)
    full = serdering.SerderACDC(raw=acdc[len(GENUS):])
    stripped, _ = Aggor(ael=full.sad["A"], kind=Kinds.json).disclose(indices=[1])
    stranger = await box.mint(**NONE)
    wire = stranger.grant(acdc=_concealed(acdc, A=stripped), tel=tel, recipient=verifier.aid,
                          blinders=blinder)

    result = await verifier.admit(grant=wire, recency=60)

    assert result.verdict.state == "issued"
    assert result.presenter is None


# --- I7: spurn asserts nothing ---


async def test_i7_spurn_signs_a_refusal_that_asserts_nothing(
        box, issuer, holder, issuance):
    """I7. A spurn is a signed refusal of a received grant and no judgment of it: a grant
    whose substreams do not even match its a section spurns exactly as a sound one does."""
    sound = issuer.grant(issuance=issuance, recipient=holder.aid)
    said, chain = _said(issuance), [
        serdering.SerderACDC(raw=raw).said for raw in _events(issuance.chain)]
    tampered = _crafted(
        box._hab(issuer.aid), recipient=holder.aid,
        attrs=dict(m="", o=[said], tel=chain),
        artifacts=[_acdc_raw(issuance)] + [_events(issuance.chain)[0]] * len(chain))

    for wire, message in ((sound, "no thanks"), (tampered, "not judging, just no")):
        refusal = holder.spurn(grant=wire, message=message)
        assert refusal.startswith(GENUS)
        dom = _parsed(refusal)
        assert dom.serder.ked["r"] == "/ipex/spurn"
        assert dom.serder.ked["p"] == _parsed(wire).serder.said
        assert dom.serder.ked["a"]["m"] == message
        assert dom.tsgs and dom.tsgs[0][0].qb64 == holder.aid


# --- I8: the negotiation verbs are refused by name ---


async def test_i8_negotiation_verbs_are_refused_by_name(
        box, issuer, holder, schema, issuance, raises_code):
    """I8. apply/offer/agree are deferred on tick `3fyx`, and the deferral is a tested
    behavior: a negotiation exn refuses by the leaf that names the verb, in both verbs
    that read a received exchange."""
    hab = box._hab(issuer.aid)
    # Upstream #1629 reshaped these builders: `apply` takes the schema in `attrs` and requires
    # an explicit disclosure plan at modifiers["dp"] (#1561), and `offer`'s credential slot is
    # now `origin`. #1643 made that plan one list per DAG, so the empty plan is `[[]]`. Nothing heti ships calls either — they are here only to mint a well-formed
    # message of a verb heti defers, so the refusal is proved against a real one.
    apply_exn, apply_atc = ipexing.apply(hab=hab, recp=holder.aid, message="please",
                                         modifiers=dict(dp=[[]]),
                                         attrs=dict(s=schema, role="member"))
    # #1643 refuses an offer that opens a flow with an empty plan, so the offer answers the
    # apply and inherits its plan, which is the negotiation's own order anyway. Each verb comes
    # from the prior's receiver, for the same reason the admit above comes from the grant's:
    # the negotiation verbs answer each other.
    offer_exn, offer_atc = ipexing.offer(hab=box._hab(holder.aid), message="offered",
                                         origin=_acdc_raw(issuance), apply=apply_exn)
    agree_exn, agree_atc = ipexing.agree(hab=hab, message="agreed", offer=offer_exn)

    wires = {"apply": bytes(apply_exn.raw) + bytes(apply_atc),
             "offer": bytes(offer_exn.raw) + bytes(offer_atc),
             "agree": bytes(agree_exn.raw) + bytes(agree_atc)}
    for verb, wire in wires.items():
        with raises_code(errors.NEGOTIATION_DEFERRED) as caught:
            await holder.admit(grant=wire, recency=60)
        assert verb in caught.value.detail

    with raises_code(errors.NEGOTIATION_DEFERRED):
        holder.spurn(grant=wires["offer"])


# --- I9: substream integrity, before any gathering ---


async def test_i9_substream_said_mismatch_refuses_before_any_gathering(
        box, issuer, holder, schema, issuance, tmp_path, passcode, raises_code, recovery):
    """I9. A grant whose nested substreams do not match its a section is refused as
    malformed. The admitting lockbox below holds no schema and no contacts, so anything
    past the integrity check would refuse differently — the proof it comes first."""
    rip, bup = _events(issuance.chain)
    other = await issuer.issue(schema=schema, attributes=ATTRS)
    _, alien = _events(other.chain)
    said = _said(issuance)
    chain = [serdering.SerderACDC(raw=raw).said for raw in (rip, bup)]
    wire = _crafted(box._hab(issuer.aid), recipient=holder.aid,
                    attrs=dict(m="", o=[said], tel=chain),
                    artifacts=[_acdc_raw(issuance), rip, alien])

    with produce.Lockbox.create(path=str(tmp_path / "blank"), passcode=passcode, recovery=recovery) as blank:
        admitting = await blank.mint(**NONE)
        with raises_code(errors.MALFORMED_GRANT):
            await admitting.admit(grant=wire, recency=60)


# --- I10: the full loop, three real lockboxes over real witnesses ---


async def test_i10_the_full_loop_over_real_witnesses(tmp_path, passcode, recovery):
    """I10. Issue → grant → admit → re-grant → admit, every artifact conveyed as bytes by
    this test: an issuing lockbox and a holding lockbox behind real witnesses, a verifying
    lockbox that gathers both KELs for itself."""
    pool = await Pool(count=2).start()
    try:
        with produce.Lockbox.create(path=str(tmp_path / "issuing"), passcode=passcode,
                                    timeout=8.0, recovery=recovery) as issuing, \
             produce.Lockbox.create(path=str(tmp_path / "holding"), passcode=passcode,
                                    timeout=8.0, recovery=recovery) as holding, \
             produce.Lockbox.create(path=str(tmp_path / "verifying"), passcode=passcode,
                                    timeout=8.0, recovery=recovery) as verifying:
            issuer_witnesses = tuple([await issuing.learn_witness(oobi=pool.oobi(aid))
                                      for aid in pool.aids])
            issuer = await issuing.mint(witnesses=issuer_witnesses, toad=2)
            holder_witnesses = tuple([await holding.learn_witness(oobi=pool.oobi(aid))
                                      for aid in pool.aids])
            holder = await holding.mint(witnesses=holder_witnesses, toad=2)
            verifier = await verifying.mint(**NONE)

            schema = issuing.learn_schema(raw=SCHEMA_RAW)
            issuance = await issuer.issue(schema=schema, attributes=ATTRS,
                                          issuee=holder.aid, timeout=8.0)

            def witness_oobi(aid, witness):
                return f"{pool.relays[witness].url}oobi/{aid}/witness/{witness}"

            # The issuer's grant seals the registry's salt to the holder's current keys
            # (@0ky6uwqz), so the issuer gathers the holder's KEL before granting.
            await issuing.add_other(oobi=witness_oobi(holder.aid, holder_witnesses[0]))

            holding.learn_schema(raw=SCHEMA_RAW)
            await holding.add_other(oobi=witness_oobi(issuer.aid, issuer_witnesses[0]))
            verifying.learn_schema(raw=SCHEMA_RAW)
            await verifying.add_other(oobi=witness_oobi(issuer.aid, issuer_witnesses[0]))
            await verifying.add_other(oobi=witness_oobi(holder.aid, holder_witnesses[0]))

            granted = issuer.grant(issuance=issuance, recipient=holder.aid)
            received = await holder.admit(grant=granted, recency=60, timeout=8.0)
            assert received.verdict.state == "issued"
            assert received.presenter == issuer.aid

            regranted = holder.grant(acdc=received.acdc, tel=received.tel,
                                     recipient=verifier.aid)
            presented = await verifier.admit(grant=regranted, recency=60, timeout=8.0)
            assert presented.verdict.state == "issued"
            assert presented.verdict.said == _said(issuance)
            assert presented.presenter == holder.aid
            assert [observation.aid for observation in presented.verdict.observed] == \
                [issuer.aid, holder.aid]
            assert all(observation.age == 0.0
                       for observation in presented.verdict.observed), "gathered fresh"

            receipt = _parsed(presented.admit)
            assert receipt.serder.ked["r"] == "/ipex/admit"
            assert receipt.serder.ked["p"] == _parsed(regranted).serder.said
            assert receipt.tsgs and receipt.tsgs[0][0].qb64 == verifier.aid
    finally:
        await pool.stop()


# --- I11: a stock v2 IPEX receiver refuses what heti emits, and on which grounds ---


async def test_i11_a_stock_ipex_handler_refuses_a_heti_grant_on_two_grounds(
        box, issuer, holder, issuance):
    """I11, inverted by @2ezf0mns. @9su7b26h bought stock admit of a heti grant; upstream #1643
    took it back. keripy's `IpexHandler.verify` now refuses a heti grant on two independent
    grounds, and this row pins both so it fails the day either one moves:

    1. the chain nests are registry events, and a #1643 grant carries disclosed ACDC nodes only;
    2. with the chain stripped, the rd-bearing credential still has no blinded-state proof on its
       nest, because heti conveys a blinded registry's disclosures in the signed `a.blinders`
       rather than as attachments on the node (@0ky6uwqz) — and a stock handler with no local
       Regery cannot vet it anyway.
    """
    wire = issuer.grant(issuance=issuance, recipient=holder.aid, message="here you go")
    dom = _parsed(wire)
    assert len(dom.nests) == 1 + len(_events(issuance.chain)) > 1, "more than the origin rides"

    handler = ipexing.IpexHandler(resource="/ipex/grant", hby=box._hby, notifier=None)
    assert handler._validNodeNest(origin=dom.serder.ked["a"]["o"][0], nests=dom.nests) is None, \
        "ground 1: a registry event is not a disclosed ACDC node"
    assert handler.verify(serder=dom.serder, attachments=dom.tsgs, nests=dom.nests) is False

    origin = dom.nests[:1]
    assert handler._validNodeNest(origin=dom.serder.ked["a"]["o"][0], nests=origin) is not None
    node = origin[0]
    assert not node.bsqs and not node.bsss, "ground 2: the disclosures ride in a.blinders, not on the node"
    assert handler.verify(serder=dom.serder, attachments=dom.tsgs, nests=origin) is False


async def test_upstream_closed_the_stock_tail_and_a_heti_grant_still_binds_its_own(
        box, issuer, holder, issuance, raises_code):
    """Why `a.tel` is not decoration, pinned as a measured property of the fork rather than
    asserted in prose (@9su7b26h, @2ezf0mns). Tick `5gic` asked to be told when upstream closed
    the unsigned-tail gap in a stock grant. #1643 closed it by refusing to carry anything but
    ACDC nodes, which its closed-DAG walk binds through edge SAIDs — so the fork's own builder
    now refuses a chain outright, and this half says so.  # ~5gic

    heti still carries the chain, so the other half still matters: re-frame heti's signed body
    with the tail dropped, using keripy's own `messagize` (the function `_sign` itself calls, so
    nothing here is hand-rolled), and heti refuses, because `a.tel` named what was cut.
    """
    hab = box._hab(issuer.aid)
    events = _events(issuance.chain)
    with pytest.raises(ValueError, match="disclosed ACDC nodes"):
        ipexing.grant(hab=hab, recp=holder.aid, message="",
                      origin=_acdc_raw(issuance), artifacts=list(events))

    mine = _parsed(issuer.grant(issuance=issuance, recipient=holder.aid))
    kept = [ipexing._normalizeNodeStream(_acdc_raw(issuance)),
            ipexing._normalizeNestedStream(events[0])]
    truncated = bytes(messagize(serder=mine.serder, tsgs=mine.tsgs, nests=kept, framed=False,
                                gvrsn=Vrsn_2_0))
    short = _parsed(truncated)
    assert short.serder.said == mine.serder.said, "the signed body is untouched"
    assert len(short.nests) == len(kept) < len(mine.nests), "and evidence is simply gone"
    with raises_code(errors.MALFORMED_GRANT) as caught:
        await holder.admit(grant=GENUS + truncated, recency=60)
    assert "named artifacts" in caught.value.detail, "a.tel named what was cut, so heti refuses"


# --- the standing oracle: admit's judgment is the T4 path, not a second one ---


async def test_admit_routes_through_the_t4_verifying_path(
        box, issuer, holder, issuance, monkeypatch, raises_code):
    """What the T4 wrap raises is what admit surfaces: the registry judgment and gathering
    are `verifying.verify` itself, checked structurally as T4 checked vet()."""
    from heti.anchored.produce import verifying

    async def routed(**kwargs):
        raise errors.MISBOUND(cause="routed through the T4 wrap")

    wire = issuer.grant(issuance=issuance, recipient=holder.aid)
    monkeypatch.setattr(verifying, "verify", routed)
    with raises_code(errors.MISBOUND) as caught:
        await holder.admit(grant=wire, recency=60)
    assert "routed through the T4 wrap" in caught.value.detail


# --- what the bytes must read as, and the crafted refusals ---


async def test_a_grant_must_parse_before_anything_else(box, issuer, holder, issuance,
                                                       raises_code):
    """Garbage, a truncated stream, an unsigned exn, a key event, and an admit are each
    refused as not-a-grant: fail closed on the envelope before touching its cargo."""
    wire = issuer.grant(issuance=issuance, recipient=holder.aid)
    unsigned = exchange(sender=issuer.aid, receiver=holder.aid, route="/ipex/grant",
                        attributes=dict(m=""), pvrsn=Vrsn_2_0,
                        gvrsn=Vrsn_2_0, kind=box._hab(issuer.aid).kever.serder.kind)
    # An admit built the way heti builds one, since keripy's builder now refuses a grant its own
    # handler did not accept, and the holder's hab is the one that answers.
    admit_body, _ = ipex.admit_body(box._hab(holder.aid), message="", grant=_parsed(wire).serder)
    admit = ipexing._sign(hab=box._hab(holder.aid), serder=admit_body)

    for wrong in (b"not a grant at all",
                  wire[:len(wire) // 2],
                  GENUS + bytes(unsigned.raw),
                  issuer.kel(),
                  GENUS + bytes(admit)):
        with raises_code(errors.MALFORMED_GRANT):
            await holder.admit(grant=wrong, recency=60)
        with raises_code(errors.MALFORMED_GRANT):
            holder.spurn(grant=wrong)


async def test_a_stock_xip_grant_of_a_direct_credential_is_admitted_in_its_flow(
        box, issuer, holder, direct_schema):
    """Upstream opens an IPEX flow with an exchange inception (xip), and a direct credential
    carries no chain, so a stock grant of one is everything heti needs (@7l4vz4t7). The admit
    names the grant as its flow, which is upstream's recipe for answering a xip (@2m3mrq04)."""
    direct = await issuer.issue_direct(schema=direct_schema, attributes=ATTRS, issuee=holder.aid)
    exn, atc = ipexing.grant(hab=box._hab(issuer.aid), recp=holder.aid, message="",
                             origin=_acdc_raw(direct))
    assert exn.sad["t"] == "xip"
    held = await holder.admit(grant=bytes(exn.raw) + bytes(atc), recency=60)
    assert held.verdict.said == direct.said and held.verdict.state == "anchored"
    admit = _parsed(held.admit).serder
    assert (admit.sad["t"], admit.sad["x"], admit.sad["p"]) == ("exn", exn.said, exn.said)
    assert admit.sad["ri"] == issuer.aid


async def test_an_admit_asked_for_anchored_is_anchored_in_the_admitters_kel(box, issuer, holder):
    """heti builds its admit itself now (@2m3mrq04), so honouring a.ax is heti's job rather than
    keripy's builder's: the admit carries the request forward and the admitter's KEL seals the
    admit in one new event, which is upstream's recipe. The grant is a stand-in because no grant
    heti accepts asks for this; a stock one that does is itself anchored rather than signed."""
    from types import SimpleNamespace

    asking = {"t": "exn", "i": issuer.aid, "x": "", "a": {"m": "", "ax": [True]}}
    grant = SimpleNamespace(said="E" + "G" * 43, sad=asking)
    before = box._hab(holder.aid).kever.sner.num
    admit = _parsed(await ipex._admit_exn(holder, message="", grant=grant)).serder
    assert admit.sad["a"]["ax"] == [True] and admit.sad["p"] == grant.said
    kever = box._hab(holder.aid).kever
    assert kever.sner.num == before + 1
    assert admit.said in str(kever.serder.sad["a"])


async def test_a_fork_shaped_grant_names_the_missing_tel(box, issuer, holder, issuance,
                                                         raises_code):
    """A grant built by the fork's own three-slot builder carries no `tel`, and the refusal
    says so rather than shrugging — the wire-shape note at the top of this file."""
    exn, atc = ipexing.grant(hab=box._hab(issuer.aid), recp=holder.aid, message="",
                             origin=_acdc_raw(issuance))
    with raises_code(errors.MALFORMED_GRANT) as caught:
        await holder.admit(grant=bytes(exn.raw) + bytes(atc), recency=60)
    assert "tel" in caught.value.detail


async def test_crafted_grants_with_broken_a_sections_are_refused(
        box, issuer, holder, issuance, raises_code):
    """The a section is untrusted input: not a mapping, no `o`, an empty tel, a nest count that
    disagrees with it, an `o` naming something other than the zeroth nest, and an `o` that is not
    #1643's one-item list of one SAID (@2ezf0mns) are each refused as malformed. The last is the check a stock receiver makes too — heti runs it as one arm of the
    same loop that covers the whole chain, rather than as a separate rule (@9su7b26h)."""
    hab = box._hab(issuer.aid)
    rip, bup = _events(issuance.chain)
    said = _said(issuance)
    chain = [serdering.SerderACDC(raw=raw).said for raw in (rip, bup)]

    shapes = (
        ("notamapping", [_acdc_raw(issuance)]),
        (dict(m="", tel=chain), [_acdc_raw(issuance), rip, bup]),
        (dict(m="", o=[said], tel=[]), [_acdc_raw(issuance)]),
        (dict(m="", o=[said], tel=chain), [_acdc_raw(issuance), rip]),
        (dict(m="", o=[chain[0]], tel=chain), [_acdc_raw(issuance), rip, bup]),
        # the pre-#1643 bare string, and lists that are not #1643's single-DAG shape
        (dict(m="", o=said, tel=chain), [_acdc_raw(issuance), rip, bup]),
        (dict(m="", o=[], tel=chain), [_acdc_raw(issuance), rip, bup]),
        (dict(m="", o=[said, said], tel=chain), [_acdc_raw(issuance), rip, bup]),
        (dict(m="", o=[42], tel=chain), [_acdc_raw(issuance), rip, bup]),
    )
    for attrs, artifacts in shapes:
        wire = _crafted(hab, recipient=holder.aid, attrs=attrs, artifacts=artifacts)
        with raises_code(errors.MALFORMED_GRANT):
            await holder.admit(grant=wire, recency=60)


async def test_a_grant_whose_sender_never_signed_it_is_refused(
        box, issuer, holder, verifier, issuance, raises_code):
    """A grant claiming the issuer as sender but signed by somebody else carries no indexed
    signature group for its own sender, and is refused as malformed rather than verified
    against the wrong party's keys."""
    said = _said(issuance)
    chain = [serdering.SerderACDC(raw=raw).said for raw in _events(issuance.chain)]
    stranger = await box.mint(**NONE)
    exn = exchange(sender=issuer.aid, receiver=holder.aid, route="/ipex/grant",
                   attributes=dict(m="", o=[said], tel=chain),
                   pvrsn=Vrsn_2_0, gvrsn=Vrsn_2_0,
                   kind=box._hab(issuer.aid).kever.serder.kind)
    nests = [ipexing._normalizeNestedStream(raw)
             for raw in [_acdc_raw(issuance)] + _events(issuance.chain)]
    wire = GENUS + bytes(ipexing._sign(hab=box._hab(stranger.aid), serder=exn, nests=nests))

    with raises_code(errors.MALFORMED_GRANT) as caught:
        await holder.admit(grant=wire, recency=60)
    assert "sign" in caught.value.detail


# --- the programmer errors are TypeErrors, and the lockbox must be open ---


async def test_grant_parameters_are_exclusive_and_typed(box, issuer, holder, issuance):
    """issuance= is the whole conveyance or acdc=/tel= are both given; halves and mixtures
    are the calling programmer's mistake, caught before anything is built."""
    for wrong in (dict(issuance=issuance, acdc=issuance.acdc),
                  dict(issuance=issuance, tel=issuance.chain),
                  dict(),
                  dict(acdc=issuance.acdc),
                  dict(tel=issuance.chain),
                  dict(acdc="not bytes", tel=issuance.chain),
                  dict(acdc=issuance.acdc, tel="not bytes")):
        with pytest.raises(TypeError):
            issuer.grant(recipient=holder.aid, **wrong)
    with pytest.raises(TypeError):
        issuer.grant(issuance=issuance, recipient=42)
    with pytest.raises(TypeError) as caught:
        issuer.grant(issuance=issuance, recipient="")
    assert "empty" in str(caught.value), \
        "a grant names who it is for; the fork raises a bare ValueError, heti says why"
    for garbled in ("E" + "!" * 43, holder.aid + "x", holder.aid[:-1]):
        # @7hhr06c9: Prefixer reads the length its code declares, so the parse is compared back.
        with pytest.raises(TypeError, match="does not parse as one"):
            issuer.grant(issuance=issuance, recipient=garbled)
    with pytest.raises(TypeError):
        issuer.grant(issuance=issuance, recipient=holder.aid, message=42)


async def test_admit_and_spurn_programmer_errors_are_type_errors(box, issuer, holder,
                                                                 issuance):
    wire = issuer.grant(issuance=issuance, recipient=holder.aid)
    with pytest.raises(TypeError):
        await holder.admit(grant="not bytes", recency=60)
    with pytest.raises(TypeError):
        await holder.admit(grant=wire)  # recency is required with no default (@3t2th0fp)
    with pytest.raises(TypeError):
        await holder.admit(grant=wire, recency=0)
    with pytest.raises(TypeError):
        await holder.admit(grant=wire, recency=60, message=42)
    with pytest.raises(TypeError):
        holder.spurn(grant="not bytes")
    with pytest.raises(TypeError):
        holder.spurn(grant=wire, message=42)


async def test_the_verbs_demand_an_open_lockbox(home, passcode, raises_code, recovery):
    box = produce.Lockbox.create(path=home, passcode=passcode, recovery=recovery)
    issuer = await box.mint(**NONE)
    holder = await box.mint(**NONE)
    schema = box.learn_schema(raw=SCHEMA_RAW)
    issuance = await issuer.issue(schema=schema, attributes=ATTRS, issuee=holder.aid)
    wire = issuer.grant(issuance=issuance, recipient=holder.aid)
    box.close()

    with raises_code(errors.LOCKBOX_CLOSED):
        issuer.grant(issuance=issuance, recipient=holder.aid)
    with raises_code(errors.LOCKBOX_CLOSED):
        await holder.admit(grant=wire, recency=60)
    with raises_code(errors.LOCKBOX_CLOSED):
        holder.spurn(grant=wire)


async def test_admit_names_the_grant_it_admitted_from_the_verified_exn(
        box, issuer, holder, verifier, issuance):
    """@2lkvruwz. The grant's SAID, receiver and message come from the serder admit verified,
    so a verifier binding a presentation to its own challenge reads them without re-parsing."""
    wire = holder.grant(acdc=issuance.acdc, tel=issuance.chain, recipient=verifier.aid,
                        message='{"request":"Ereq","nonce":"0Anonce"}',
                        blinders=issuance.blinder)
    dom = _parsed(wire)

    result = await verifier.admit(grant=wire, recency=60)

    assert result.grant_said == dom.serder.said
    assert result.recipient == verifier.aid
    assert result.issuer == issuer.aid and result.issuee == holder.aid
    assert result.message == '{"request":"Ereq","nonce":"0Anonce"}'


async def test_a_grant_addressed_to_someone_else_is_refused_by_name_before_any_gather(
        box, issuer, holder, verifier, issuance, monkeypatch):
    """@2lkvruwz: a relayed grant is refused early and named, not by keripy's late ValueError."""
    from heti.anchored.produce import verifying

    wire = holder.grant(acdc=issuance.acdc, tel=issuance.chain, recipient=issuer.aid,
                        blinders=issuance.blinder)
    gathered = []
    monkeypatch.setattr(verifying, "_observe", lambda *a, **k: gathered.append(a))

    with pytest.raises(BakoboError) as caught:
        await verifier.admit(grant=wire, recency=60)

    assert caught.value.code == errors.GRANT_MISADDRESSED.code
    assert gathered == [], "refused before any KEL was gathered"
    assert issuer.aid in str(caught.value) and verifier.aid in str(caught.value)


@pytest.mark.parametrize("attributes,expected", [
    ({"m": "signed", "o": []}, "signed"), ({"m": "", "o": []}, ""),
    ({"o": []}, None), ({"m": {"nested": 1}, "o": []}, None), ({"m": 7, "o": []}, None)])
def test_a_grant_message_that_is_absent_or_not_text_is_none_never_empty(attributes, expected):
    """Codex on #27: a caller binding an exact message must tell 'none signed' from ''."""
    from heti.anchored.produce import ipex

    assert ipex._signed_message(attributes) == expected


# --- I-prior: a grant answering an Overture batch points at it (@27crntey, Overture 8.1) ---


async def test_a_grant_with_prior_carries_p_exactly_and_still_admits(
        issuer, holder, issuance):
    from .test_exchange import _keripy

    batch = holder.exchange(route="/overture/batch", recipient=issuer.aid,
                            attributes={"version": "1.0"})
    wire = issuer.grant(issuance=issuance, recipient=holder.aid, prior=batch.said)
    assert _parsed(wire).serder.sad["p"] == batch.said
    accepted = _keripy(issuer.kel(), wire)
    assert [sad["p"] for sad in accepted.values()] == [batch.said], \
        "stock keripy verifies the grant's signature over a body carrying p"
    assert (await holder.admit(grant=wire, recency=60)).grant_said == _parsed(wire).serder.said


async def test_a_grant_without_prior_leaves_p_empty_as_before(issuer, holder, issuance):
    assert _parsed(issuer.grant(issuance=issuance, recipient=holder.aid)).serder.sad["p"] == ""


@pytest.mark.parametrize("prior", ["", "not-a-said", 7])
async def test_a_grant_prior_that_is_not_a_said_is_refused_before_signing(
        issuer, holder, issuance, prior, monkeypatch):
    def must_not_sign(**kwargs):
        raise AssertionError("a bad prior reached the signer")

    monkeypatch.setattr(ipexing, "_sign", must_not_sign)
    with pytest.raises(TypeError, match="prior must be"):
        issuer.grant(issuance=issuance, recipient=holder.aid, prior=prior)
