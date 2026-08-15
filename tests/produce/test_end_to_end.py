"""The end-to-end composition proof (plan group `Z`, tick `3qtb` partially, docs/acdc-tdd.md §6).

The whole credential life over a GCD-shaped test schema: three real lockboxes — issuer, holder,
verifier — the first two behind real witnesses, every artifact conveyed as bytes by the test
itself, recency required at every verifying hop. These rows invent no machinery: they compose the
T3 registry verbs, the T4 verify_acdc wrap, and the T5 IPEX ceremony exactly as shipped, and a Z
row that cannot pass that way is a composition defect, not a missing feature.

The schema is a stand-in with the silhouette the real GCD v2 will have after bakobo/schema 25ra:
targeted (an issuee in ``a.i``), rules block required, edges absent, saidified ``$id``, JSON
Schema 2020-12, ``rd`` where v1 had ``ri``, attribute fields shaped like a delegation credential
(authorizations/constraints/duties strings). Tick ~3qtb stays open until the real schema replaces
this one; the rows are written so that swap is a fixture change, not a test change.

One doctrinal note on Z2, so nobody reads it as more than it proves. The revocation reaches the
verifier along the same rails the issuance travelled — issuer to holder to verifier, every byte
test-conveyed — because heti's grant deliberately carries the whole TEL chain (@6kennwp9). What
heti cannot promise is refusal on a chain *withheld*: a revocation nobody conveys is invisible to
a fresh KEL gather, and the spec's answer to that is the relying party's own policy (@3t2th0fp).
"""

import contextlib
import json
from types import SimpleNamespace

import pytest
from keri.core import scheming, serdering

from heti.anchored import produce
from heti.anchored.produce import errors

from .test_ipex import _parsed
from .test_registries import GENUS, _acdc_raw, _events
from .witnesses import Pool

NONE = dict(witnesses=(), toad=0)

ATTRS = {
    "authorizations": "create commitment",
    "constraints": "domains: payments; validUntil: 2027-01-01T00:00:00Z",
    "duties": "observe reconcile.ledger",
}
"""Delegation-shaped attributes: what may be done, within what bounds, owing what back."""

RULES = {
    "d": "",
    "usage": "Not transferable. Delegated authority is bounded by the constraints; "
             "this text is binding on every party that admits the credential.",
}
"""The required rules block. The text *forbids transfer* on purpose: the holder re-grants it
anyway and every hop still admits, which is Z4's proof that the text is surfaced, never read."""


def _gcd_shaped_raw() -> bytes:
    """The GCD v2 silhouette (~3qtb: the real gcd.schema.json replaces this, and only this)."""
    sed = {
        "$id": "",
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "title": "GCD-shaped stand-in",
        "description": "Delegated authority: who may act, under what constraints, owing what "
                       "duties. The same silhouette bakobo/schema's GCD v2 revision (25ra) "
                       "will have: targeted, rules required, edges absent, rd not ri.",
        "type": "object",
        "credentialType": "gcd-credential",
        "required": ["v", "d", "i", "rd", "s", "a", "r"],
        "properties": {
            "v": {"description": "Version string", "type": "string"},
            "t": {"description": "Message type", "type": "string"},
            "d": {"description": "SAID of the credential", "type": "string"},
            "i": {"description": "AID of the issuer (the delegator)", "type": "string"},
            "rd": {"description": "SAID of the issuer's registry inception", "type": "string"},
            "s": {"description": "SAID of this schema", "type": "string"},
            "a": {
                "oneOf": [
                    {"description": "SAID of attributes block", "type": "string"},
                    {
                        "description": "Attributes block",
                        "type": "object",
                        "required": ["i", "authorizations", "constraints", "duties"],
                        "properties": {
                            "d": {"description": "SAID of attributes block",
                                  "type": "string"},
                            "i": {"description": "AID of the delegate (the issuee)",
                                  "type": "string"},
                            "dt": {"description": "Issuance datetime", "type": "string",
                                   "format": "date-time"},
                            "authorizations": {"description": "What the delegate may do",
                                               "type": "string"},
                            "constraints": {"description": "The bounds on doing it",
                                            "type": "string"},
                            "duties": {"description": "What the delegate owes back",
                                       "type": "string"},
                        },
                    },
                ],
            },
            "r": {
                "oneOf": [
                    {"description": "SAID of rules block", "type": "string"},
                    {
                        "description": "Rules block",
                        "type": "object",
                        "required": ["d", "usage"],
                        "properties": {
                            "d": {"description": "SAID of rules block", "type": "string"},
                            "usage": {"description": "The binding legal text",
                                      "type": "string"},
                        },
                        "additionalProperties": False,
                    },
                ],
            },
        },
        "additionalProperties": True,
    }
    return scheming.Schemer(sed=sed).raw


GCD_SHAPED_RAW = _gcd_shaped_raw()


def _said(issuance) -> str:
    return serdering.SerderACDC(raw=_acdc_raw(issuance)).said


@pytest.fixture
async def life(tmp_path, passcode):
    """The whole life, run once per row on the shipped verbs and nothing else.

    An issuing and a holding lockbox behind real witnesses, a verifying lockbox that gathers
    both KELs for itself; the issuer mints a facet and a registry, learns the GCD-shaped
    schema, and issues to the holder; grant→admit to the holder; the holder re-grants; the
    verifier admits under recency. Every artifact between parties is bytes this fixture
    conveys. The rows assert on the journey and continue it — revoking (Z2), reopening (Z3),
    reading the verdicts' rules (Z4).
    """
    pool = await Pool(count=2).start()
    try:
        with contextlib.ExitStack() as stack:
            issuing = stack.enter_context(produce.Lockbox.create(
                path=str(tmp_path / "issuing"), passcode=passcode, timeout=8.0))
            holding = stack.enter_context(produce.Lockbox.create(
                path=str(tmp_path / "holding"), passcode=passcode, timeout=8.0))
            verifying = stack.enter_context(produce.Lockbox.create(
                path=str(tmp_path / "verifying"), passcode=passcode, timeout=8.0))

            issuer_witnesses = tuple([await issuing.learn_witness(oobi=pool.oobi(aid))
                                      for aid in pool.aids])
            issuer = await issuing.mint(witnesses=issuer_witnesses, toad=2)
            holder_witnesses = tuple([await holding.learn_witness(oobi=pool.oobi(aid))
                                      for aid in pool.aids])
            holder = await holding.mint(witnesses=holder_witnesses, toad=2)
            verifier = await verifying.mint(**NONE)

            def witness_oobi(aid, witness):
                return f"{pool.relays[witness].url}oobi/{aid}/witness/{witness}"

            schema = issuing.learn_schema(raw=GCD_SHAPED_RAW)
            holding.learn_schema(raw=GCD_SHAPED_RAW)
            verifying.learn_schema(raw=GCD_SHAPED_RAW)
            await holding.add_other(oobi=witness_oobi(issuer.aid, issuer_witnesses[0]))
            await verifying.add_other(oobi=witness_oobi(issuer.aid, issuer_witnesses[0]))
            await verifying.add_other(oobi=witness_oobi(holder.aid, holder_witnesses[0]))

            registry = await issuer.create_registry(timeout=8.0)
            issuance = await registry.issue(schema=schema, attributes=ATTRS,
                                            issuee=holder.aid, rules=RULES, timeout=8.0)

            granted = issuer.grant(issuance=issuance, recipient=holder.aid)
            received = await holder.admit(grant=granted, recency=60, timeout=8.0)

            regranted = holder.grant(acdc=received.acdc, tel=received.tel,
                                     recipient=verifier.aid)
            presented = await verifier.admit(grant=regranted, recency=60, timeout=8.0)

            yield SimpleNamespace(
                pool=pool, issuing=issuing, holding=holding, verifying=verifying,
                issuer=issuer, holder=holder, verifier=verifier, schema=schema,
                registry=registry, issuance=issuance, granted=granted, received=received,
                regranted=regranted, presented=presented,
            )
    finally:
        await pool.stop()


# --- Z1: the whole life, green end to end ---


async def test_z1_the_whole_life_issues_grants_and_verifies_end_to_end(life):
    """Z1. Issuer mints facet + registry, learns the schema, issues; grant→admit to the
    holder; holder re-grants; verifier admits under recency — three real lockboxes, real
    witnesses, every byte test-conveyed."""
    for part in (life.issuance.acdc, life.issuance.chain, life.issuance.kel,
                 life.granted, life.received.admit, life.regranted, life.presented.admit):
        assert isinstance(part, bytes) and part.startswith(GENUS)

    acdc = serdering.SerderACDC(raw=_acdc_raw(life.issuance))
    assert acdc.sad["s"] == life.schema
    assert acdc.sad["rd"] == life.registry.regid
    assert acdc.sad["a"]["i"] == life.holder.aid, "targeted: the issuee in a.i"
    for field, value in ATTRS.items():
        assert acdc.sad["a"][field] == value
    assert acdc.sad["r"]["usage"] == RULES["usage"], "the required rules block, carried"

    assert life.received.verdict.state == "issued"
    assert life.received.verdict.said == _said(life.issuance)
    assert life.received.verdict.binding == "mutual"
    assert life.received.presenter == life.issuer.aid
    assert life.received.acdc == life.issuance.acdc
    assert life.received.tel == life.issuance.chain

    assert life.presented.verdict.state == "issued"
    assert life.presented.verdict.said == _said(life.issuance)
    assert life.presented.presenter == life.holder.aid
    assert [observation.aid for observation in life.presented.verdict.observed] == \
        [life.issuer.aid, life.holder.aid], "the verifier gathered both KELs for itself"
    assert all(observation.age == 0.0
               for observation in life.presented.verdict.observed), "gathered fresh"

    receipt = _parsed(life.presented.admit)
    assert receipt.serder.ked["r"] == "/ipex/admit"
    assert receipt.serder.ked["p"] == _parsed(life.regranted).serder.said
    assert receipt.tsgs and receipt.tsgs[0][0].qb64 == life.verifier.aid


# --- Z2: revocation propagates along the rails the issuance travelled ---


async def test_z2_revocation_reaches_the_verifier_and_the_represented_grant_refuses(
        life, raises_code):
    """Z2. The issuer revokes; the holder re-presents the same credential; the verifier's
    admit refuses by name — the revocation reached a party the issuer never spoke to,
    because the grant carries the whole chain (@6kennwp9) and the grown chain rode the
    same issuer→holder→verifier rails as the issuance."""
    revocation = await life.registry.revoke(said=_said(life.issuance), timeout=8.0)
    assert len(_events(revocation.chain)) == 3, "rip, issue, revoke"

    # the test conveys the revocation to the holder — the party the issuer does speak to
    represented = life.holder.grant(acdc=life.received.acdc, tel=revocation.chain,
                                    recipient=life.verifier.aid)

    with raises_code(errors.ACDC_REVOKED) as caught:
        await life.verifier.admit(grant=represented, recency=60, timeout=8.0)
    assert caught.value.retryable is False
    assert life.registry.regid in caught.value.detail


# --- Z3: nothing rides stale session state ---


async def test_z3_the_reopened_verifier_regathers_and_the_same_presentation_reverifies(
        life, passcode):
    """Z3. The verifier's lockbox closes and reopens; the same presentation re-verifies with
    a fresh gather under recency, and the verdict's as-of is new — observation instants are
    process memory (@5j6lwe52), so nothing survived to ride."""
    where = life.verifying.path
    first_receipt = _parsed(life.presented.admit).serder.said
    life.verifying.close()

    with produce.Lockbox.open(path=where, passcode=passcode, timeout=8.0) as reopened:
        verifier = reopened.facet(aid=life.verifier.aid)
        again = await verifier.admit(grant=life.regranted, recency=60, timeout=8.0)

    assert again.verdict.state == "issued"
    assert again.verdict.said == _said(life.issuance)
    assert again.presenter == life.holder.aid
    assert [observation.aid for observation in again.verdict.observed] == \
        [life.issuer.aid, life.holder.aid]
    assert all(observation.age == 0.0
               for observation in again.verdict.observed), "the as-of is a fresh gather's"

    receipt = _parsed(again.admit)
    assert receipt.serder.ked["p"] == _parsed(life.regranted).serder.said
    assert receipt.serder.said != first_receipt, "a new receipt for a new admit"


# --- Z4: the rules text is surfaced at every hop, interpreted at none ---


async def test_z4_the_rules_text_is_surfaced_at_every_hop_and_interpreted_at_none(life):
    """Z4. The rules text rides the verdict at the issuer's own check, the holder's admit,
    and the verifier's admit — byte-identical, exactly what the credential's SAID committed
    to. Interpreted at none: the text forbids transfer, and the transfer was admitted."""
    committed = json.dumps(serdering.SerderACDC(raw=_acdc_raw(life.issuance)).sad["r"])
    assert RULES["usage"] in committed

    own = await life.issuing.verify_acdc(acdc=life.issuance.acdc, tel=life.issuance.chain,
                                         recency=60)
    assert own.rules == committed, "the issuer's own bytes-path check surfaces it"
    assert life.received.verdict.rules == committed, "the holder's admit surfaces it"
    assert life.presented.verdict.rules == committed, "the verifier's admit surfaces it"

    assert "Not transferable" in life.presented.verdict.rules
    assert life.presented.verdict.state == "issued", \
        "the transfer the text forbids was admitted anyway: surfaced, never interpreted"
