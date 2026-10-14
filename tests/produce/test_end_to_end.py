"""The end-to-end composition proof (plan group `Z`, docs/acdc-tdd.md §6).

The whole credential life over the real GCD schema: three real lockboxes — issuer, holder,
verifier — the first two behind real witnesses, every artifact conveyed as bytes by the test
itself, recency required at every verifying hop. These rows invent no machinery: they compose the
T3 issuing verbs, the T4 verify_acdc wrap, and the T5 IPEX ceremony exactly as shipped, and a Z
row that cannot pass that way is a composition defect, not a missing feature.

The schema is the real GCD 3.0.0 (bakobo/schema ``gcd/gcd.schema.json``,
``$id EMxJ4BrRJ2zFpJ0yl4MP4MG9OXnoKT_Ehho_fHxRmzXM``), vendored beside this file with its
baseline ruleset and SAID-verified on load — the real-schema proof tick 3qtb stayed open for.
Targeted (an issuee in ``a.i``), rules block required, ``rd`` required where v1 had ``ri``,
edges optional and absent here, JSON Schema 2020-12.

One doctrinal note on Z2, so nobody reads it as more than it proves. The revocation reaches the
verifier along the same rails the issuance travelled — issuer to holder to verifier, every byte
test-conveyed — because heti's grant deliberately carries the whole TEL chain (@6kennwp9). What
heti cannot promise is refusal on a chain *withheld*: a revocation nobody conveys is invisible to
a fresh KEL gather, and the spec's answer to that is the relying party's own policy (@3t2th0fp).
"""

import contextlib
import json
from pathlib import Path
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
    "facet": {"role": "paymaster", "relationType": "delegation", "exerciseMode": "act"},
    "constraints": {
        "acts": ["create commitment"],
        "domains": ["payments"],
        "validUntil": "2020-01-01T00:00:00.000000+00:00",
    },
}
"""Real GCD attributes: what may be done (``acts``), where (``domains``), until when. The
``validUntil`` has deliberately LAPSED: a hop that interpreted the constraints would refuse,
and every hop admits — genuineness is heti's job, constraint-satisfaction a policy engine's."""

_HERE = Path(__file__).parent

RULES = json.loads((_HERE / "gcd-rules.json").read_text())
"""The GCD baseline ruleset (vendored from bakobo/schema ``gcd/rules.json``), carried
verbatim as the credential's ``r`` section; its ``d`` is the ruleset's own SAID. The five
Ricardian clauses bind every party that admits the credential, which is Z4's material."""


GCD_RAW = scheming.Schemer(raw=(_HERE / "gcd.schema.json").read_bytes()).raw
"""The real GCD 3.0.0 schema (bakobo/schema 25ra), SAID-verified by Schemer on load."""


def _said(issuance) -> str:
    return serdering.SerderACDC(raw=_acdc_raw(issuance)).said


@pytest.fixture
async def life(tmp_path, passcode, recovery):
    """The whole life, run once per row on the shipped verbs and nothing else.

    An issuing and a holding lockbox behind real witnesses, a verifying lockbox that gathers
    both KELs for itself; the issuer mints a facet, learns the GCD schema, and issues to the
    holder into a registry of the credential's own; grant→admit to the holder; the holder
    re-grants; the verifier admits under recency. Every artifact between parties is bytes this
    fixture conveys. The rows assert on the journey and continue it — revoking (Z2), reopening
    (Z3), reading the verdicts' rules (Z4).
    """
    pool = await Pool(count=2).start()
    try:
        with contextlib.ExitStack() as stack:
            issuing = stack.enter_context(produce.Lockbox.create(
                path=str(tmp_path / "issuing"), passcode=passcode, timeout=8.0, recovery=recovery))
            holding = stack.enter_context(produce.Lockbox.create(
                path=str(tmp_path / "holding"), passcode=passcode, timeout=8.0, recovery=recovery))
            verifying = stack.enter_context(produce.Lockbox.create(
                path=str(tmp_path / "verifying"), passcode=passcode, timeout=8.0, recovery=recovery))

            issuer_witnesses = tuple([await issuing.learn_witness(oobi=pool.oobi(aid))
                                      for aid in pool.aids])
            issuer = await issuing.mint(witnesses=issuer_witnesses, toad=2)
            holder_witnesses = tuple([await holding.learn_witness(oobi=pool.oobi(aid))
                                      for aid in pool.aids])
            holder = await holding.mint(witnesses=holder_witnesses, toad=2)
            verifier = await verifying.mint(**NONE)

            def witness_oobi(aid, witness):
                return f"{pool.relays[witness].url}oobi/{aid}/witness/{witness}"

            schema = issuing.learn_schema(raw=GCD_RAW)
            holding.learn_schema(raw=GCD_RAW)
            verifying.learn_schema(raw=GCD_RAW)
            await holding.add_other(oobi=witness_oobi(issuer.aid, issuer_witnesses[0]))
            # The issuer resolves its issuee so that the grant can seal the registry's salt to
            # the issuee's current keys; without them the grant hands over disclosures only.
            await issuing.add_other(oobi=witness_oobi(holder.aid, holder_witnesses[0]))
            await verifying.add_other(oobi=witness_oobi(issuer.aid, issuer_witnesses[0]))
            await verifying.add_other(oobi=witness_oobi(holder.aid, holder_witnesses[0]))

            issuance = await issuer.issue(schema=schema, attributes=ATTRS,
                                          issuee=holder.aid, rules=RULES, timeout=8.0)

            granted = issuer.grant(issuance=issuance, recipient=holder.aid)
            received = await holder.admit(grant=granted, recency=60, timeout=8.0)

            regranted = holder.grant(acdc=received.acdc, tel=received.tel,
                                     recipient=verifier.aid)
            presented = await verifier.admit(grant=regranted, recency=60, timeout=8.0)

            yield SimpleNamespace(
                pool=pool, issuing=issuing, holding=holding, verifying=verifying,
                issuer=issuer, holder=holder, verifier=verifier, schema=schema,
                issuance=issuance, granted=granted, received=received,
                regranted=regranted, presented=presented,
            )
    finally:
        await pool.stop()


# --- Z1: the whole life, green end to end ---


async def test_z1_the_whole_life_issues_grants_and_verifies_end_to_end(life):
    """Z1. Issuer mints a facet, learns the schema, issues into the credential's own registry;
    grant→admit to the holder; holder re-grants; verifier admits under recency — three real
    lockboxes, real witnesses, every byte test-conveyed."""
    for part in (life.issuance.acdc, life.issuance.chain, life.issuance.kel,
                 life.granted, life.received.admit, life.regranted, life.presented.admit):
        assert isinstance(part, bytes) and part.startswith(GENUS)

    acdc = serdering.SerderACDC(raw=_acdc_raw(life.issuance))
    assert acdc.sad["s"] == life.schema
    assert acdc.sad["rd"] == life.issuance.regid
    assert acdc.sad["a"]["i"] == life.holder.aid, "targeted: the issuee in a.i"
    for field, value in ATTRS.items():
        assert acdc.sad["a"][field] == value
    assert acdc.sad["r"] == RULES, "the required rules block, carried verbatim"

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
    revocation = await life.issuer.revoke(said=_said(life.issuance), timeout=8.0)
    assert len(_events(revocation.chain)) == 3, "rip, issue, revoke"

    # the test conveys the revocation to the holder — the party the issuer does speak to
    represented = life.holder.grant(acdc=life.received.acdc, tel=revocation.chain,
                                    recipient=life.verifier.aid)

    with raises_code(errors.ACDC_REVOKED) as caught:
        await life.verifier.admit(grant=represented, recency=60, timeout=8.0)
    assert caught.value.retryable is False
    assert life.issuance.regid in caught.value.detail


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
    to. Interpreted at none: the text demands fail-closed constraint enforcement, and no hop
    evaluated a constraint — the credential's lapsed validUntil was admitted at every one."""
    committed = json.dumps(serdering.SerderACDC(raw=_acdc_raw(life.issuance)).sad["r"])
    assert RULES["noConstraintOutsideConstraints"] in committed

    own = await life.issuing.verify_acdc(acdc=life.issuance.acdc, tel=life.issuance.chain,
                                         recency=60, blinders=life.issuance.blinder)
    assert own.rules == committed, "the issuer's own bytes-path check surfaces it"
    assert life.received.verdict.rules == committed, "the holder's admit surfaces it"
    assert life.presented.verdict.rules == committed, "the verifier's admit surfaces it"

    assert "MUST be treated as fail-closed" in life.presented.verdict.rules
    assert life.presented.verdict.state == "issued", \
        "the enforcement the text demands ran at no hop: surfaced, never interpreted"


# --- Z5: retention lands where the credential landed, and nowhere else ---


async def test_z5_each_party_keeps_what_is_its_own_affair_and_the_verifier_keeps_nothing(
        life, raises_code):
    """Z5. The same journey, read for what each party is left holding (@368skmjs). The issuer
    keeps the bytes it issued, because the blinded TEL carries none of the credential; the
    holder keeps what it admitted, because it is the issuee; and the verifier — a party the
    credential was merely presented to — keeps nothing at all, which is the deferral rather than
    an oversight.

    Then the revocation, read the same way. The issuer's own act grows the evidence it holds,
    so its re-check refuses by name; the holder was handed no grown chain and its re-check says
    what its evidence establishes, which is the withheld-revocation window @3t2th0fp names and
    heti does not paper over."""
    said = _said(life.issuance)

    issued = life.issuer.credentials()
    held = life.holder.credentials()
    assert [(entry.role, entry.said) for entry in issued] == [("issued", said)]
    assert [(entry.role, entry.said) for entry in held] == [("held", said)]
    assert issued[0].acdc == held[0].acdc == life.issuance.acdc
    assert held[0].tel == life.issuance.chain
    assert held[0].issuee == life.holder.aid
    assert life.verifier.credentials() == (), "presented is not held"

    assert (await life.holder.recheck(said=said, recency=60, timeout=8.0)).state == "issued"

    await life.issuer.revoke(said=said, timeout=8.0)

    with raises_code(errors.ACDC_REVOKED):
        await life.issuer.recheck(said=said, recency=60, timeout=8.0)
    assert [entry.said for entry in life.issuer.credentials()] == [said], \
        "revoking is not forgetting: the issuer still holds what it issued"
    assert (await life.holder.recheck(said=said, recency=60, timeout=8.0)).state == "issued", \
        "a revocation nobody conveyed is invisible, and heti reports what it can establish"

    life.holder.forget(said=said)

    assert life.holder.credentials() == ()
    assert [entry.said for entry in life.issuer.credentials()] == [said], \
        "forgetting is one party's own act, and reaches nothing outside its own lockbox"
