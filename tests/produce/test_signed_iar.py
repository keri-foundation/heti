"""Signed, unanchored Sam IARs and the citizen's separate challenge seal (@9ku87k5y)."""

import asyncio
import inspect
from datetime import datetime

import pytest
from keri.acdc import messaging
from keri.core import Diger, Number, eventing, serdering, signing
from keri.core.mapping import Compactor
from keri.kering import Kinds, Vrsn_2_0

from heti.anchored import produce
from heti.anchored.produce import errors, sealing
from heti.anchored.produce.registries import _minted

from .test_sam_iar_vectors import RESIDENCE, SCHEMA, VECTORS
from .test_sam_vectors import SIGNERS
from .witnesses import DROP, PASS, Pool


def test_new_verdict_fields_preserve_existing_positional_constructors():
    for verdict, added in (
        (produce.AcdcVerdict, ("claims",)),
        (produce.SignedAcdcVerdict, ("claims", "signing_establishment_sn",
                                     "signing_establishment_said", "current_establishment")),
    ):
        parameters = inspect.signature(verdict).parameters
        assert all(parameters[name].kind is inspect.Parameter.KEYWORD_ONLY for name in added)
    anchored = produce.AcdcVerdict("said", "schema", "issued", "registry", 0, "head",
                                   (0, "anchor"), "mutual", (), None, None)
    signed = produce.SignedAcdcVerdict("said", "schema", "issuer", "issuee", "nonce",
                                       datetime.fromisoformat("2026-09-01T00:00:00+00:00"), ())
    assert anchored.claims == signed.claims == {}
    assert signed.current_establishment is None
    assert isinstance(hash(anchored), int) and isinstance(hash(signed), int)


@pytest.fixture
def box(home, passcode, recovery):
    with produce.Lockbox.create(path=home, passcode=passcode, timeout=8.0, recovery=recovery) as opened:
        yield opened


@pytest.fixture
async def parties(box, monkeypatch):
    make_hab = box._hby.makeHab
    seeds = iter((2, 4))

    def seeded_hab(*args, **kwargs):
        position = next(seeds)
        return make_hab(*args, secrecies=[[SIGNERS[position].qb64],
                                          [SIGNERS[position + 1].qb64]], **kwargs)

    monkeypatch.setattr(box._hby, "makeHab", seeded_hab)
    pat = await box.mint(witnesses=(), toad=0)
    guy = await box.mint(witnesses=(), toad=0)
    schema = box.learn_schema(raw=SCHEMA.read_bytes())
    return pat, guy, schema


def _signed(box, pat, acdc, *, signer=None, reference=None, group_owner=None):
    hab = box._hab((signer or pat).aid)
    ref = reference or (pat._kever().lastEst.s, pat._kever().lastEst.d)
    return bytes(eventing.messagize(
        acdc, tsgs=[((group_owner or pat)._kever().prefixer, Number(num=ref[0]),
                     Diger(qb64=ref[1]), hab.sign(ser=acdc.raw, indexed=True))],
        gvrsn=Vrsn_2_0,
    ))


def iar(box, pat, guy, schema, *, kind=Kinds.json, proofed=None, signer=None,
        reference=None, missing_time=False, group_owner=None):
    vector = VECTORS[0]
    challenge = signing.Salter(raw=vector[6]).qb64
    attributes = {
        "d": "", "i": guy.aid, "givenName": vector[0], "middleName": vector[1],
        "familyName": "Brown", "nameSuffix": vector[2], "birthDate": vector[3],
        "facialImageProof": vector[4],
        "legalPresenceStatus": "citizen", "residence": RESIDENCE,
        "proofingDatetime": vector[5] if proofed is None else proofed,
        "sediURL": "https://example.com/sedi/here",
    }
    if missing_time:
        del attributes["proofingDatetime"]
    nonce, saidified, _ = _minted(box._schema(schema), attributes, challenge,
                                  issuee=guy.aid)
    if kind != Kinds.json:
        derived = Compactor(mad=saidified, makify=True, kind=kind)
        derived.compact()
        saidified = dict(saidified, d=derived.said)
    acdc = messaging.acdcmap(israid=pat.aid, schema=schema, uuid=nonce,
                             attribute=saidified, iseaid=guy.aid, kind=kind)
    return _signed(box, pat, acdc, signer=signer, reference=reference,
                   group_owner=group_owner), acdc, challenge


@pytest.mark.parametrize("kind", (Kinds.json, Kinds.cbor, Kinds.mgpk))
async def test_signed_iar_proves_sams_live_shape_in_every_kind(box, parties, kind):
    pat, guy, schema = parties
    wire, acdc, nonce = iar(box, pat, guy, schema, kind=kind)
    verdict = await box.verify_signed_acdc(acdc=wire, recency=60)
    assert (verdict.said, verdict.schema, verdict.issuer, verdict.issuee, verdict.u,
            verdict.proof) == (acdc.said, schema, pat.aid, guy.aid, nonce, "signature")
    assert verdict.proofing_datetime == datetime.fromisoformat(VECTORS[0][5])
    assert verdict.proofing_datetime.utcoffset() is not None
    assert verdict.observed[0].aid == pat.aid
    assert "d" not in verdict.claims
    assert verdict.claims["givenName"] == VECTORS[0][0]
    assert verdict.claims["birthDate"] == VECTORS[0][3]
    assert verdict.claims["residence"] == RESIDENCE
    assert verdict.claims["familyName"] == "Brown"
    with pytest.raises(TypeError):
        verdict.claims["givenName"] = "Carol"
    verdict.claims["residence"]["street"] = "changed by caller"
    assert verdict.claims["residence"] == RESIDENCE
    assert (verdict.signing_establishment_sn, verdict.signing_establishment_said,
            verdict.current_establishment) == (pat._kever().lastEst.s,
                                               pat._kever().lastEst.d, True)
    assert isinstance(hash(verdict), int)


async def test_signed_iar_claims_agree_across_encodings(box, parties):
    pat, guy, schema = parties
    claims = []
    for kind in (Kinds.json, Kinds.cbor, Kinds.mgpk):
        wire, _, _ = iar(box, pat, guy, schema, kind=kind)
        claims.append(dict((await box.verify_signed_acdc(acdc=wire, recency=60)).claims))
    assert claims[0] == claims[1] == claims[2]
    assert claims[0]["residence"] == {
        "street": "157 E 300 N", "city": "Beaver", "county": "Beaver",
        "state": "Utah", "postcode": "84713", "country": "United States",
    }


@pytest.mark.parametrize("kind", (Kinds.cbor, Kinds.mgpk))
async def test_signed_iar_refuses_a_json_attribute_said_in_another_kind(box, parties, kind):
    pat, guy, schema = parties
    _, json_acdc, _ = iar(box, pat, guy, schema)
    _, other_acdc, _ = iar(box, pat, guy, schema, kind=kind)
    computed = Compactor(mad=other_acdc.sad["a"], makify=True, kind=kind)
    computed.compact()
    assert computed.said != json_acdc.sad["a"]["d"]
    altered = dict(other_acdc.sad)
    altered["a"] = dict(altered["a"], d=json_acdc.sad["a"]["d"])
    forged = serdering.SerderACDC(sad=altered, makify=True, kind=kind)
    with pytest.raises(errors.BakoboError) as failure:
        await box.verify_signed_acdc(acdc=_signed(box, pat, forged), recency=60)
    assert failure.value.code == errors.MISSAIDED_ATTRIBUTES.code


async def test_citizen_challenge_must_be_a_seal_nonce(box, parties):
    pat, guy, schema = parties
    wire, _, nonce = iar(box, pat, guy, schema)
    verdict = await box.verify_signed_acdc(acdc=wire, recency=60)
    with pytest.raises(errors.BakoboError) as absent:
        await box.verify_nonce_seal(aid=guy.aid, nonce=verdict.u, recency=60)
    assert absent.value.code == errors.MISSING_NONCE_SEAL.code
    await guy.anchor(seals=({"nd": nonce},))
    observed = await box.verify_nonce_seal(aid=guy.aid, nonce=verdict.u, recency=60)
    assert observed.aid == guy.aid
    with pytest.raises(errors.BakoboError) as wrong:
        await box.verify_nonce_seal(aid=pat.aid, nonce=nonce, recency=60)
    assert wrong.value.code == errors.MISSING_NONCE_SEAL.code


async def test_signed_iar_refuses_a_wrong_signer_or_establishment_reference(box, parties):
    pat, guy, schema = parties
    wrong, _, _ = iar(box, pat, guy, schema, signer=guy)
    with pytest.raises(errors.BakoboError) as signed:
        await box.verify_signed_acdc(acdc=wrong, recency=60)
    assert signed.value.code == errors.SIGNED_ACDC_SIGNATURE.code
    wrong_group, _, _ = iar(box, pat, guy, schema, group_owner=guy)
    with pytest.raises(errors.BakoboError) as group:
        await box.verify_signed_acdc(acdc=wrong_group, recency=60)
    assert group.value.code == errors.SIGNED_ACDC_SIGNATURE.code
    old, acdc, _ = iar(box, pat, guy, schema)
    before = await box.verify_signed_acdc(acdc=old, recency=60)
    assert before.current_establishment is True
    await pat.rotate()
    after = await box.verify_signed_acdc(acdc=old, recency=60)
    assert after.said == acdc.said
    assert (after.signing_establishment_sn, after.signing_establishment_said,
            after.current_establishment) == (0, before.signing_establishment_said, False)
    fresh, _, _ = iar(box, pat, guy, schema)
    current = await box.verify_signed_acdc(acdc=fresh, recency=60)
    assert (current.signing_establishment_sn, current.signing_establishment_said,
            current.current_establishment) == (pat._kever().lastEst.s,
                                               pat._kever().lastEst.d, True)
    bad_ref, _, _ = iar(box, pat, guy, schema, reference=(0, pat._kever().serder.said))
    with pytest.raises(errors.BakoboError) as reference:
        await box.verify_signed_acdc(acdc=bad_ref, recency=60)
    assert reference.value.code == errors.SIGNED_ACDC_REFERENCE.code
    future_ref, _, _ = iar(box, pat, guy, schema, reference=(99, pat._kever().serder.said))
    with pytest.raises(errors.BakoboError) as missing:
        await box.verify_signed_acdc(acdc=future_ref, recency=60)
    assert missing.value.code == errors.SIGNED_ACDC_KEY_STATE.code
    interaction = await pat.anchor(seals=({"nd": signing.Salter(raw=b"otherchallenge00").qb64},))
    non_establishment, _, _ = iar(box, pat, guy, schema,
                                  reference=(interaction.sn, interaction.said))
    with pytest.raises(errors.BakoboError) as wrong_event:
        await box.verify_signed_acdc(acdc=non_establishment, recency=60)
    assert wrong_event.value.code == errors.SIGNED_ACDC_REFERENCE.code


async def test_signed_iar_refuses_tampering_and_bad_proofing_time(box, parties):
    pat, guy, schema = parties
    wire, acdc, _ = iar(box, pat, guy, schema)
    tampered = wire.replace(b"Beaver", b"Seaver", 1)
    with pytest.raises(errors.BakoboError):
        await box.verify_signed_acdc(acdc=tampered, recency=60)
    for value in ("not-a-date", "2026-09-01T09:30:00", "2026-09-01X09:30:00+00:00",
                  "2026-13-01T09:30:00+00:00", ""):
        bad, _, _ = iar(box, pat, guy, schema, proofed=value)
        with pytest.raises(errors.BakoboError) as date:
            await box.verify_signed_acdc(acdc=bad, recency=60)
        assert date.value.code == errors.SIGNED_ACDC_PROOFING_TIME.code
    missing, _, _ = iar(box, pat, guy, schema, missing_time=True)
    with pytest.raises(errors.BakoboError) as date:
        await box.verify_signed_acdc(acdc=missing, recency=60)
    assert date.value.code == errors.SIGNED_ACDC_PROOFING_TIME.code


async def test_signed_iar_requires_one_complete_bounded_signed_artifact(box, parties):
    pat, guy, schema = parties
    wire, acdc, _ = iar(box, pat, guy, schema)
    for malformed in (None, b"", wire + b"junk", b"x" * (256 * 1024 + 1)):
        with pytest.raises(errors.BakoboError) as failure:
            await box.verify_signed_acdc(acdc=malformed, recency=60)
        assert failure.value.code == errors.SIGNED_ACDC_MALFORMED.code
    with pytest.raises(errors.BakoboError) as unsigned:
        await box.verify_signed_acdc(acdc=acdc.raw, recency=60)
    assert unsigned.value.code in (errors.SIGNED_ACDC_MALFORMED.code,
                                   errors.SIGNED_ACDC_SIGNATURE.code)


async def test_signed_iar_requires_expanded_issuee_and_valid_challenge(box, parties):
    pat, guy, schema = parties
    _, acdc, _ = iar(box, pat, guy, schema)
    for changed in ({"a": acdc.sad["a"]["d"]}, {"u": "invalid-cesr-nonce"}):
        compact = serdering.SerderACDC(sad={**acdc.sad, **changed}, makify=True)
        with pytest.raises(errors.BakoboError) as failure:
            await box.verify_signed_acdc(acdc=_signed(box, pat, compact), recency=60)
        assert failure.value.code == errors.SIGNED_ACDC_FIELDS.code


async def test_signed_iar_rejects_a_nonce_with_trailing_cesr_material(box, parties):
    pat, guy, schema = parties
    _, acdc, nonce = iar(box, pat, guy, schema)
    tailed = serdering.SerderACDC(sad={**acdc.sad, "u": nonce + "junk"}, makify=True)
    with pytest.raises(errors.BakoboError) as failure:
        await box.verify_signed_acdc(acdc=_signed(box, pat, tailed), recency=60)
    assert failure.value.code == errors.SIGNED_ACDC_FIELDS.code


@pytest.mark.parametrize("recency", (0, -1, True, "60", None, float("nan"), float("inf")))
async def test_signed_iar_and_nonce_check_require_a_finite_positive_recency(box, parties,
                                                                             recency):
    pat, guy, schema = parties
    wire, _, nonce = iar(box, pat, guy, schema)
    with pytest.raises(TypeError, match="recency"):
        await box.verify_signed_acdc(acdc=wire, recency=recency)
    with pytest.raises(TypeError, match="recency"):
        await box.verify_nonce_seal(aid=guy.aid, nonce=nonce, recency=recency)


async def test_signed_iar_malformed_stream_has_a_plain_language_cause(box):
    with pytest.raises(errors.BakoboError) as failure:
        await box.verify_signed_acdc(acdc=b"x", recency=60)
    assert failure.value.code == errors.SIGNED_ACDC_MALFORMED.code
    assert "Error" not in failure.value.detail


async def test_nonce_check_refuses_bad_input_before_kel_lookup(box):
    for aid, nonce in ((1, "x"), ("unknown", "x"), ("unknown", "x" * 129),
                       ("x" * 129, "x")):
        with pytest.raises(errors.BakoboError) as failure:
            await box.verify_nonce_seal(aid=aid, nonce=nonce, recency=60)
        assert failure.value.code == errors.MALFORMED_NONCE_SEAL_REQUEST.code


async def test_nonce_check_rejects_noncanonical_aid_and_nonce(box, parties):
    pat, guy, schema = parties
    _, _, nonce = iar(box, pat, guy, schema)
    for aid, challenge in (("unknown", nonce), (guy.aid + "junk", nonce),
                           (guy.aid, nonce + "junk")):
        with pytest.raises(errors.BakoboError) as failure:
            await box.verify_nonce_seal(aid=aid, nonce=challenge, recency=60)
        assert failure.value.code == errors.MALFORMED_NONCE_SEAL_REQUEST.code


async def test_signed_iar_accepts_a_weighted_establishment_threshold(box, parties):
    pat, guy, schema = parties
    # OwnFacet.rotate has no isith, so this reaches keripy directly and does by hand what a
    # rotation through heti does: unseal the committed next key, rotate, seal the new one.
    sealing.unseal_into_keystore(box, pat.aid)
    box._hab(pat.aid).rotate(isith=["1"])
    sealing.repair(box, pat.aid, box._sealing_key)
    assert pat._kever().serder.sad["kt"] == ["1"]
    wire, acdc, _ = iar(box, pat, guy, schema)
    assert (await box.verify_signed_acdc(acdc=wire, recency=60)).said == acdc.said


async def test_signed_iar_refuses_stale_key_observation(box, tmp_path, passcode, recovery):
    pool = await Pool(count=1).start()
    try:
        witness = pool.aids[0]
        await box.learn_witness(oobi=pool.oobi(witness))
        pat = await box.mint(witnesses=(witness,), toad=1)
        guy = await box.mint(witnesses=(), toad=0)
        schema = box.learn_schema(raw=SCHEMA.read_bytes())
        wire, _, _ = iar(box, pat, guy, schema)
        with produce.Lockbox.create(path=str(tmp_path / "verifier"), passcode=passcode,
                                    timeout=8.0, recovery=recovery) as verifier:
            verifier.learn_schema(raw=SCHEMA.read_bytes())
            oobi = f"{pool.relays[witness].url}oobi/{pat.aid}/witness/{witness}"
            await verifier.add_other(oobi=oobi)
            pool.set(witness, DROP)
            await asyncio.sleep(0.25)
            with pytest.raises(errors.BakoboError) as failure:
                await verifier.verify_signed_acdc(acdc=wire, recency=0.1, timeout=2.0)
            assert failure.value.code == errors.STALE_OBSERVATION.code
            assert failure.value.retryable is True
            pool.set(witness, PASS)
            before = await verifier.verify_signed_acdc(acdc=wire, recency=0.1)
            assert before.issuer == pat.aid
            await pat.rotate()
            pool.set(witness, DROP)
            await asyncio.sleep(0.25)
            stale = await verifier.verify_signed_acdc(acdc=wire, recency=60, timeout=2.0)
            assert stale.current_establishment is True
            assert stale.observed[0].age > 0
            pool.set(witness, PASS)
            await asyncio.sleep(0.25)
            fresh = await verifier.verify_signed_acdc(acdc=wire, recency=0.1)
            assert fresh.current_establishment is False
    finally:
        await pool.stop()
